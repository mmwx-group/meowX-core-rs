//! Userspace TCP for IPv6 TUN packets and desktop packet devices.
use crate::{
    config::Config,
    nat::Flow,
    relay::{self, Command, Network},
};
use futures_util::{SinkExt, StreamExt};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
};
use tokio::{sync::mpsc, task::JoinSet};

pub const ADDRESS6: &str = "fdfe:dcba:9876::1/126";

// Legacy protocol encoders take ports plus an optional destination. The IPv6
// literal accompanies these ports at every wire boundary; routing uses the full pair.
pub fn ports(src: SocketAddrV6, dst: SocketAddrV6) -> Flow {
    Flow {
        src: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, src.port()),
        dst: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, dst.port()),
    }
}

pub fn udp6_reply(src: SocketAddrV6, dst: SocketAddrV6, data: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static ID: AtomicU32 = AtomicU32::new(1);
    let len = 8 + data.len();
    if len > 65535 || mtu < 1280 {
        return Vec::new();
    }
    let mut udp = Vec::with_capacity(len);
    udp.extend(src.port().to_be_bytes());
    udp.extend(dst.port().to_be_bytes());
    udp.extend((len as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(data);
    let sum = u32::from(len as u16)
        + 17
        + src
            .ip()
            .segments()
            .iter()
            .chain(dst.ip().segments().iter())
            .map(|s| u32::from(*s))
            .sum::<u32>();
    let c = crate::udp::checksum(&udp, sum);
    udp[6..8].copy_from_slice(&if c == 0 { u16::MAX } else { c }.to_be_bytes());
    let fragment = len + 40 > mtu;
    let quantum = if fragment { (mtu - 48) & !7 } else { len };
    let id = if fragment {
        ID.fetch_add(1, Ordering::Relaxed)
    } else {
        0
    };
    udp.chunks(quantum)
        .enumerate()
        .map(|(index, chunk)| {
            let mut buf = vec![0; 40];
            buf[0] = 0x60;
            buf[4..6].copy_from_slice(
                &((chunk.len() + if fragment { 8 } else { 0 }) as u16).to_be_bytes(),
            );
            buf[6] = if fragment { 44 } else { 17 };
            buf[7] = 64;
            buf[8..24].copy_from_slice(&src.ip().octets());
            buf[24..40].copy_from_slice(&dst.ip().octets());
            if fragment {
                let off = index * quantum;
                buf.extend([17, 0]);
                buf.extend(((off as u16) | u16::from(off + chunk.len() < len)).to_be_bytes());
                buf.extend(id.to_be_bytes());
            }
            buf.extend(chunk);
            buf
        })
        .collect()
}
pub async fn run<N: Network>(
    mut input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Vec<u8>>,
    mut live: crate::config::Live,
    net: Arc<N>,
    mtu: usize,
    normalized: bool,
) -> io::Result<()> {
    let mut cfg: Arc<Config> = live.borrow_and_update().clone();
    let mut watching = true;
    let (stack, runner, udp, tcp) = netstack_smoltcp::StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .mtu(mtu)
        .build()?;
    let (mut sink, mut packets) = stack.split();
    let mut tcp = tcp.unwrap();
    let (mut datagrams, _) = udp.unwrap().split();
    let mut workers = JoinSet::new();
    let mut drivers = JoinSet::new();
    drivers.spawn(async move {
        let mut ipv6 = crate::ipv6_packets::Decoder::default();
        while let Some(p) = input.recv().await {
            if let Some(p) = if normalized {Some(p)} else {ipv6.accept(p, std::time::Instant::now())} {
                crate::flow_context::observe_packet(&p);
                sink.send(p).await?;
            }
        }
        Ok::<_, io::Error>(())
    });
    if let Some(runner) = runner {
        drivers.spawn(runner);
    }
    let (mut hub, mut replies) = crate::udp::Hub::new(mtu);
    loop {
        tokio::select! {
            result=drivers.join_next()=>return result.unwrap()?,
            Some(p)=packets.next()=>if output.send(p?).await.is_err(){return Ok(())},
            Some(p)=replies.recv()=>if output.send(p).await.is_err(){return Ok(())},
            Some((stream,src,dst))=tcp.next()=> {
                if workers.len()>=crate::socket::flow_limit() {continue}
                let (cfg,net)=(cfg.clone(),net.clone());
                workers.spawn(crate::flow_context::Facts::new(src,dst,false,"Tun").scope(async move {
                    let result = match (src,dst) {
                        (SocketAddr::V4(s),SocketAddr::V4(d)) => relay::relay(stream,Flow{src:s,dst:d},&cfg,&*net).await,
                        (SocketAddr::V6(_),SocketAddr::V6(d)) if cfg.hijacks_dns(d.port()) => {
                            // IPv6 的 TCP 53 也由内核 DNS 就地应答（DNS over TCP）
                            let (meter,_stop) = crate::observe::Traffic::addresses(src,dst,&cfg,crate::config::Target::Direct,"Tun","","tcp");
                            crate::dns::tcp(crate::observe::Metered::tracked(stream,meter),&cfg,&*net).await
                        },
                        (SocketAddr::V6(s),SocketAddr::V6(d)) => async {
                            let fake=crate::fake_ip::resolve6(*d.ip())?;
                            let host = fake.as_ref().map(|(name,_)|name.clone()).or_else(||crate::dns::remembered(dst.ip())).unwrap_or_default();
                            let mut stream=stream;
                            let preface=cfg.sniffer.inspect(&mut stream,src.ip(),dst,&host).await?;
                            let host=if preface.host.is_empty(){host}else{preface.host};
                            let http=preface.http.as_ref().map(|(a,b)|(a.as_str(),b.as_str()));
                            let (decision,remote)=if let Some((original,real))=fake{
                                let first=cfg.decide_named6(s,d,false,&original,false);
                                if first.as_ref().is_some_and(|r|!matches!(r.target,crate::config::Target::Direct)){
                                    (first.unwrap(),original)
                                }else{
                                    let real=match real{Some(v)=>v,None=>crate::dns::direct6(&cfg,&original,&*net).await?};
                                    crate::fake_ip::remember6(*d.ip(),&original,real);
                                    let endpoint=SocketAddrV6::new(real,d.port(),0,0);
                                    (first.or_else(||cfg.decide_named6(s,endpoint,false,&original,true)).ok_or(crate::config::invalid("unresolved IPv6 route"))?,real.to_string())
                                }
                            }else{(cfg.decide_v6_http(s,d,false,&host,http),if preface.replace {host.clone()}else{d.ip().to_string()})};
                            let target = decision.target;
                            let (meter,stop) = crate::observe::Traffic::addresses(src,dst,&cfg,decision,"Tun",&host,"tcp");
                            let app = crate::observe::Metered::tracked(stream,meter).prefixed(preface.bytes);
                            let session=app.session();

                            tokio::select! {
                                result=relay::forward(app,ports(s,d),&cfg,&*net,target,Command::Tcp(Some(&remote)),vec![])=>{if let Some(s)=&session{s.finish(&result);} result},
                                _=stop=>Ok(())
                            }
                        }.await,
                        _=>Ok(()),
                    };
                    if let Err(e)=result {crate::observe::log("warning",&format!("TCP {dst}: {e}"));}
                }));
            },
            Some((body,src,dst))=datagrams.next()=>match(src,dst) {
                (SocketAddr::V6(s),SocketAddr::V6(d))=>if cfg.hijacks_dns(d.port()) {
                    // IPv6 的 53 端口同样就地应答（同 iOS）
                    if workers.len()<crate::socket::flow_limit() {
                        let (cfg,net,output)=(cfg.clone(),net.clone(),output.clone());
                        workers.spawn(async move {if let Ok(a)=crate::dns::tun_datagram(s.into(),d.into(),&cfg,&body,&*net).await {
                            for p in udp6_reply(d,s,&a,mtu) {let _=output.send(p).await;}
                        }});
                    } else if let Some(answer)=crate::dns::busy(src,dst,&cfg,&body) {
                        for packet in udp6_reply(d,s,&answer,mtu){let _=output.try_send(packet);}
                    }
                } else {hub.send_v6(s,d,&body,&cfg,net.clone(),mtu)},
                (SocketAddr::V4(s),SocketAddr::V4(d))=>{
                    let flow=Flow{src:s,dst:d};
                    if cfg.local_dns(d).is_some() || cfg.hijacks_dns(d.port()) {
                        if workers.len()<crate::socket::flow_limit() {
                            let (cfg,net,output)=(cfg.clone(),net.clone(),output.clone());
                            workers.spawn(async move {if let Ok(a)=crate::dns::tun_lookup(flow,&cfg,&body,&*net).await {
                                if let Some(p)=crate::udp::response(flow,&a,65535) {
                                    for fragment in crate::ipv4_fragments::split(p,mtu){let _=output.send(fragment).await;}
                                }
                            }});
                        } else if let Some(answer)=crate::dns::busy(src,dst,&cfg,&body) {
                            if let Some(packet)=crate::udp::response(flow,&answer,mtu){let _=output.try_send(packet);}
                        }
                    } else {hub.send(flow,&body,&cfg,net.clone());}
                },_=>{},
            },
            _=workers.join_next(),if !workers.is_empty()=>{},
            changed=live.changed(),if watching=>match changed {
                Ok(())=>cfg=live.borrow_and_update().clone(),
                Err(_)=>watching=false,
            },
        }
    }
}
