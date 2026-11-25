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
    cfg: Arc<Config>,
    net: Arc<N>,
    mtu: usize,
) -> io::Result<()> {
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
            if let Some(p) = ipv6.accept(p, std::time::Instant::now()) {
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
                if workers.len()>=192 {continue}
                let (cfg,net)=(cfg.clone(),net.clone());
                workers.spawn(async move {
                    let result = match (src,dst) {
                        (SocketAddr::V4(s),SocketAddr::V4(d)) => relay::relay(stream,Flow{src:s,dst:d},&cfg,&*net).await,
                        (SocketAddr::V6(s),SocketAddr::V6(d)) => {
                            let host = crate::dns::remembered(dst.ip()).unwrap_or_default();
                            let target = cfg.select_v6(s,d,false,&host);
                            let (meter,stop) = crate::observe::Traffic::addresses(src,dst,&cfg,target,"Tun",&host,"tcp");
                            let app = crate::observe::Metered::tracked(stream,meter);
                            let literal = d.ip().to_string();
                            tokio::select! {
                                result=relay::forward(app,ports(s,d),&cfg,&*net,target,Command::Tcp(Some(&literal)),vec![])=>result,
                                _=stop=>Ok(())
                            }
                        },
                        _=>Ok(()),
                    };
                    if let Err(e)=result {crate::observe::log("warning",&format!("TCP {dst}: {e}"));}
                });
            },
            Some((body,src,dst))=datagrams.next()=>match(src,dst) {
                (SocketAddr::V6(s),SocketAddr::V6(d))=>hub.send_v6(s,d,&body,&cfg,net.clone(),mtu),
                (SocketAddr::V4(s),SocketAddr::V4(d))=>{
                    let flow=Flow{src:s,dst:d};
                    if cfg.local_dns(d).is_some() {
                        if workers.len()<192 {
                            let (cfg,net,output)=(cfg.clone(),net.clone(),output.clone());
                            workers.spawn(async move {if let Ok(a)=crate::dns::lookup(&cfg,&body,&*net).await {
                                if let Some(p)=crate::udp::response(flow,&a,65535) {
                                    for fragment in crate::ipv4_fragments::split(p,mtu){let _=output.send(fragment).await;}
                                }
                            }});
                        }
                    } else {hub.send(flow,&body,&cfg,net.clone());}
                },_=>{},
            },
            _=workers.join_next(),if !workers.is_empty()=>{},
        }
    }
}
