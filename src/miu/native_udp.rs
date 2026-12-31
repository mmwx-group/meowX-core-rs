//! UoU2 starts as ordinary UoT. Upgrade only after a protected, bidirectional
//! path check. A UDP outage never tears down the application association.
use super::*;
use crate::{
    config::{Config, Proxy},
    datagram::Codec,
    miu_uou as wire,
    relay::Network,
    udp::{protected_socket_to, Association, Datagram},
};
use std::net::SocketAddr;
use tokio::{net::UdpSocket, sync::mpsc};

type Outbound = mpsc::Receiver<Datagram>;
const VALID: Duration = Duration::from_millis(800);
struct Path {
    tx: wire::Tx,
    rx: wire::Rx,
    count: u64,
    sent: [Instant; 8],
    valid: Duration,
    ack: Option<Instant>,
}
impl Path {
    fn active(&self) -> bool {
        self.ack.is_some_and(|t| t.elapsed() < self.valid)
    }
    async fn send(&mut self, sock: &UdpSocket, p: &[u8]) -> io::Result<()> {
        for frame in self.tx.seal_batch(p)? {
            sock.send(frame).await?;
        }
        Ok(())
    }
    async fn probe(&mut self, sock: &UdpSocket) {
        let mut b = [0u8; 9];
        b[0] = if self.active() { 0xfe } else { 0xff };
        b[1..].copy_from_slice(&self.count.to_be_bytes());
        b[1] |= wire::WANT;
        let first = self.count == 0;
        self.sent[self.count as usize % 8] = Instant::now();
        self.count += 1;
        if self.send(sock, if first { &[] } else { &b }).await.is_err() {
            self.ack = None;
        }
    }
    fn receive(&mut self, b: &mut [u8]) -> Option<Vec<u8>> {
        let p = self.rx.open(b)?;
        let id = if p.is_empty() {
            0
        } else if p.len() == 9 && p[0] >= 0xfe {
            u64::from_be_bytes(p[1..].try_into().ok()?) & ((1 << 62) - 1)
        } else {
            return Some(p);
        };
        if id < self.count && self.count - id <= 8 {
            let rtt = self.sent[id as usize % 8].elapsed();
            if rtt < VALID {
                self.valid = (Duration::from_millis(360) + 2 * rtt).min(VALID);
                self.ack = Some(Instant::now());
                if p.len() == 9 && p[1] & wire::ACCEPT == wire::ACCEPT {
                    self.tx.repair = true;
                }
            }
        }
        None
    }
}

pub(crate) struct Native {
    lane: Box<Lane>,
    addr: SocketAddr,
}

impl Native {
    pub(crate) fn eligible(p: &Proxy) -> bool {
        p.dialer.is_none()
            && matches!(p.carrier, crate::carrier::Carrier::Tcp)
            && p.shadow_tls.is_none()
            && p.obfs.is_none()
            && p.xhttp.is_none()
            && p.transport.as_ref().is_some_and(|tls| tls.ech.is_none())
    }

    async fn connect(cfg: &Config, net: &impl Network, p: &Proxy) -> io::Result<Self> {
        let tls = p.transport.as_ref().ok_or(invalid("Miu missing TLS"))?;
        let tcp = crate::relay::dial_host(cfg, net, &p.server, p.dial_port()?).await?;
        let addr = tcp.peer_addr()?;
        tcp.set_nodelay(true)?;
        let parts = crate::record_tls::connect_miu(tls, Box::new(tcp)).await?;
        let lane = Box::new(Lane::from_tls(
            parts,
            p.psk.as_deref().ok_or(invalid("missing Miu PSK"))?,
        )?);
        Ok(Self { lane, addr })
    }

    pub(crate) async fn run(
        cfg: &Config,
        net: &impl Network,
        p: &Proxy,
        assoc: &Association,
        mut outbound: Outbound,
    ) -> io::Result<()> {
        while let Ok(Some(first)) = timeout(Duration::from_secs(60), outbound.recv()).await {
            let session = timeout(HANDSHAKE_TIMEOUT, Self::connect(cfg, net, p)).await??;
            // Re-authenticate on demand after EOF. Never replay a previous write.
            if !session.transfer(net, assoc, first, &mut outbound).await? {
                break;
            }
        }
        Ok(())
    }

    async fn transfer(
        self,
        net: &impl Network,
        assoc: &Association,
        first: Datagram,
        outbound: &mut Outbound,
    ) -> io::Result<bool> {
        let Lane {
            mut reader,
            mut writer,
            ..
        } = *self.lane;
        let addr = self.addr;
        let codec = Codec::Uot;
        let target = crate::datagram::socks_address(
            std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, wire::HYBRID_PORT),
            Some("sp.v2.udp-over-tcp.arpa"),
        )?;
        let mut frames = Vec::new();
        frame(&mut frames, OPEN, &target);
        let mut packet = Vec::new();
        codec.encode(
            &mut packet,
            true,
            first.dst,
            assoc.remote_name.as_deref(),
            &first.payload,
        )?;
        append_data(&mut frames, &packet);
        writer.write_unshaped(&frames).await?;
        assoc.meter.count(first.payload.len(), true);
        drop(first);
        let (offer, mut offered) = mpsc::channel(1);
        let (mut stream, mut input) = tokio::io::duplex(65536);
        let activity = tokio::sync::Notify::new();
        let control = async {
            let mut initial = true;
            loop {
                let mut head = [0; 3];
                reader.read_outer_exact(&mut head).await?;
                let mut p = vec![0; u16::from_be_bytes([head[1], head[2]]) as usize];
                reader.read_outer_exact(&mut p).await?;
                match head[0] {
                    PAD => continue,
                    SERVER_CAPS if decode_server_caps(&p).is_some() => continue,
                    DATA if !p.is_empty() => {
                        if initial && p.starts_with(b"UoU2") && p.len() == wire::OFFER {
                            let _ = offer.try_send(wire::keys(&p, false)?);
                        } else {
                            stream.write_all(&p).await?;
                        }
                        initial = false;
                    }
                    DATA => continue,
                    END | RESET => return Ok(true),
                    _ => return Err(invalid("unexpected Miu UDP control frame")),
                }
            }
        };
        let down = async {
            let mut buf = Vec::new();
            loop {
                if let Some((src, off)) = codec.receive(&mut input, &mut buf, assoc).await? {
                    assoc.deliver(src, &buf[off..]).await?;
                    activity.notify_one();
                }
            }
        };
        let run = async {
            let mut path: Option<Path> = None;
            let mut socket: Option<UdpSocket> = None;
            let mut buf = [0; wire::MAX + 1];
            let mut decoded = Vec::new();
            let mut next = tokio::time::interval(Duration::from_millis(120));
            next.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut active = Instant::now();
            let mut retry = active;
            loop {
                tokio::select! {
                    Some((tx,rx))=offered.recv()=>{
                        path=Some(Path{tx,rx,ack:None,count:0,sent:[Instant::now();8],valid:VALID});
                    }
                    _=next.tick(),if path.is_some()=>{
                        if active.elapsed()<Duration::from_secs(2){
                            // Only replace the UDP socket. Keep the keys, sequence
                            // and replay window bound to the same control stream.
                            if socket.is_none() && Instant::now() >= retry {
                                retry = Instant::now() + Duration::from_millis(600);
                                if let Ok(s) = protected_socket_to(net, addr.ip()) {
                                    if s.connect(addr).await.is_ok() { socket = Some(s); }
                                }
                            }
                            if let (Some(p),Some(s))=(&mut path,&socket){p.probe(s).await;}
                        }
                    }
                    item=outbound.recv()=>{
                        let Some(item)=item else{return Ok(false)};
                        if item.payload.len()>65507{continue}
                        active=Instant::now();
                        codec.encode(&mut packet,false,item.dst,assoc.remote_name.as_deref(),&item.payload)?;
                        if let (Some(p),Some(s))=(path.as_mut().filter(|p|p.active()),&socket){
                            if p.send(s,&packet).await.is_err(){p.ack=None;}
                        }else{
                            frames.clear();
                            append_data(&mut frames,&packet);
                            writer.write_unshaped(&frames).await?;
                        }
                        assoc.meter.count(item.payload.len(),true);
                        activity.notify_one();
                    }
                    n=async{socket.as_ref().unwrap().recv(&mut buf).await},if socket.is_some()=>{
                        let Ok(n) = n else {
                            socket = None;
                            if let Some(p) = &mut path { p.ack = None; }
                            retry = Instant::now() + Duration::from_millis(600);
                            continue;
                        };
                        let Some(body)=path.as_mut().and_then(|p|p.receive(&mut buf[..n]))else{continue};
                        let mut b=body.as_slice();
                        if let Ok(Some((src,off)))=codec.receive(&mut b,&mut decoded,assoc).await{
                            if b.is_empty(){assoc.deliver(src,&decoded[off..]).await?;activity.notify_one();}
                        }
                    }
                }
            }
        };
        let idle = async {
            while timeout(Duration::from_secs(60), activity.notified())
                .await
                .is_ok()
            {}
        };
        let result: io::Result<bool> =
            tokio::select! {r=control=>r,r=down=>r,r=run=>r,_=idle=>Ok(false)};
        match result {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                Ok(true)
            }
            x => x,
        }
    }
}
