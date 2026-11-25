use crate::{
    config::{invalid, Config, Kind, Proxy, Target},
    nat::Flow,
    relay::Network,
};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
    time::Duration,
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};

pub fn parse(packet: &[u8], local: Ipv4Addr) -> Option<(Flow, &[u8])> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 || word(packet, 6) & 0x3fff != 0
    {
        return None;
    }
    let ihl = usize::from(packet[0] & 15) * 4;
    let end = usize::from(word(packet, 2));
    if ihl < 20
        || ihl + 8 > end
        || end > packet.len()
        || usize::from(word(packet, ihl + 4)) != end - ihl
    {
        return None;
    }
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if src != local
        || dst.is_unspecified()
        || dst.is_multicast()
        || dst.is_broadcast()
        || dst == local
    {
        return None;
    }
    let flow = Flow {
        src: SocketAddrV4::new(src, word(packet, ihl)),
        dst: SocketAddrV4::new(dst, word(packet, ihl + 2)),
    };
    Some((flow, &packet[ihl + 8..end]))
}
fn word(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}
pub(crate) fn checksum(data: &[u8], mut sum: u32) -> u16 {
    for p in data.chunks(2) {
        sum += u32::from(u16::from_be_bytes([p[0], p.get(1).copied().unwrap_or(0)]));
    }
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}
pub fn response(flow: Flow, bytes: &[u8], mtu: usize) -> Option<Vec<u8>> {
    let total = 28usize.checked_add(bytes.len())?;
    if total > mtu || total > 65535 {
        return None;
    }
    let len = (total - 20) as u16;
    let mut out = vec![0; total];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[8] = 64;
    out[9] = 17;
    out[12..16].copy_from_slice(&flow.dst.ip().octets());
    out[16..20].copy_from_slice(&flow.src.ip().octets());
    let header = checksum(&out[..20], 0);
    out[10..12].copy_from_slice(&header.to_be_bytes());
    out[20..22].copy_from_slice(&flow.dst.port().to_be_bytes());
    out[22..24].copy_from_slice(&flow.src.port().to_be_bytes());
    out[24..26].copy_from_slice(&len.to_be_bytes());
    out[28..].copy_from_slice(bytes);
    let pseudo = u32::from(!checksum(&out[12..20], 0)) + 17 + u32::from(len);
    let udp = checksum(&out[20..], pseudo);
    out[26..28].copy_from_slice(&(if udp == 0 { 65535 } else { udp }).to_be_bytes());
    Some(out)
}

/// A real-address full-cone association belongs to one application socket and one
/// selected outbound. Fake addresses and translated DNS keep a dedicated association.
#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct SessionKey {
    v6: Option<(SocketAddrV6, SocketAddrV6)>,
    source: SocketAddrV4,
    fixed: Option<SocketAddrV4>,
    index: Option<usize>,
    config_id: usize,
}
pub(crate) struct Datagram {
    pub dst: SocketAddrV4,
    pub payload: Vec<u8>,
    pub reply_as: Option<SocketAddrV4>,
}
#[derive(Clone, Copy)]
enum Inbound {
    Tun { mtu: usize },
    Socks,
    V6 { src: SocketAddrV6, dst: SocketAddrV6, mtu: usize, socks:bool },
}
impl Inbound {
    fn frames(self, flow: Flow, body: &[u8]) -> Vec<Vec<u8>> {
        match self {
            Self::Tun { mtu } => response(flow, body, 65535)
                .map_or_else(Vec::new, |ip| crate::ipv4_fragments::split(ip, mtu)),
            Self::V6 {dst,socks:true,..} => {
                if body.len()>65507-22{return Vec::new();}
                let mut frame=vec![0,0,0,4];frame.extend(dst.ip().octets());frame.extend(dst.port().to_be_bytes());frame.extend(body);vec![frame]
            }
            Self::V6 {src, dst, mtu,..} => crate::ip_stack::udp6_reply(dst, src, body, mtu),
            Self::Socks => {
                if body.len() > 65507 - 10 {
                    return Vec::new();
                }
                let mut frame = Vec::with_capacity(10 + body.len());
                frame.extend([0, 0, 0, 1]);
                frame.extend(flow.dst.ip().octets());
                frame.extend(flow.dst.port().to_be_bytes());
                frame.extend(body);
                vec![frame]
            }
        }
    }
}
pub(crate) struct Association {
    pub flow: Flow,
    pub endpoint: SocketAddrV4,
    pub shared: bool,
    pub remote_name: Option<String>,
    replies: mpsc::Sender<Vec<u8>>,
    inbound: Inbound,
    pub meter: crate::observe::Traffic,
}
impl Association {
    pub fn destination6(&self)->Option<SocketAddrV6>{match self.inbound{Inbound::V6{dst,..}=>Some(dst), _=>None}}
    pub fn named_reply(&self, port: u16) -> Option<SocketAddrV4> {
        (self.remote_name.is_some() && self.endpoint.port() == port).then_some(self.endpoint)
    }
    pub fn socks_source(&self, bytes: &[u8]) -> Option<(SocketAddrV4, usize)> {
        let end = match bytes.first()? {
            1 => 5,
            4 => 17,
            3 => 2 + usize::from(*bytes.get(1)?),
            _ => return None,
        };
        let port = u16::from_be_bytes(bytes.get(end..end + 2)?.try_into().ok()?);
        let source = if bytes[0] == 1 {
            SocketAddrV4::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[1..5]).ok()?),
                port,
            )
        } else {
            self.named_reply(port)?
        };
        Some((source, end + 2))
    }
    pub async fn deliver(&self, source: SocketAddrV4, bytes: &[u8]) -> io::Result<()> {
        self.deliver_as(source, bytes, None).await
    }
    async fn deliver_as(
        &self,
        source: SocketAddrV4,
        bytes: &[u8],
        reply_as: Option<SocketAddrV4>,
    ) -> io::Result<()> {
        if !self.shared
            && source != self.endpoint
            && !(self.remote_name.is_some() && source.port() == self.endpoint.port())
        {
            return Ok(());
        }
        let ip = source.ip();
        if source.port() == 0
            || ip.is_multicast()
            || (ip.is_unspecified() && !matches!(self.inbound, Inbound::V6 { .. }))
            || ip.is_broadcast()
            || (matches!(self.inbound, Inbound::Tun { .. }) && *ip == *self.flow.src.ip())
        {
            return Ok(());
        }
        let dst = if self.shared {
            reply_as.unwrap_or(source)
        } else {
            self.flow.dst
        };
        let frames = self.inbound.frames(
            Flow {
                src: self.flow.src,
                dst,
            },
            bytes,
        );
        if frames.is_empty() {
            return Ok(());
        }
        for frame in frames {
            self.replies
                .send(frame)
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        self.meter.count(bytes.len(), false);
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Relay {
    Stream(crate::datagram::Codec),
    Shadowsocks,
    Socks5,
    Hysteria2,
    Mesh,
    Direct,
}
impl Relay {
    fn for_node(cfg: &Config, node: &Proxy, port: u16) -> Option<Self> {
        let direct_dialer = node
            .dialer
            .as_deref()
            .is_none_or(|n| matches!(cfg.target(n), Some(Target::Direct)));
        Some(match node.kind {
            _ if node.smux.as_ref().is_some_and(|m| !m.only_tcp) => {
                Relay::Stream(crate::datagram::Codec::Singmux)
            }
            Kind::Wireguard | Kind::Tailscale if node.udp => Relay::Mesh,
            Kind::Hysteria2 if direct_dialer => Relay::Hysteria2,
            Kind::Socks5 if node.udp && direct_dialer && node.xhttp.is_none() => Relay::Socks5,
            Kind::Ss if node.udp && node.shadow_tls.is_none() && direct_dialer => {
                Relay::Shadowsocks
            }
            _ => match crate::datagram::Codec::for_proxy(node, port) {
                Some(codec) => Relay::Stream(codec),
                None => return None,
            },
        })
    }
}
/// Vision's UDP/443 refusal is a per-destination policy, not an unsupported transport.
pub(crate) fn supported(cfg: &Config, node: &Proxy) -> bool {
    matches!(node.kind, Kind::Wireguard | Kind::Tailscale)
        || Relay::for_node(cfg, node, 0).is_some()
}
pub(crate) async fn node_address(
    cfg: &Config,
    node: &Proxy,
    net: &impl Network,
) -> io::Result<SocketAddrV4> {
    let port = node.dial_port()?;
    let ips =
        crate::panel::override_ips(&node.server, port).or_else(|| cfg.hosts.ipv4(&node.server));
    let ip = match (ips, node.server.parse()) {
        (Some(ips), _) => ips.into_iter().next(),
        (None, Ok(ip)) => Some(ip),
        (None, Err(_)) => net.resolve(&node.server).await?.into_iter().next(),
    }
    .ok_or(invalid("no IPv4 proxy endpoint"))?;
    Ok(SocketAddrV4::new(ip, port))
}
pub(crate) async fn node_socket(
    cfg: &Config,
    node: &Proxy,
    net: &impl Network,
) -> io::Result<UdpSocket> {
    let socket = protected_socket(net)?;
    socket.connect(node_address(cfg, node, net).await?).await?;
    Ok(socket)
}
fn protected_socket(net: &impl Network) -> io::Result<UdpSocket> {
    let raw = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    raw.set_nonblocking(true)?;
    net.protect(crate::socket::handle(&raw))?;
    UdpSocket::from_std(raw)
}
pub struct Hub {
    connections: HashMap<SessionKey, mpsc::Sender<Datagram>>,
    workers: JoinSet<SessionKey>,
    returned: mpsc::Sender<Vec<u8>>,
    inbound: Inbound,
}
impl Hub {
    pub fn new(mtu: usize) -> (Self, mpsc::Receiver<Vec<u8>>) {
        Self::with_inbound(Inbound::Tun { mtu })
    }
    pub fn socks() -> (Self, mpsc::Receiver<Vec<u8>>) {
        Self::with_inbound(Inbound::Socks)
    }
    fn with_inbound(inbound: Inbound) -> (Self, mpsc::Receiver<Vec<u8>>) {
        let (returned, rx) = mpsc::channel(64);
        (
            Self {
                connections: HashMap::new(),
                workers: JoinSet::new(),
                returned,
                inbound,
            },
            rx,
        )
    }
    pub fn send<N: Network + Send + Sync + 'static>(
        &mut self,
        flow: Flow,
        data: &[u8],
        cfg: &Arc<Config>,
        net: Arc<N>,
    ) {
        self.send_named(flow, data, cfg, net, None)
    }
    pub fn send_named<N: Network>(
        &mut self,
        flow: Flow,
        data: &[u8],
        cfg: &Arc<Config>,
        net: Arc<N>,
        name: Option<&str>,
    ) {
        if !cfg.mesh_zones.is_empty() && cfg.local_dns(flow.dst).is_some() {
            if let Some(answer) = crate::mesh_dns::answer(cfg, data) {
                for packet in self.inbound.frames(flow, &answer) {
                    let _ = self.returned.try_send(packet);
                }
                return;
            }
        }
        while let Some(Ok(key)) = self.workers.try_join_next() {
            self.connections.remove(&key);
        }
        let mut endpoint = cfg.local_dns(flow.dst).unwrap_or(flow.dst);
        let (host, original_ip, fake) = match crate::fake_ip::resolve(*flow.dst.ip()) {
            Err(_) => return,
            Ok(Some((host, ip))) => {
                endpoint.set_ip(ip);
                (host, false, true)
            }
            Ok(None) if name.is_some() => (name.unwrap().to_owned(), false, false),
            Ok(None) => (
                crate::dns::name(*flow.dst.ip()).unwrap_or_default(),
                true,
                false,
            ),
        };
        let target = cfg.select_with_origin(flow.src, endpoint, true, &host, original_ip);
        self.dispatch(flow, endpoint, host, fake, target, self.inbound, data, cfg, net);
    }
    pub fn send_v6<N: Network>(&mut self, src: SocketAddrV6, dst: SocketAddrV6,
        data: &[u8], cfg: &Arc<Config>, net: Arc<N>, mtu: usize) {
        let host = crate::dns::remembered((*dst.ip()).into()).unwrap_or_default();
        let target = cfg.select_v6(src, dst, true, &host);
        let flow = crate::ip_stack::ports(src, dst);
        self.dispatch(flow, flow.dst, host, false, target, Inbound::V6{src, dst, mtu,socks:matches!(self.inbound,Inbound::Socks)}, data, cfg, net);
    }
    fn dispatch<N: Network>(&mut self, flow: Flow, endpoint: SocketAddrV4, host: String,
        fake: bool, target: Target, inbound: Inbound, data: &[u8], cfg: &Arc<Config>, net: Arc<N>) {
        while let Some(Ok(key)) = self.workers.try_join_next() {
            self.connections.remove(&key);
        }
        let v6 = match inbound { Inbound::V6 {src, dst, ..} => Some((src, dst)), _ => None };
        let (index, relay) = match target {
            Target::Direct => (None, Relay::Direct),
            Target::Reject => return,
            Target::Proxy(i) => {
                let node = &cfg.proxies[i];
                let Some(relay) = Relay::for_node(cfg, node, endpoint.port()) else {
                    return;
                };
                (Some(i), relay)
            }
        };
        let direct_fake = fake && matches!(relay, Relay::Direct);
        let shared = v6.is_none() && (direct_fake
            || (!fake
                && endpoint == flow.dst
                && !matches!(relay, Relay::Stream(crate::datagram::Codec::Length))));
        let use_domain = !matches!(relay, Relay::Stream(crate::datagram::Codec::Trojan)) ||
            index.is_some_and(|i|cfg.proxies[i].udp_remote_dns);
        let remote_name = v6.map(|(_,dst)|dst.ip().to_string()).or_else(|| (use_domain && fake
            && !matches!(
                relay,
                Relay::Direct | Relay::Stream(crate::datagram::Codec::Snell)
            ))
        .then(|| host.clone()));
        let key = SessionKey {
            v6,
            source: flow.src,
            fixed: (!shared).then_some(flow.dst),
            index,
            config_id: Arc::as_ptr(cfg) as usize,
        };
        let packet = Datagram {
            dst: endpoint,
            payload: data.to_vec(),
            reply_as: direct_fake.then_some(flow.dst),
        };
        if let Some(tx) = self.connections.get(&key) {
            let _ = tx.try_send(packet);
            return;
        }
        if self.connections.len() >= 256 {
            return;
        }
        let (src, dst) = v6.map(|(s,d)|(s.into(),d.into())).unwrap_or((flow.src.into(),flow.dst.into()));
        let (meter, stop) = crate::observe::Traffic::addresses(src, dst, cfg, target,
            if matches!(inbound, Inbound::Socks|Inbound::V6{socks:true,..}) { "Socks5" } else { "Tun" }, &host, "udp");
        let cfg = cfg.clone();
        let (tx, rx) = mpsc::channel(16);
        let _ = tx.try_send(packet);
        self.connections.insert(key, tx);
        let replies = self.returned.clone();
        let assoc = Association {
            flow,
            endpoint,
            shared,
            remote_name,
            replies,
            inbound,
            meter,
        };
        self.workers.spawn(async move {
            let transfer = async {
                match relay {
                    Relay::Mesh => {
                        let index=index.unwrap();
                        #[cfg(any(target_os="linux",windows))]
                        if v6.is_none() && crate::desktop::active(){return crate::desktop::overlay_datagrams(&cfg.proxies[index].name,&assoc,rx).await;}
                        crate::mesh_socket::udp(&cfg,index,&assoc,rx).await
                    }
                    Relay::Socks5 => {
                        socks5(&cfg, &cfg.proxies[index.unwrap()], net.as_ref(), &assoc, rx).await
                    }
                    Relay::Hysteria2 => {
                        crate::hysteria2::datagrams(
                            &cfg.proxies[index.unwrap()],
                            net.as_ref(),
                            &assoc,
                            rx,
                        )
                        .await
                    }
                    Relay::Shadowsocks => {
                        let p = &cfg.proxies[index.unwrap()];
                        p.ss.as_ref()
                            .ok_or(invalid("missing SS method"))?
                            .udp(&cfg, p, net.as_ref(), &assoc, rx)
                            .await
                    }
                    Relay::Stream(codec) => {
                        crate::datagram::run(&cfg, net.as_ref(), index.unwrap(), codec, &assoc, rx)
                            .await
                    }
                    Relay::Direct => direct(net, &assoc, rx).await,
                }
            };
            tokio::select! {
                result = transfer => if let Err(error) = result {
                    crate::observe::log("warning", &format!("UDP {}: {}",flow.dst,error));
                },
                _ = stop => {}
            }
            key
        });
    }
}
async fn direct<N: Network>(
    net: Arc<N>,
    assoc: &Association,
    mut outbound: mpsc::Receiver<Datagram>,
) -> io::Result<()> {
    if let Inbound::V6 { dst, .. } = assoc.inbound {
        let raw = std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0))?;
        raw.set_nonblocking(true)?;
        net.protect(crate::socket::handle(&raw))?;
        let socket = UdpSocket::from_std(raw)?;
        socket.connect(dst).await?;
        let mut buf = vec![0;65535];
        loop {
            tokio::select! {
                item=outbound.recv()=> match item {
                    Some(packet)=>{socket.send(&packet.payload).await?;assoc.meter.count(packet.payload.len(),true);}
                    None=>return Ok(())
                },
                size=socket.recv(&mut buf)=>assoc.deliver(assoc.endpoint,&buf[..size?]).await?,
                _=tokio::time::sleep(Duration::from_secs(60))=>return Ok(()),
            }
        }
    }
    let socket = protected_socket(net.as_ref())?;
    let mut aliases = HashMap::<SocketAddrV4, (SocketAddrV4, std::time::Instant)>::new();
    let mut buf = vec![0; 65535];
    loop {
        tokio::select! {
            data=outbound.recv()=>match data{
                Some(packet)=>{
                    socket.send_to(&packet.payload,packet.dst).await?;
                    if let Some(alias)=packet.reply_as {
                        if aliases.len() >= 1024 && !aliases.contains_key(&packet.dst) {
                            if let Some(oldest)=aliases.iter().min_by_key(|(_,(_,t))|*t).map(|(peer,_)|*peer) { aliases.remove(&oldest); }
                        }
                        aliases.insert(packet.dst,(alias,std::time::Instant::now()));
                    } else { aliases.remove(&packet.dst); }
                    assoc.meter.count(packet.payload.len(),true);
                },None=>break
            },
            result=socket.recv_from(&mut buf)=>{
                let (n,address)=result?;
                if let std::net::SocketAddr::V4(source)=address {
                    let alias=aliases.get(&source).filter(|(_,t)|t.elapsed()<Duration::from_secs(60)).map(|(address,_)|*address);
                    assoc.deliver_as(source,&buf[..n],alias).await?;
                }
            }
            _=tokio::time::sleep(Duration::from_secs(60))=>break,
        }
    }
    Ok(())
}

async fn socks5(
    cfg: &Config,
    node: &Proxy,
    net: &impl Network,
    assoc: &Association,
    mut outbound: mpsc::Receiver<Datagram>,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, BufReader};
    let (mut control, socket) = tokio::time::timeout(Duration::from_secs(10), async {
        let addr = node_address(cfg, node, net).await?;
        let dial = || async {
            let tcp = tokio::net::TcpSocket::new_v4()?;
            net.protect(crate::socket::handle(&tcp))?;
            Ok::<crate::transport::BoxStream, io::Error>(Box::new(tcp.connect(addr.into()).await?))
        };
        let mut wire = dial().await?;
        if let Some(tls) = &node.transport {
            if let Some(ech) = &tls.ech {
                let encrypted = tls.encrypted(ech.mode(cfg, net).await?)?;
                wire = match encrypted.connect(wire).await {
                    Ok(wire) => wire,
                    Err(err) => {
                        let Some(retry) = crate::ech::retry(&err) else {
                            return Err(err);
                        };
                        ech.remember(&retry);
                        tls.encrypted(retry)?.connect(dial().await?).await?
                    }
                };
            } else {
                wire = tls.connect(wire).await?;
            }
        }
        let mut control = BufReader::new(node.carrier.open(wire).await?);
        let (address, port) = crate::relay::socks(
            &mut control,
            node,
            3,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            None,
        )
        .await?;
        if port == 0 {
            return Err(invalid("SOCKS5 server did not return a UDP relay port"));
        }
        let ip = address
            .filter(|ip| !ip.is_unspecified())
            .unwrap_or(*addr.ip());
        let socket = protected_socket(net)?;
        socket.connect(SocketAddrV4::new(ip, port)).await?;
        Ok::<_, io::Error>((control, socket))
    })
    .await??;
    let mut buffer = vec![0; 65535];
    let mut byte = [0; 1];
    loop {
        tokio::select! {
            out=outbound.recv()=>{let Some(packet)=out else{break};
                let addr=crate::datagram::socks_address(packet.dst,assoc.remote_name.as_deref())?;
                if packet.payload.len()+3+addr.len()>65507 {continue;}
                let mut wire=vec![0,0,0];wire.extend(addr);wire.extend_from_slice(&packet.payload);
                socket.send(&wire).await?;assoc.meter.count(packet.payload.len(),true);
            },
            n=socket.recv(&mut buffer)=>{
                let n=n?;if n>=4 && buffer[..3]==[0,0,0] {
                    if let Some((source,offset))=assoc.socks_source(&buffer[3..n]) {
                        assoc.deliver(source,&buffer[3+offset..n]).await?;
                    }
                }
            },
            closed=control.read(&mut byte)=>{closed?;break;},
            _=tokio::time::sleep(Duration::from_secs(60))=>break,
        }
    }
    Ok(())
}
