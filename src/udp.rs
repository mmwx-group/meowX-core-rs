mod pending;
mod reject;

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
// Allow a scheduling burst without letting a slow uplink accumulate unbounded payloads.
// The process-wide budget is charged before copying and released with the datagram.
const ASSOCIATION_BURST: usize = 128;
const SNELL_V6_BURST: usize = 512;
static QUEUED_BYTES: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(if crate::runtime::low_memory() { 4 << 20 } else { 16 << 20 })));
static QUEUE_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(crate) fn queue_drops() -> u64 {
    QUEUE_DROPS.load(std::sync::atomic::Ordering::Relaxed)
}
pub(crate) struct Datagram {
    _budget: tokio::sync::OwnedSemaphorePermit,
    pub dst: SocketAddrV4,
    pub payload: Vec<u8>,
    pub reply_as: Option<SocketAddrV4>,
}
#[derive(Clone, Copy)]
enum Inbound {
    Carrier(std::net::SocketAddr),
    NamedCarrier,
    #[cfg(all(target_os = "linux", feature = "gateway"))]
    TProxy(u16),
    Tun {
        mtu: usize,
    },
    Socks,
    V6 {
        src: SocketAddrV6,
        dst: SocketAddrV6,
        remote: SocketAddrV6,
        mtu: usize,
        socks: bool,
    },
}
impl Inbound {
    fn frames(self, flow: Flow, body: &[u8]) -> Vec<Vec<u8>> {
        match self {
            Self::Carrier(_) | Self::NamedCarrier => vec![body.to_vec()],
            #[cfg(all(target_os = "linux", feature = "gateway"))]
            Self::TProxy(_) => vec![crate::gateway::udp_reply(flow, body)],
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
    pub meter: Meter,
}
pub(crate) struct Meter(Option<crate::observe::Traffic>);
impl Meter {
    pub fn count(&self, n: usize, up: bool) {
        if let Some(t) = &self.0 {
            t.count(n, up);
        }
    }
}
impl Association {
    pub fn destination6(&self) -> Option<SocketAddrV6> {
        match self.inbound {
            Inbound::V6 { remote, .. } | Inbound::Carrier(std::net::SocketAddr::V6(remote)) => {
                Some(remote)
            }
            _ => None,
        }
    }
    pub fn named_reply(&self, port: u16) -> Option<SocketAddrV4> {
        (self.remote_name.is_some() && self.endpoint.port() == port).then_some(self.endpoint)
    }
    pub fn v4_reply(&self, source: SocketAddrV4) -> Option<SocketAddrV4> {
        if matches!(self.inbound, Inbound::NamedCarrier) {
            return self.named_reply(source.port());
        }
        if let Inbound::Carrier(expected) = self.inbound {
            return (expected == std::net::SocketAddr::V4(source)).then_some(source);
        }
        Some(source)
    }
    pub fn v6_reply(&self, ip: &[u8], port: u16) -> Option<SocketAddrV4> {
        if let Inbound::Carrier(expected) = self.inbound {
            let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(ip).ok()?);
            return (expected == std::net::SocketAddr::from((ip, port))).then_some(self.endpoint);
        }
        self.named_reply(port)
    }
    pub fn domain_reply(&self, name: &[u8], port: u16) -> Option<SocketAddrV4> {
        if matches!(self.inbound, Inbound::Carrier(_)) || (matches!(self.inbound, Inbound::NamedCarrier) &&
            !self.remote_name.as_ref().is_some_and(|h| h.as_bytes().eq_ignore_ascii_case(name))) {
            return None;
        }
        self.named_reply(port)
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
            self.v4_reply(SocketAddrV4::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[1..5]).ok()?),
                port,
            ))?
        } else if bytes[0] == 4 {
            self.v6_reply(&bytes[1..17], port)?
        } else {
            self.domain_reply(&bytes[2..end],port)?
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
            && !(self.remote_name.is_some()
                && !matches!(self.inbound, Inbound::Carrier(_))
                && source.port() == self.endpoint.port())
        {
            return Ok(());
        }
        let ip = source.ip();
        if source.port() == 0
            || ip.is_multicast()
            || (ip.is_unspecified() && self.destination6().is_none())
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
    Xwan,
    Mesh,
    Direct,
}
impl Relay {
    fn for_node(_cfg: &Config, node: &Proxy, port: u16) -> Option<Self> {
        Some(match node.kind {
            _ if node.smux.as_ref().is_some_and(|m| !m.only_tcp) => {
                Relay::Stream(crate::datagram::Codec::Singmux)
            }
            Kind::Wireguard | Kind::Tailscale if node.udp => Relay::Mesh,
            Kind::Hysteria2 => Relay::Hysteria2,
            Kind::Xwan => Relay::Xwan,
            Kind::Socks5 if node.udp && node.xhttp.is_none() => Relay::Socks5,
            Kind::Ss if node.udp && node.shadow_tls.is_none() => {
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
    node.kind.is_mesh() || Relay::for_node(cfg, node, 0).is_some()
}
/// UDP 会话多久没有收发就结束
const IDLE: Duration = Duration::from_secs(60);
/// UDP 会话的空闲计时。以前每处转发循环在 select! 里写 `sleep(60s)`，每收发一个包就新建、注册、再注销一个定时器；
/// QUIC 视频、游戏、通话时每秒上千个包，是一笔持续的开销。现在每个会话只有一个定时器：每个包只置一个标记，
/// 定时器到期时看标记——期间有过收发就清掉标记再等一轮，没有才算空闲。因此实际的空闲时限在 1 到 2 个周期之间。
pub(crate) struct Idle {
    timer: std::pin::Pin<Box<tokio::time::Sleep>>,
    touched: bool,
}
impl Idle {
    pub(crate) fn new() -> Self {
        Self { timer: Box::pin(tokio::time::sleep(IDLE)), touched: false }
    }
    /// 会话有过收发
    pub(crate) fn touch(&mut self) {
        self.touched = true;
    }
    /// 连续一个周期以上没有 touch 时返回。可以放在 select! 里反复等，被取消不丢状态
    pub(crate) async fn expired(&mut self) {
        loop {
            self.timer.as_mut().await;
            if !self.touched {
                return;
            }
            self.touched = false;
            self.timer.as_mut().reset(tokio::time::Instant::now() + IDLE);
        }
    }
}
/// 走 UDP 的节点的地址：入口覆盖 → hosts → 字面量 → 节点解析，IPv6 开着时也可能是 IPv6（见 relay::node_ips）
pub(crate) async fn node_address(
    cfg: &Config,
    node: &Proxy,
    net: &impl Network,
) -> io::Result<std::net::SocketAddr> {
    let port = node.dial_port()?;
    Ok((crate::relay::node_ip(cfg, &node.server, port, net).await?, port).into())
}
pub(crate) async fn node_socket(
    cfg: &Arc<Config>,
    node: &Proxy,
    net: &impl Network,
) -> io::Result<PacketSocket> {
    let parent = cfg.packet_parent(node)?;
    let addr = node_address(cfg, node, net).await?;
    packet_socket(cfg, parent, addr, net).await
}
pub(crate) enum PacketSocket {
    Direct(UdpSocket),
    Via {
        out: mpsc::Sender<Vec<u8>>,
        incoming: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
        job: tokio::task::JoinHandle<()>,
    },
}
impl Drop for PacketSocket {
    fn drop(&mut self) {
        if let Self::Via { job, .. } = self {
            job.abort();
        }
    }
}
impl PacketSocket {
    pub async fn send(&self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Direct(sock) => sock.send(bytes).await,
            Self::Via { out, .. } => {
                out.send(bytes.to_vec())
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                Ok(bytes.len())
            }
        }
    }
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(sock) => sock.recv(buf).await,
            Self::Via { incoming, .. } => {
                let data = incoming
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or(io::ErrorKind::UnexpectedEof)?;
                if data.len() > buf.len() {
                    return Err(invalid("oversized datagram from dialer"));
                }
                buf[..data.len()].copy_from_slice(&data);
                Ok(data.len())
            }
        }
    }
}
pub(crate) fn packet_socket<'a, N: Network>(
    cfg: &'a Arc<Config>,
    parent: Target,
    endpoint: std::net::SocketAddr,
    net: &'a N,
) -> futures_util::future::BoxFuture<'a, io::Result<PacketSocket>> {
    packet_channel(cfg,parent,endpoint,None,net)
}

pub(crate) fn can_name(cfg: &Config, node: &Proxy, port: u16) -> bool {
    !matches!(Relay::for_node(cfg,node,port), None | Some(Relay::Direct | Relay::Mesh | Relay::Stream(crate::datagram::Codec::Snell)))
}

pub(crate) fn packet_channel<'a, N: Network>(
    cfg: &'a Arc<Config>, parent: Target, endpoint: std::net::SocketAddr, name: Option<String>, net: &'a N,
) -> futures_util::future::BoxFuture<'a, io::Result<PacketSocket>> {
    Box::pin(async move {
        if matches!(parent, Target::Direct) {
            if name.is_some() { return Err(invalid("named channel requires a proxy")); }
            let sock = protected_socket_to(net, endpoint.ip())?;
            sock.connect(endpoint).await?;
            return Ok(PacketSocket::Direct(sock));
        }
        let Target::Proxy(index) = parent else {
            return Err(invalid("UDP dialer rejected"));
        };
        if !supported(cfg, &cfg.proxies[index]) {
            return Err(invalid("selected dialer cannot carry datagrams"));
        }
        if name.is_some() && !can_name(cfg,&cfg.proxies[index],endpoint.port()) {
            return Err(invalid("selected UDP dialer requires an IP address"));
        }
        let inbound = if name.is_some() { Inbound::NamedCarrier } else { Inbound::Carrier(endpoint) };
        let host = name.unwrap_or_default();
        let destination = match endpoint {
            std::net::SocketAddr::V4(ip) => ip,
            std::net::SocketAddr::V6(ip) => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, ip.port()),
        };
        let (mut hub, incoming) = Hub::with_inbound(inbound);
        let cfg = cfg.clone();
        let net = Arc::new(net.clone());
        let (out, mut from_caller) = mpsc::channel::<Vec<u8>>(16);
        let job = tokio::spawn(async move {
            let flow = Flow {
                src: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                dst: destination,
            };
            loop {
                tokio::select! {
                    item=from_caller.recv()=>match item{
                        None=>break,Some(bytes)=>{hub.dispatch(flow,destination,host.clone(),false,parent.into(),inbound,&bytes,&cfg,net.clone());if hub.workers.is_empty(){break;}}
                    },
                    _=hub.workers.join_next(),if !hub.workers.is_empty()=>break
                }
            }
        });
        Ok(PacketSocket::Via {
            out,
            incoming: tokio::sync::Mutex::new(incoming),
            job,
        })
    })
}
/// 发往 [ip] 的直连 UDP socket：按地址族开 v4 / v6，绑物理网卡
pub(crate) fn protected_socket_to(net: &impl Network, ip: std::net::IpAddr) -> io::Result<UdpSocket> {
    let raw = std::net::UdpSocket::bind(if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })?;
    raw.set_nonblocking(true)?;
    net.protect_to(crate::socket::handle(&raw), ip)?;
    UdpSocket::from_std(raw)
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
    pending4: pending::Pending,
    pending6: HashMap<(SocketAddrV6, SocketAddrV6), mpsc::Sender<Vec<u8>>>,
    resolving6: JoinSet<(SocketAddrV6, SocketAddrV6)>,
    returned: mpsc::Sender<Vec<u8>>,
    inbound: Inbound,
}
impl Hub {
    pub fn new(mtu: usize) -> (Self, mpsc::Receiver<Vec<u8>>) {
        Self::with_inbound(Inbound::Tun { mtu })
    }
    #[cfg(all(target_os = "linux", feature = "gateway"))]
    pub(crate) fn tproxy(port: u16) -> (Self, mpsc::Receiver<Vec<u8>>) {
        Self::with_inbound(Inbound::TProxy(port))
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
                pending4: Default::default(),
                pending6:Default::default(),resolving6:JoinSet::new(),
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
        let kind = if matches!(self.inbound, Inbound::Socks) {
            "Socks5"
        } else {
            "Tun"
        };
        let mut facts =
            crate::flow_context::Facts::new(crate::flow_context::source(flow.src.into()), flow.dst.into(), true, kind);
        #[cfg(all(target_os = "linux", feature = "gateway"))]
        if let Inbound::TProxy(port) = self.inbound {
            facts.inbound = "TProxy";
            facts.port = port;
        }
        if matches!(self.inbound, Inbound::Socks) {
            let _ = crate::flow_context::INBOUND.try_with(|parent| {
                facts.port = parent.port;
                facts.user.clone_from(&parent.user);
            });
        }
        crate::flow_context::INBOUND.sync_scope(facts, || self.send_v4(flow, data, cfg, net, name))
    }
    fn send_v4<N: Network>(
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
            Ok(Some((host, Some(ip)))) => {
                endpoint.set_ip(ip);
                (host, false, true)
            }
            // 先尝试只按域名分流。拒绝的连接无需查 DNS；确实需要 IP 时保留首批报文。
            Ok(Some((host, None))) => {
                let port = flow.dst.port();
                let unresolved = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
                let target = cfg.decide_http(flow.src, unresolved, true, &host, None, false, false);
                if let Some(decision) = target {
                    let needs_ip = match decision.target {
                        Target::Direct | Target::Pass => true,
                        Target::Reject | Target::Drop => false,
                        Target::Proxy(i) => {
                            let node = &cfg.proxies[i];
                            match Relay::for_node(cfg, node, port) {
                                Some(Relay::Direct | Relay::Stream(crate::datagram::Codec::Snell)) => true,
                                Some(Relay::Stream(crate::datagram::Codec::Trojan)) => !node.udp_remote_dns,
                                _ => false,
                            }
                        }
                    };
                    if !needs_ip {
                        self.dispatch(flow, flow.dst, host, true, decision, self.inbound, data, cfg, net);
                        return;
                    }
                }
                self.pending4.push(flow, host, data, cfg, net);
                return;
            }
            Ok(None) if name.is_some() => (name.unwrap().to_owned(), false, false),
            Ok(None) => (
                crate::dns::name(*flow.dst.ip()).unwrap_or_default(),
                true,
                false,
            ),
        };
        let host = if fake {
            host
        } else {
            cfg.sniffer
                .datagram(flow.src.into(), flow.dst.into(), &host, data)
                .unwrap_or(host)
        };
        let target = cfg
            .decide_http(flow.src, endpoint, true, &host, None, original_ip, true)
            .unwrap_or_else(|| Target::Reject.into());
        self.dispatch(flow, endpoint, host, fake, target, self.inbound, data, cfg, net);
    }
    pub fn send_v6<N: Network>(
        &mut self,
        src: SocketAddrV6,
        dst: SocketAddrV6,
        data: &[u8],
        cfg: &Arc<Config>,
        net: Arc<N>,
        mtu: usize,
    ) {
        match crate::fake_ip::resolve6(*dst.ip()) {
            Err(_) => return,
            Ok(Some((host, real))) => {
                while let Some(Ok(key)) = self.resolving6.try_join_next() {
                    self.pending6.remove(&key);
                }
                if let Some(tx) = self.pending6.get(&(src, dst)) {
                    let _ = tx.try_send(data.to_vec());
                    return;
                }
                let socks = matches!(self.inbound, Inbound::Socks);
                let kind = if socks { "Socks5" } else { "Tun" };
                // 不把假地址交给 no-resolve 规则。域名已经能作决定时只选一次节点。
                let first = if real.is_none() {
                    let facts = crate::flow_context::Facts::new(src.into(), dst.into(), true, kind);
                    let bare = SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, dst.port(), 0, 0);
                    crate::flow_context::INBOUND.sync_scope(facts, || {
                        cfg.decide_named6(src, bare, true, &host, false)
                    })
                } else {
                    None
                };
                if let Some(decision) = &first {
                    let reject = match decision.target {
                        Target::Drop => return,
                        Target::Reject => true,
                        Target::Proxy(i) => Relay::for_node(cfg, &cfg.proxies[i], dst.port()).is_none(),
                        _ => false,
                    };
                    if reject {
                        let inbound = Inbound::V6 { src, dst, remote: dst, mtu, socks };
                        return inbound.reject(&self.returned, crate::ip_stack::ports(src, dst), data);
                    }
                }
                if self.pending6.len() >= 128 {
                    return;
                }
                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
                let _ = tx.try_send(data.to_vec());
                self.pending6.insert((src, dst), tx);
                let cfg = cfg.clone();
                let returned = self.returned.clone();
                let epoch = crate::dns::network_epoch();
                let task = async move {
                    let real = match real {
                        Some(v) => v,
                        None => match crate::dns::direct6(&cfg, &host, &*net).await {
                            Ok(v) => {
                                crate::fake_ip::remember6(*dst.ip(), &host, v, epoch);
                                v
                            }
                            Err(_) => return (src, dst),
                        },
                    };
                    let remote = SocketAddrV6::new(real, dst.port(), 0, 0);
                    let Some(decision) = first.or_else(|| cfg.decide_named6(src, remote, true, &host, true)) else {
                        return (src, dst);
                    };
                    let inbound = Inbound::V6 {
                        src,
                        dst,
                        remote,
                        mtu,
                        socks,
                    };
                    let (mut inner, _unused) = Self::with_inbound(inbound);
                    inner.returned = returned;
                    let flow = crate::ip_stack::ports(src, dst);
                    loop {
                        tokio::select! {
                            item=rx.recv()=>match item{
                                Some(bytes)=>{inner.dispatch(flow,flow.dst,host.clone(),false,decision.clone(),inbound,&bytes,&cfg,net.clone());if inner.workers.is_empty(){break}},
                                None=>break
                            },
                            _=inner.workers.join_next(),if !inner.workers.is_empty()=>break,
                        }
                    }
                    (src, dst)
                };
                self.resolving6.spawn(
                    crate::flow_context::Facts::new(
                        src.into(),
                        dst.into(),
                        true,
                        if socks { "Socks5" } else { "Tun" },
                    )
                    .scope(task),
                );
                return;
            }
            Ok(None) => {}
        }
        let kind = if matches!(self.inbound, Inbound::Socks) {
            "Socks5"
        } else {
            "Tun"
        };
        crate::flow_context::INBOUND.sync_scope(
            crate::flow_context::Facts::new(src.into(), dst.into(), true, kind),
            || {
        let host = crate::dns::remembered((*dst.ip()).into()).unwrap_or_default();
                let host = cfg
                    .sniffer
                    .datagram(src.into(), dst.into(), &host, data)
                    .unwrap_or(host);
                let target = cfg.decide_v6(src, dst, true, &host);
        let flow = crate::ip_stack::ports(src, dst);
                self.dispatch(
                    flow,
                    flow.dst,
                    host,
                    false,
                    target,
                    Inbound::V6 {
                        src,
                        dst,
                        remote: dst,
                        mtu,
                        socks: matches!(self.inbound, Inbound::Socks),
                    },
                    data,
                    cfg,
                    net,
                );
            },
        );
    }
    fn dispatch<N: Network>(
        &mut self,
        flow: Flow,
        endpoint: SocketAddrV4,
        host: String,
        fake: bool,
        decision: crate::config::Decision,
        inbound: Inbound,
        data: &[u8],
        cfg: &Arc<Config>,
        net: Arc<N>,
    ) {
        while let Some(Ok(key)) = self.workers.try_join_next() {
            self.connections.remove(&key);
        }
        let v6 = match inbound { Inbound::V6 {src, dst, ..} => Some((src, dst)), _ => None };
        let (index, relay) = match decision.target {
            Target::Direct | Target::Pass => (None, Relay::Direct),
            Target::Drop => return,
            Target::Reject => return inbound.reject(&self.returned, flow, data),
            Target::Proxy(i) => {
                let node = &cfg.proxies[i];
                let Some(relay) = Relay::for_node(cfg, node, endpoint.port()) else {
                    return inbound.reject(&self.returned, flow, data);
                };
                (Some(i), relay)
            }
        };
        let direct_fake = fake && matches!(relay, Relay::Direct);
        // A transparent reply must be tied to a destination requested by this client.
        let shared = matches!(inbound, Inbound::Tun { .. } | Inbound::Socks)
            && v6.is_none()
            && (direct_fake
                || (!fake
                    && endpoint == flow.dst
                    && !matches!(relay, Relay::Stream(crate::datagram::Codec::Length))));
        let use_domain = !matches!(relay, Relay::Stream(crate::datagram::Codec::Trojan))
            || index.is_some_and(|i| cfg.proxies[i].udp_remote_dns);
        let remote_name = match inbound {
            Inbound::NamedCarrier => Some(host.clone()),
            Inbound::V6 { remote, .. } | Inbound::Carrier(std::net::SocketAddr::V6(remote)) => {
                Some(remote.ip().to_string())
            }
            _ if use_domain
                && fake
                && !matches!(
                    relay,
                    Relay::Direct | Relay::Stream(crate::datagram::Codec::Snell)
                ) =>
            {
                Some(host.clone())
            }
            _ => None,
        };
        let key = SessionKey {
            v6,
            source: flow.src,
            fixed: (!shared).then_some(flow.dst),
            index,
            config_id: Arc::as_ptr(cfg) as usize,
        };
        if self.connections.get(&key).is_some_and(|tx| tx.capacity() == 0) {
            QUEUE_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        let Ok(budget) = QUEUED_BYTES.clone().try_acquire_many_owned(data.len().max(1) as u32) else {
            QUEUE_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        };
        let packet = Datagram {
            _budget: budget,
            dst: endpoint,
            payload: data.to_vec(),
            reply_as: direct_fake.then_some(flow.dst),
        };
        if let Some(tx) = self.connections.get(&key) {
            let _ = tx.try_send(packet);
            return;
        }
        let limit = match inbound {
            #[cfg(all(target_os = "linux", feature = "gateway"))]
            Inbound::TProxy(_) => crate::socket::flow_limit().min(8192),
            _ => 256,
        };
        if self.connections.len() >= limit {
            return;
        }
        let (src, dst) = v6.map(|(s,d)|(s.into(),d.into())).unwrap_or((flow.src.into(),flow.dst.into()));
        let record = (!matches!(inbound, Inbound::Carrier(_) | Inbound::NamedCarrier)).then(|| {
            crate::observe::Traffic::addresses(
                src,
                dst,
                cfg,
                decision,
                match inbound {
                    Inbound::Socks | Inbound::V6 { socks: true, .. } => "Socks5",
                    #[cfg(all(target_os = "linux", feature = "gateway"))]
                    Inbound::TProxy(_) => "TProxy",
                    _ => "Tun",
                },
                &host,
                "udp",
            )
        });
        let (meter, stop) = record.unzip();
        let stop = async move {
            if let Some(stop) = stop {
                let _ = stop.await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let cfg = cfg.clone();
        let burst = match (relay, index) {
            (Relay::Stream(crate::datagram::Codec::Snell), Some(i))
                if cfg.proxies[i].version == Some(6) =>
            {
                SNELL_V6_BURST
            }
            _ => ASSOCIATION_BURST,
        };
        let (tx, rx) = mpsc::channel(burst);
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
            meter: Meter(meter),
        };
        self.workers.spawn(async move {
            let transfer = async {
                match relay {
                    Relay::Mesh => {
                        let index = index.unwrap();
                        #[cfg(any(target_os = "linux", windows))]
                        if assoc.destination6().is_none() && crate::desktop::active() {
                            return crate::desktop::overlay_datagrams(
                                &cfg.proxies[index].name,
                                &assoc,
                                rx,
                            )
                            .await;
                        }
                        crate::mesh_socket::udp(&cfg, index, &assoc, rx).await
                    }
                    Relay::Socks5 => {
                        socks5(&cfg, &cfg.proxies[index.unwrap()], net.as_ref(), &assoc, rx).await
                    }
                    Relay::Hysteria2 => {
                        crate::hysteria2::datagrams(
                            &cfg,
                            &cfg.proxies[index.unwrap()],
                            net.as_ref(),
                            &assoc,
                            rx,
                        )
                        .await
                    }
                    Relay::Xwan => {
                        let node = &cfg.proxies[index.unwrap()];
                        crate::xwan::datagrams(&cfg, node, net.as_ref(), &assoc, rx).await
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
                biased;
                _ = cfg.retired.cancelled() => {},
                _ = stop => {},
                result = transfer => if let Err(error) = result {
                    crate::observe::log("warning", &format!("UDP {}: {}",flow.dst,error));
                },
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
    if let Inbound::V6 { remote: dst, .. } = assoc.inbound {
        let raw = std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0))?;
        raw.set_nonblocking(true)?;
        net.protect(crate::socket::handle(&raw))?;
        let socket = UdpSocket::from_std(raw)?;
        socket.connect(dst).await?;
        let mut buf = vec![0;65535];
        let mut idle = crate::udp::Idle::new();
        loop {
            idle.touch();
            tokio::select! {
                item=outbound.recv()=> match item {
                    Some(packet)=>{socket.send(&packet.payload).await?;assoc.meter.count(packet.payload.len(),true);}
                    None=>return Ok(())
                },
                size=socket.recv(&mut buf)=>assoc.deliver(assoc.endpoint,&buf[..size?]).await?,
                _=idle.expired()=>return Ok(()),
            }
        }
    }
    let socket = protected_socket(net.as_ref())?;
    let mut aliases = HashMap::<SocketAddrV4, (SocketAddrV4, std::time::Instant)>::new();
    let mut buf = vec![0; 65535];
    let mut idle = crate::udp::Idle::new();
    loop {
        idle.touch();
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
            _=idle.expired()=>break,
        }
    }
    Ok(())
}

async fn socks5(
    cfg: &Arc<Config>,
    node: &Proxy,
    net: &impl Network,
    assoc: &Association,
    mut outbound: mpsc::Receiver<Datagram>,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, BufReader};
    let (mut control, socket) = tokio::time::timeout(Duration::from_secs(10), async {
        let addr = node_address(cfg, node, net).await?;
        let parent=cfg.packet_parent(node)?;
        let dial = || async {
            if let Target::Proxy(_)=parent{
                let (dst,literal)=crate::relay::hop_target(addr.ip(),addr.port());
                let (cfg,net)=(cfg.clone(),net.clone());let flow=Flow{src:assoc.flow.src,dst};
                return Ok(crate::carrier::pipe(move|inner|async move{
                    crate::relay::forward(crate::observe::Metered::hop(inner),flow,&cfg,&net,parent,crate::relay::Command::Tcp(literal.as_deref()),Vec::new()).await
                }));
            }
            let tcp = if addr.is_ipv6() { tokio::net::TcpSocket::new_v6()? } else { tokio::net::TcpSocket::new_v4()? };
            net.protect_to(crate::socket::handle(&tcp), addr.ip())?;
            Ok::<crate::transport::BoxStream, io::Error>(Box::new(tcp.connect(addr).await?))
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
            .map(std::net::IpAddr::V4)
            .unwrap_or(addr.ip());
        let socket = packet_socket(cfg, parent, (ip, port).into(), net).await?;
        Ok::<_, io::Error>((control, socket))
    })
    .await??;
    let mut buffer = vec![0; 65535];
    let mut byte = [0; 1];
    let mut idle = crate::udp::Idle::new();
    loop {
        idle.touch();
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
            _=idle.expired()=>break,
        }
    }
    Ok(())
}

/// 走 UDP 的节点（SS / SOCKS5 / Mieru 的 UDP 都从 node_address 拿地址）解析节点域名用哪个解析器
#[cfg(test)]
mod node_address_tests {
    use super::*;
    use crate::dns::node_fixture::{scenarios, HOST};

    #[tokio::test]
    async fn udp_node_address_resolves_through_the_node_resolver() {
        let good = Ipv4Addr::new(10, 0, 7, 1);
        for case in scenarios(Some(good), None).await {
            let cfg = case.config(serde_json::json!([
                {"name":"udp-node","type":"socks5","udp":true,"server":HOST,"port":1080}
            ]));
            let addr = node_address(&cfg, &cfg.proxies[0], &case.net).await.unwrap();
            assert_eq!(addr, SocketAddrV4::new(good, 1080).into(), "{}", case.label);
            case.check(false);
        }
    }
}

#[cfg(test)]
mod packet_chain_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    /// SOCKS controls and relay ports are separate listeners. All traffic stays on loopback.
    async fn peer(exit: bool) -> (SocketAddrV4, Arc<AtomicUsize>) {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = udp.local_addr().unwrap().port();
        let data = udp.clone();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            loop {
                let Ok((n, from)) = data.recv_from(&mut buf).await else {
                    break;
                };
                if n < 10 || buf[..4] != [0, 0, 0, 1] {
                    continue;
                }
                seen.fetch_add(1, Ordering::Relaxed);
                if exit {
                    let mut reply = buf[..10].to_vec();
                    reply.extend_from_slice(b"reply:");
                    reply.extend_from_slice(&buf[10..n]);
                    data.send_to(&reply, from).await.unwrap();
                } else {
                    let dst = SocketAddrV4::new(
                        Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]),
                        u16::from_be_bytes([buf[8], buf[9]]),
                    );
                    assert!(dst.ip().is_loopback());
                    let outgoing = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    outgoing.connect(dst).await.unwrap();
                    outgoing.send(&buf[10..n]).await.unwrap();
                    let mut tmp = [0; 2048];
                    let size = outgoing.recv(&mut tmp).await.unwrap();
                    let mut reply = buf[..10].to_vec();
                    reply.extend_from_slice(&tmp[..size]);
                    data.send_to(&reply, from).await.unwrap();
                }
            }
        });
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listen.local_addr().unwrap().port());
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listen.accept().await {
                tokio::spawn(async move {
                    let mut greeting = [0; 3];
                    conn.read_exact(&mut greeting).await.unwrap();
                    conn.write_all(&[5, 0]).await.unwrap();
                    let mut head = [0; 10];
                    conn.read_exact(&mut head).await.unwrap();
                    assert_eq!(head[3], 1);
                    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
                    reply.extend(port.to_be_bytes());
                    if head[1] == 1 {
                        let dst = SocketAddrV4::new(
                            Ipv4Addr::new(head[4], head[5], head[6], head[7]),
                            u16::from_be_bytes([head[8], head[9]]),
                        );
                        assert!(dst.ip().is_loopback());
                        let mut next = tokio::net::TcpStream::connect(dst).await.unwrap();
                        conn.write_all(&reply).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut conn, &mut next).await;
                    } else {
                        assert_eq!(head[1], 3);
                        conn.write_all(&reply).await.unwrap();
                        let _ = conn.read_u8().await;
                    }
                });
            }
        });
        (address, count)
    }
    #[tokio::test]
    async fn mieru_datagram_handshake_uses_the_selected_front_group() {
        let (front, front_count) = peer(false).await;
        let endpoint = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = serde_json::json!({
            "proxies": [
                {"name":"front", "type":"socks5", "udp":true, "server":"127.0.0.1", "port":front.port()},
                {"name":"exit", "type":"mieru", "transport":"UDP", "username":"test", "password":"test",
                 "server":"127.0.0.1", "port":endpoint.local_addr().unwrap().port(), "dialer-proxy":"front group"}
            ],
            "proxy-groups": [{"name":"front group", "type":"select", "proxies":["front"]}],
            "rules":["MATCH,exit"]
        });
        let cfg = Arc::new(Config::parse(&serde_json::to_vec(&config).unwrap()).unwrap());
        let flow = Flow {
            src: "127.0.0.1:12345".parse().unwrap(),
            dst: "127.0.0.1:80".parse().unwrap(),
        };
        let (_app, relay) = tokio::io::duplex(4096);
        let forward = crate::relay::forward(
            crate::observe::Metered::hop(relay), flow, &cfg, &crate::ingress::SystemNet,
            cfg.target("exit").unwrap(), crate::relay::Command::Tcp(None), Vec::new(),
        );
        let mut packet = [0; 2048];
        tokio::select! {
            res = forward => panic!("Mieru handshake ended early: {res:?}"),
            res = tokio::time::timeout(Duration::from_secs(5), endpoint.recv_from(&mut packet)) => {
                let (n, sender) = res.unwrap().unwrap();
                assert!(n >= 72 && sender.ip().is_loopback());
                assert!(front_count.load(Ordering::Relaxed) > 0);
                endpoint.send_to(b"ack", sender).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn two_socks_nodes_carry_both_control_and_udp_reply() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let (front, front_count) = peer(false).await;
        let (exit, exit_count) = peer(true).await;
        let config = serde_json::json!({"proxies":[{"type":"socks5","name":"a","server":"127.0.0.1","port":front.port(),"udp":true},
            {"type":"socks5","name":"b","server":"127.0.0.1","port":exit.port(),"udp":true,"dialer-proxy":"a"}],"rules":["MATCH,b"]});
        let cfg = Arc::new(Config::parse(&serde_json::to_vec(&config).unwrap()).unwrap());
        let net = Arc::new(crate::ingress::SystemNet);
        let (mut hub, mut rx) = Hub::new(1500);
        let flow = Flow {
            src: "10.10.0.11:2345".parse().unwrap(),
            dst: "192.0.2.67:4321".parse().unwrap(),
        };
        hub.send(flow, b"first", &cfg, net);
        let reply = tokio::time::timeout(Duration::from_secs(4), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[28..], b"reply:first");
        assert_eq!(front_count.load(Ordering::Relaxed), 1);
        assert_eq!(exit_count.load(Ordering::Relaxed), 1);
    }
}

#[cfg(test)]
mod tests;
