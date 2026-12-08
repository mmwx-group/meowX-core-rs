//! Authenticated IP forwarding for standalone WireGuard and Tailscale peers.
use crate::{
    config::{invalid, Config, Kind, Target},
    nat::{checksum, word, Flow},
    relay::Network,
    udp_batch::{Batch, RECEIVE_BUFFER},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use ipnet::IpNet;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};

#[derive(Default, Deserialize, PartialEq)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Options {
    pub ip: Option<String>,
    pub ipv6: Option<String>,
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    #[serde(alias = "preshared-key")]
    pub pre_shared_key: Option<String>,
    pub allowed_ips: Option<Vec<IpNet>>,
    pub mtu: Option<u16>,
    pub persistent_keepalive: Option<u16>,
    #[serde(deserialize_with = "reserved_bytes")]
    pub reserved: Option<[u8; 3]>,
}
fn reserved_bytes<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<[u8; 3]>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Reserved {
        List(Vec<u8>),
        Base64(String),
    }
    let bytes = match Option::<Reserved>::deserialize(de)? {
        None => return Ok(None),
        Some(Reserved::List(bytes)) => bytes,
        Some(Reserved::Base64(s)) => STANDARD
            .decode(s.trim())
            .map_err(serde::de::Error::custom)?,
    };
    if bytes.is_empty() {
        return Ok(None);
    }
    bytes
        .try_into()
        .map(Some)
        .map_err(|_| serde::de::Error::custom("WireGuard reserved requires three bytes"))
}

fn key(s: Option<&str>) -> io::Result<[u8; 32]> {
    let bytes = STANDARD
        .decode(s.ok_or(invalid("missing WireGuard key"))?)
        .map_err(|_| invalid("invalid WireGuard key"))?;
    let k: [u8; 32] = bytes
        .try_into()
        .map_err(|_| invalid("invalid WireGuard key size"))?;
    if k == [0; 32] {
        return Err(invalid("invalid all-zero WireGuard key"));
    }
    Ok(k)
}
#[derive(Clone)]
pub struct Peer {
    local: [Option<IpAddr>; 2],
    mesh: bool,
    private: [u8; 32],
    public: [u8; 32],
    psk: Option<[u8; 32]>,
    allowed: Vec<IpNet>,
    pub(crate) mtu: u16,
    keepalive: Option<u16>,
    reserved: [u8; 3],
}
impl Peer {
    pub(crate) fn mesh(
        local: [Option<IpAddr>; 2],
        private: [u8; 32],
        public: [u8; 32],
        allowed: Vec<IpNet>,
    ) -> Self {
        Self {
            local,
            mesh: true,
            private,
            public,
            psk: None,
            allowed,
            mtu: 1280,
            keepalive: None,
            reserved: [0; 3],
        }
    }
}
impl Options {
    pub fn parse(self) -> io::Result<Peer> {
        fn address(raw: &str) -> io::Result<IpAddr> {
            raw.parse()
                .or_else(|_| raw.parse::<IpNet>().map(|p| p.addr()))
                .map_err(|_| invalid("invalid WireGuard interface address"))
        }
        let mut local = [None, None];
        for ip in self.ip.iter().chain(&self.ipv6).map(|s| address(s)) {
            let ip = ip?;
            if ip.is_unspecified()
                || ip.is_multicast()
                || matches!(ip,IpAddr::V4(v) if v.is_broadcast())
                || local[usize::from(ip.is_ipv6())].replace(ip).is_some()
            {
                return Err(invalid("invalid WireGuard interface address"));
            }
        }
        let mtu = self.mtu.unwrap_or(1420);
        if local == [None, None]
            || !(if local[1].is_some() { 1280 } else { 576 }..=9000).contains(&mtu)
        {
            return Err(invalid("invalid WireGuard address or MTU"));
        }
        let allowed = self.allowed_ips.unwrap_or_else(|| {
            local
                .iter()
                .flatten()
                .map(|ip| {
                    match ip {
                        IpAddr::V4(_) => "0.0.0.0/0",
                        IpAddr::V6(_) => "::/0",
                    }
                    .parse()
                    .unwrap()
                })
                .collect()
        });
        if allowed.is_empty() {
            return Err(invalid("WireGuard allowed-ips is empty"));
        }
        Ok(Peer {
            mesh: false,
            local,
            private: key(self.private_key.as_deref())?,
            public: key(self.public_key.as_deref())?,
            psk: self
                .pre_shared_key
                .as_deref()
                .map(|s| key(Some(s)))
                .transpose()?,
            allowed,
            mtu,
            keepalive: self.persistent_keepalive,
            reserved: self.reserved.unwrap_or([0; 3]),
        })
    }
}
// Maximum inner packet that fits in one encrypted mesh relay frame.
pub(crate) const MAX_WHOLE_MESH_PACKET: usize = 65_488;
pub(crate) const LOCAL6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
#[derive(Copy, Clone, Hash, PartialEq, Eq)]
pub(crate) struct Ends {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}
pub(crate) fn endpoints(p: &[u8]) -> Option<(Ends, bool, usize, usize)> {
    let (src, dst, h, n, proto) = match p.first()? >> 4 {
        4 if p.len() >= 20 && word(p, 6) & 0x3fff == 0 => {
            let ip = |i: usize| IpAddr::V4(Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]));
            (
                ip(12),
                ip(16),
                usize::from(p[0] & 15) * 4,
                usize::from(word(p, 2)),
                p[9],
            )
        }
        6 if p.len() >= 40 => {
            let ip = |s: &[u8]| IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(s).unwrap()));
            (
                ip(&p[8..24]),
                ip(&p[24..40]),
                40,
                40 + usize::from(word(p, 4)),
                p[6],
            )
        }
        _ => return None,
    };
    if (src.is_ipv6() && proto == 58) || (src.is_ipv4() && proto == 1 && h >= 20) {
        if n > p.len() || n < h + 8 || p[h + 1] != 0 {
            return None;
        }
        let id = word(p, h + 4);
        let (sport, dport) = match (proto, p[h]) {
            (58,128) | (1,8) => (id, 0),
            (58,129) | (1,0) => (0, id),
            _ => return None,
        };
        return Some((
            Ends {
                src: SocketAddr::new(src, sport),
                dst: SocketAddr::new(dst, dport),
            },
            false,
            h,
            n,
        ));
    }
    let udp = proto == 17;
    if h < 20 || n > p.len() || h + if udp { 8 } else { 20 } > n {
        return None;
    }
    if udp {
        if usize::from(word(p, h + 4)) != n - h {
            return None;
        }
    } else if proto != 6 || p[h + 12] >> 4 < 5 || h + usize::from(p[h + 12] >> 4) * 4 > n {
        return None;
    }
    Some((
        Ends {
            src: SocketAddr::new(src, word(p, h)),
            dst: SocketAddr::new(dst, word(p, h + 2)),
        },
        udp,
        h,
        n,
    ))
}
fn translate(
    p: &mut [u8],
    source: bool,
    addr: IpAddr,
    udp: bool,
    h: usize,
    mtu: u16,
) -> io::Result<()> {
    match addr {
        IpAddr::V4(ip) if p[0] >> 4 == 4 => {
            let off = if source { 12 } else { 16 };
            p[off..off + 4].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) if p[0] >> 4 == 6 => {
            let off = if source { 8 } else { 24 };
            p[off..off + 16].copy_from_slice(&ip.octets());
        }
        _ => return Err(invalid("mismatched inner address family")),
    }
    let echo = crate::icmp::protocol(p);
    if !echo && !udp && p[h + 13] & 2 != 0 {
        let end = h + usize::from(p[h + 12] >> 4) * 4;
        let mut opt = h + 20;
        while opt < end {
            match p[opt] {
                0 => break,
                1 => opt += 1,
                kind => {
                    if opt + 2 > end {
                        return Err(invalid("truncated TCP option"));
                    }
                    let len = usize::from(p[opt + 1]);
                    if len < 2 || opt + len > end {
                        return Err(invalid("invalid TCP option"));
                    }
                    if kind == 2 && len == 4 {
                        let mss = word(p, opt + 2).min(mtu - h as u16 - 20);
                        p[opt + 2..opt + 4].copy_from_slice(&mss.to_be_bytes())
                    }
                    opt += len;
                }
            }
        }
    }
    fn add(bytes: &[u8]) -> u32 {
        bytes
            .chunks(2)
            .map(|x| u32::from(u16::from_be_bytes([x[0], x.get(1).copied().unwrap_or(0)])))
            .sum()
    }
    let pseudo = if addr.is_ipv4() {
        p[10..12].fill(0);
        let c = checksum(add(&p[..h]));
        p[10..12].copy_from_slice(&c.to_be_bytes());
        if echo { return Ok(()); } // ICMPv4 has no IP pseudo-header.
        add(&p[12..20]) + u32::from(p[9])
    } else {
        add(&p[8..40]) + u32::from(p[6])
    };
    let off = h + if echo {
        2
    } else if udp {
        6
    } else {
        16
    };
    p[off..off + 2].fill(0);
    let c = checksum(pseudo + (p.len() - h) as u32 + add(&p[h..]));
    p[off..off + 2].copy_from_slice(&(if udp && c == 0 { 65535 } else { c }).to_be_bytes());
    Ok(())
}
fn too_big(original: &[u8], mtu: u16) -> Vec<u8> {
    let len = 8 + original.len().min(1232);
    let mut msg = vec![0; 40 + len];
    msg[0] = 0x60;
    msg[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    msg[6] = 58;
    msg[7] = 64;
    msg[8..24].copy_from_slice(&original[24..40]);
    msg[24..40].copy_from_slice(&original[8..24]);
    msg[40] = 2;
    msg[44..48].copy_from_slice(&u32::from(mtu).to_be_bytes());
    msg[48..].copy_from_slice(&original[..len - 8]);
    let pseudo = msg[8..40]
        .chunks_exact(2)
        .map(|x| u32::from(u16::from_be_bytes([x[0], x[1]])))
        .sum::<u32>()
        + 58
        + len as u32;
    let check = crate::udp::checksum(&msg[40..], pseudo);
    msg[42..44].copy_from_slice(&check.to_be_bytes());
    msg
}
pub struct Hub {
    echoes: JoinSet<()>,
    workers: HashMap<usize, mpsc::Sender<Vec<u8>>>,
    jobs: JoinSet<()>,
    replies: mpsc::Sender<Vec<u8>>,
}
impl Hub {
    pub fn new() -> (Self, mpsc::Receiver<Vec<u8>>) {
        let (replies, rx) = mpsc::channel(128);
        (
            Self {
                echoes: JoinSet::new(),
                workers: HashMap::new(),
                jobs: JoinSet::new(),
                replies,
            },
            rx,
        )
    }
    pub fn start<N: Network + Send + Sync + 'static>(
        &mut self,
        index: usize,
        local: Ipv4Addr,
        cfg: &Arc<Config>,
        net: &Arc<N>,
    ) -> bool {
        if !self.jobs.is_empty() && self.jobs.try_join_next().is_some() {
            while self.jobs.try_join_next().is_some() {}
            self.workers.retain(|_, tx| !tx.is_closed());
        }
        if !self.workers.contains_key(&index) {
            if self.workers.len() >= 64 {
                return false;
            }
            let (tx, rx) = mpsc::channel(128);
            let cfg = cfg.clone();
            let net = net.clone();
            let replies = self.replies.clone();
            self.jobs.spawn(async move {
                if cfg.proxies[index].kind == Kind::Tailscale {
                    crate::tailscale::run(rx, replies, index, local, cfg, net, true).await;
                } else {
                    let _ = run_peer(rx, replies, index, local, cfg, net).await;
                }
            });
            self.workers.insert(index, tx);
        }
        true
    }
    /// 换配置后，worker 仍按旧序号指向旧配置里的节点。关掉它们的输入，worker 读到通道关闭就自行退出，
    /// 下一个包按新配置重建。含 Tailscale 的配置不热替换，这里只会有普通 WireGuard 节点。
    pub fn reset(&mut self) {
        self.workers.clear();
    }
    /// Return true when the selected WireGuard peer owns this packet, including rejected destinations.
    pub fn accept<N: Network + Send + Sync + 'static>(
        &mut self,
        p: &[u8],
        local: Ipv4Addr,
        cfg: &Arc<Config>,
        net: &Arc<N>,
    ) -> bool {
        let Some((flow, udp, h, n)) = endpoints(p) else {
            return false;
        };
        let echo = crate::icmp::protocol(p);
        if echo {
            let expected_src: IpAddr = if flow.src.is_ipv4() {local.into()} else {LOCAL6.into()};
            let dst = flow.dst.ip();
            if flow.src.ip()!=expected_src || !matches!(p[h],8|128) || dst.is_multicast() || dst.is_unspecified()
                || matches!(dst, IpAddr::V4(v) if v.is_broadcast() || u32::from(v)==(u32::from(local)|3))
                || !crate::icmp::valid(&p[..n],h) { return true; }
            if cfg.disable_icmp_forwarding || crate::icmp::local(dst,local) {
                let _ = self.replies.try_send(crate::icmp::reply(&p[..n],h));
                return true;
            }
        }
        let target = match (flow.src, flow.dst) {
            (SocketAddr::V4(src), SocketAddr::V4(dst))
                if *src.ip() == local
                    && *dst.ip() != Ipv4Addr::from(u32::from(local) ^ 3)
                    && *dst.ip() != local
                    && !dst.ip().is_multicast()
                    && !dst.ip().is_unspecified()
                    && !dst.ip().is_broadcast() =>
            {
                let flow = Flow { src, dst };
                if let Some(name) = if udp {
                    net.overlay_udp_for(flow)
                } else {
                    net.overlay_for(flow)
                } {
                    cfg.target(&name).unwrap_or(Target::Reject)
                } else if udp {
                    cfg.select_udp(src, dst)
                } else {
                    cfg.select(src, dst)
                }
            }
            (SocketAddr::V6(src), SocketAddr::V6(dst))
                if *src.ip() == LOCAL6
                    && *dst.ip() != LOCAL6
                    // 系统协议栈回给 NAT6 对端的包（同上面 IPv4 排除 local ^ 3）
                    && *dst.ip() != Ipv6Addr::from(u128::from(LOCAL6) ^ 3)
                    && !dst.ip().is_multicast()
                    && !dst.ip().is_unspecified() =>
            {
                let host = crate::dns::remembered(flow.dst.ip()).unwrap_or_default();
                match crate::mesh_socket::forced6(src, dst, udp) {
                    Some(name) => cfg.target(&name).unwrap_or(Target::Reject),
                    None => cfg.select_v6(src, dst, udp, &host),
                }
            }
            _ => return false,
        };
        if echo && !matches!(target, Target::Proxy(i) if cfg.proxies[i].kind.is_mesh()) {
            while self.echoes.try_join_next().is_some() {}
            if !target.rejects() && self.echoes.len()<64 {
                let (packet,net,replies)=(p[..n].to_vec(),net.clone(),self.replies.clone());
                self.echoes.spawn(async move {
                    if crate::icmp::forward(&packet[h..],flow.dst.ip(),net.as_ref()).await.is_ok() {
                        let _=replies.send(crate::icmp::reply(&packet,h)).await;
                    }
                });
            }
            return true;
        }
        let Target::Proxy(index) = target else { return false; };
        let node = &cfg.proxies[index];
        if !node.kind.is_mesh() {
            return false;
        }
        if udp && !node.udp {
            return true;
        }
        if let Some(peer) = &node.wg {
            if !peer.allowed.iter().any(|a| a.contains(&flow.dst.ip())) {
                return true;
            }
        }
        if !self.start(index, local, cfg, net) {
            return true;
        }
        let _ = self.workers[&index].try_send(p[..n].to_vec());
        true
    }
}
pub(crate) async fn run_peer<N: Network>(
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
    index: usize,
    local: Ipv4Addr,
    cfg: Arc<Config>,
    net: Arc<N>,
) -> io::Result<()> {
    let node = &cfg.proxies[index];
    let peer = node.wg.as_ref().ok_or(invalid("missing WireGuard peer"))?;
    let mut state = WireSession::new(peer)?;
    let mut changes = net.network_changes();
    let mut roaming = false;
    let mut retry = Duration::from_millis(100);
    loop {
        let underlay = async {
            let mut link = udp_link(&cfg, node, net.as_ref()).await?;
            if roaming {
                // The application may already have sent and had its entire
                // request acknowledged. The peer still needs our new endpoint
                // to retransmit the response to that same inner TCP stream.
                let mut buf = [0; 256];
                if let TunnResult::WriteToNetwork(packet) = state.tunnel.encapsulate(&[], &mut buf) {
                    packet[1..4].copy_from_slice(&peer.reserved);
                    link.send(packet).await?;
                }
            }
            transfer_session(&mut rx, replies.clone(), local, peer, link, &mut state, None).await
        };
        let Some(watch) = changes.as_mut() else { return underlay.await };
        tokio::select! {
            biased;
            next = watch.changed() => {
                if next.is_err() { return Ok(()); }
                roaming = true;
                retry = Duration::from_millis(100);
            }
            outcome = underlay => {
                if outcome.is_ok() || rx.is_closed() { return outcome; }
                // The old outer socket can fail before Android publishes the
                // replacement. Keep the peer's flow table through that race.
                let wait = if roaming { retry } else { Duration::from_secs(1) };
                match tokio::time::timeout(wait, watch.changed()).await {
                    Ok(Ok(())) => { roaming = true; retry = Duration::from_millis(100); }
                    Err(_) if roaming => { retry = (retry * 2).min(Duration::from_secs(5)); }
                    _ => return outcome,
                }
            }
        }
    }
}

async fn udp_link(cfg: &Arc<Config>, node: &crate::config::Proxy, net: &impl Network) -> io::Result<Link> {
    // 对端地址：入口覆盖 → hosts → 字面量 → 节点解析（命中节点策略 / 写了 proxy-server-nameserver 走节点解析，否则照旧系统解析；
    // IPv6 开着时 A 解析不出再用 AAAA，relay::node_ips）。换网重连每次都重新进这个函数，所以重握手换地址也走同一条路
    let ip = crate::relay::node_ip(cfg, &node.server, node.port, net).await?;
    let parent = cfg.packet_parent(node)?;
    if !matches!(parent,Target::Direct) {
        return Ok(Link::Routed(crate::udp::packet_socket(cfg,parent,(ip,node.port).into(),net).await?, ip));
    }
    let raw = unbound(ip)?;
    let _ = socket2::SockRef::from(&raw).set_recv_buffer_size(RECEIVE_BUFFER);
    net.protect_to(crate::socket::handle(&raw), ip)?;
    let socket = UdpSocket::from_std(raw)?;
    socket.connect((ip, node.port)).await?;
    Ok(Link::Udp(socket, ip))
}

fn unbound(ip: IpAddr) -> io::Result<std::net::UdpSocket> {
    let addr = if ip.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let socket = std::net::UdpSocket::bind((addr, 0))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}
pub(crate) struct PeerSocket {
    udp: UdpSocket,
    peer: SocketAddr,
    _bridge: Option<Arc<crate::quic_path::Bridge>>,
}
impl std::ops::Deref for PeerSocket {
    type Target = UdpSocket;
    fn deref(&self) -> &Self::Target { &self.udp }
}
/// 连着一个对端地址（直连的对端，或设备中继）的 UDP 套接字；喵窝经代理拨号时走代理的 UDP
async fn peer_socket(
    net: &impl Network,
    underlay: Option<&crate::tailscale::Underlay>,
    addr: SocketAddr,
) -> io::Result<Arc<PeerSocket>> {
    if let Some(via) = underlay {
        let (cfg,target) = via.selected()?;
        if !matches!(target, Target::Direct) {
            let outer = crate::udp::packet_socket(&cfg,target,addr,net).await?;
            let (raw,_,bridge) = crate::quic_path::bridge(outer).await?;
            return Ok(Arc::new(PeerSocket {udp:UdpSocket::from_std(raw)?,peer:addr,_bridge:Some(bridge)}));
        }
    }
    let raw = unbound(addr.ip())?;
    net.protect_to(crate::socket::handle(&raw), addr.ip())?;
    let udp = UdpSocket::from_std(raw)?;
    udp.connect(addr).await?;
    Ok(Arc::new(PeerSocket{udp,peer:addr,_bridge:None}))
}

/// 经设备中继（官方 tailscaled 的 peer relay）到对端的路径：连着中继一个地址的 UDP 套接字 + 中继给这对客户端的 VNI。
/// 发往中继的包都带 Geneve 头；对端经中继发来的 disco ping 在这里回 pong，自己每 [RELAY_PING] ping 一次对端，
/// 收到 pong 或经它认证过的 WireGuard 包就算还通。
pub(crate) struct RelayPath {
    socket: Arc<PeerSocket>,
    vni: u32,
    disco: meow_ts_control::disco::Disco,
    last_ping: Option<Instant>,
    alive: Instant,
    /// 中继设备的名字（本机认出来的，见 tailscale::PeerRelays::relay_name）
    via: Option<String>,
    /// 最近一次经中继 ping 对端的往返时间
    rtt: Option<Duration>,
    buf: Vec<u8>,
}
/// 设备中继最近一次确认还通的那一刻与这条路的样子（状态里的 peerRelay / peerRelayVia / peerRelayLatencyMs）
#[derive(Clone, Debug, PartialEq)]
pub struct RelaySeen {
    pub at: Instant,
    pub addr: SocketAddr,
    pub vni: u32,
    pub via: Option<String>,
    pub rtt: Option<Duration>,
}
/// 经设备中继的路闲下来以后，最后一次确认之后多久内照报经设备中继（同官方 PeerRelay 报当前最佳路径，
/// 不因过了几秒的可信期就改报中继服务器）
const RELAY_STICKY: Duration = Duration::from_secs(300);
/// 多久没确认过就不往中继发、退回 DERP（官方信任 6.5 秒、3 秒一次心跳，这里放宽一点）
const RELAY_TRUST: Duration = Duration::from_secs(10);
const RELAY_PING: Duration = Duration::from_secs(3);
/// 多久没确认过就丢掉这条路径（套接字一起关），等喵窝下一轮重新申请
const RELAY_DROP: Duration = Duration::from_secs(60);
impl RelayPath {
    fn frame(&self, protocol: u16, payload: &[u8]) -> Vec<u8> {
        let head = meow_ts_control::disco::Geneve { control: false, protocol, vni: self.vni };
        let mut out = Vec::with_capacity(meow_ts_control::disco::GENEVE_LEN + payload.len());
        out.extend(head.encode());
        out.extend_from_slice(payload);
        out
    }
    fn trusted(&self) -> bool {
        self.alive.elapsed() < RELAY_TRUST
    }
    async fn ping(&mut self) -> io::Result<()> {
        let ping = self.disco.ping()?;
        self.last_ping = Some(Instant::now());
        self.socket.send(&self.frame(meow_ts_control::disco::GENEVE_DISCO, &ping)).await?;
        Ok(())
    }
    /// 中继地址与 VNI（状态里的 peerRelay 写成官方的 `ip:port:vni:N`）
    pub(crate) fn label(&self) -> (SocketAddr, u32) {
        (self.socket.peer, self.vni)
    }
    fn seen(&self) -> RelaySeen {
        RelaySeen { at: self.alive, addr: self.socket.peer, vni: self.vni, via: self.via.clone(), rtt: self.rtt }
    }
}

/// 和设备中继握手（Bind → Challenge → Answer），再经它 ping 通对端，成功返回这条路径。
/// [server] 封给中继的 disco 公钥（分配应答里的 ServerDisco，不是中继设备节点的 disco 公钥），[peer] 封给对端。
/// 没收到挑战时按 [bind_retry_after] 先快后慢重发 Bind（UDP 会丢；官方只发一次）；收到挑战后回答并开始每秒 ping
/// 对端（最多 10 次）；对端经中继 ping 过来就回 pong。握手期限取中继给的绑定期限，最多 30 秒。
/// 第 [n] 次（从 0 数）重发 Bind 之前等多久：1、2、4、8 秒，之后一直 8 秒。丢一个包很快补上，
/// 中继不通时 30 秒的握手期里每个地址只发 6 个（0、1、3、7、15、23 秒）
fn bind_retry_after(n: u32) -> Duration {
    Duration::from_secs(1 << n.min(3))
}

pub(crate) async fn bind_relay(
    net: &impl Network,
    underlay: Option<&crate::tailscale::Underlay>,
    server: meow_ts_control::disco::Disco,
    mut peer: meow_ts_control::disco::Disco,
    endpoint: &meow_ts_control::disco::RelayEndpoint,
    generation: u32,
    via: Option<String>,
) -> io::Result<RelayPath> {
    use meow_ts_control::disco::{BindCommon, Geneve, Message, Received, GENEVE_DISCO, GENEVE_LEN};
    let vni = endpoint.vni;
    let mut sockets = Vec::new();
    for addr in endpoint.addrs.iter().filter(|a| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast()).take(4) {
        if let Ok(s) = peer_socket(net, underlay, *addr).await {
            sockets.push(s);
        }
    }
    if sockets.is_empty() {
        return Err(invalid("no usable peer relay address"));
    }
    let control = |m: &Message| -> io::Result<Vec<u8>> {
        let mut out = Geneve { control: true, protocol: GENEVE_DISCO, vni }.encode().to_vec();
        out.extend(server.seal_message(m)?);
        Ok(out)
    };
    let relayed = |b: &[u8]| {
        let mut out = Geneve { control: false, protocol: GENEVE_DISCO, vni }.encode().to_vec();
        out.extend_from_slice(b);
        out
    };
    let common = BindCommon { vni, generation, remote: *peer.peer().as_bytes(), challenge: [0; 32] };
    let bind = control(&Message::Bind(common))?;
    let lifetime = if endpoint.bind_lifetime.is_zero() { Duration::from_secs(30) } else { endpoint.bind_lifetime };
    let deadline = tokio::time::Instant::now() + lifetime.min(Duration::from_secs(30));
    let mut chosen: Option<(usize, Vec<u8>)> = None;
    let mut pings = 0;
    let mut bufs = vec![vec![0u8; 2048]; sockets.len()];
    // 第一次 Bind 马上发
    let mut next = tokio::time::Instant::now();
    let mut binds = 0;
    // 最近一次 ping 对端的时刻（只认最近这次的 pong），算经中继的往返时间
    let mut pinged = Instant::now();
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return Err(invalid("peer relay handshake timed out")),
            _ = tokio::time::sleep_until(next) => match &chosen {
                None => {
                    for s in &sockets { let _ = s.send(&bind).await; }
                    next = tokio::time::Instant::now() + bind_retry_after(binds);
                    binds += 1;
                }
                Some((i, answer)) => {
                    if pings < 10 {
                        let _ = sockets[*i].send(answer).await;
                        let _ = sockets[*i].send(&relayed(&peer.ping()?)).await;
                        pinged = Instant::now();
                        pings += 1;
                    }
                    next = tokio::time::Instant::now() + Duration::from_secs(1);
                }
            },
            (r, i) = futures_util::FutureExt::map(
                futures_util::future::select_all(sockets.iter().zip(bufs.iter_mut()).map(|(s, b)| Box::pin(async move { s.recv(b).await }))),
                |(r, i, _rest)| (r, i),
            ) => {
                let Ok(n) = r else { continue };
                let b = &bufs[i][..n];
                let Some(head) = Geneve::decode(b).filter(|h| h.vni == vni && h.protocol == GENEVE_DISCO) else { continue };
                let body = &b[GENEVE_LEN..];
                if head.control {
                    let Some(Message::Challenge(c)) = server.open(body) else { continue };
                    if chosen.is_some() || c.vni != vni || c.generation != generation || c.remote != common.remote { continue; }
                    let answer = control(&Message::Answer(BindCommon { challenge: c.challenge, ..common }))?;
                    let _ = sockets[i].send(&answer).await;
                    let _ = sockets[i].send(&relayed(&peer.ping()?)).await;
                    pinged = Instant::now();
                    pings = 1;
                    chosen = Some((i, answer));
                    next = tokio::time::Instant::now() + Duration::from_secs(1);
                } else if chosen.as_ref().is_some_and(|(c, _)| *c == i) {
                    match peer.receive(body, sockets[i].peer) {
                        Received::Reply(pong) => {
                            // 对端已经经中继 ping 过来：回 pong，并马上 ping 它一次（同官方），不用等下一秒
                            let _ = sockets[i].send(&relayed(&pong)).await;
                            if pings < 10 {
                                let _ = sockets[i].send(&relayed(&peer.ping()?)).await;
                                pinged = Instant::now();
                                pings += 1;
                            }
                        }
                        Received::Confirmed(_) => {
                            return Ok(RelayPath {
                                socket: sockets.swap_remove(i),
                                vni,
                                disco: peer,
                                last_ping: Some(Instant::now()),
                                alive: Instant::now(),
                                via,
                                rtt: Some(pinged.elapsed()),
                                buf: vec![0; 65536 + GENEVE_LEN],
                            });
                        }
                        Received::Ignore => {}
                    }
                }
            }
        }
    }
}

/// 收到的一个 WireGuard 包是从哪条路来的
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Via {
    Derp,
    Direct,
    Relay,
}

pub(crate) struct DirectPath {
    discovery: Option<meow_ts_control::disco::Disco>,
    last_ping: Option<Instant>,
    announced: Option<SocketAddr>,
    pub(crate) observed: Arc<std::sync::Mutex<Option<SocketAddr>>>,
    first_handshake: Option<Instant>,
    fast_retries: u8,
    established: bool,
    socket: Arc<PeerSocket>,
    last_authenticated: Option<Instant>,
    probe: Option<(Instant, Vec<u8>)>,
}
impl DirectPath {
    pub(crate) async fn probe(&mut self) -> io::Result<()> {
        if let Some(discovery) = &mut self.discovery {
            self.socket.send(&discovery.ping()?).await?;
        }
        self.last_ping = Some(Instant::now());
        Ok(())
    }
    // This preparatory reader has no WireGuard state and cannot forward IP.
    pub(crate) async fn discover_until(&mut self, until: i64) {
        let remote = self.socket.peer;
        let Some(keys) = self.discovery.as_mut() else { return };
        let mut buf = [0; 256];
        while time::OffsetDateTime::now_utc().unix_timestamp() < until {
            let Ok(n) = self.socket.recv(&mut buf).await else { return };
            if time::OffsetDateTime::now_utc().unix_timestamp() >= until { return; }
            match keys.receive(&buf[..n], remote) {
                meow_ts_control::disco::Received::Reply(pong) => {
                    let _ = self.socket.send(&pong).await;
                }
                meow_ts_control::disco::Received::Confirmed(observed) => {
                    self.last_authenticated = Some(Instant::now());
                    *self.observed.lock().unwrap() = Some(observed);
                }
                meow_ts_control::disco::Received::Ignore => {}
            }
        }
    }
    pub async fn new(
        net: &impl Network,
        underlay: Option<&crate::tailscale::Underlay>,
        addr: SocketAddr,
        discovery: Option<meow_ts_control::disco::Disco>,
    ) -> io::Result<Self> {
        Ok(Self::from_socket(peer_socket(net, underlay, addr).await?, discovery))
    }
    pub(crate) fn on_same_socket(&self, discovery: meow_ts_control::disco::Disco) -> Self {
        let mut next = Self::from_socket(self.socket.clone(), Some(discovery));
        next.observed = self.observed.clone();
        next
    }
    fn from_socket(socket: Arc<PeerSocket>, discovery: Option<meow_ts_control::disco::Disco>) -> Self {
        Self {
            socket,
            discovery,
            last_ping: None,
            announced: None,
            observed: Default::default(),
            first_handshake: None,
            fast_retries: 0,
            established: false,
            last_authenticated: None,
            probe: None,
        }
    }
}
#[derive(Default)]
pub(crate) struct PathState {
    /// 最近一个认证过的包：时刻、直连地址（直连来的）、DERP 区域、设备中继（经中继来的：中继地址与 VNI）
    recent: std::sync::Mutex<Option<(Instant, Option<SocketAddr>, u16, Option<(SocketAddr, u32)>)>>,
    worker: std::sync::Mutex<Option<mpsc::Sender<DirectPath>>>,
    relay_worker: std::sync::Mutex<Option<mpsc::Sender<RelayPath>>>,
    /// 设备中继最近一次确认还通（对端回 pong，或经它来了认证过的包）
    relay_seen: std::sync::Mutex<Option<RelaySeen>>,
    traffic: std::sync::Mutex<Option<Traffic>>,
}
/// WireGuard 计数（boringtun `Tunn::stats()`），喵窝路径上报用：收发字节是这个会话累计的，握手时间是墙钟。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Traffic {
    pub rx: u64,
    pub tx: u64,
    pub handshake: Option<time::OffsetDateTime>,
}
impl PathState {
    fn record(&self, tunnel: &Tunn) {
        let (since, tx, rx, _, _) = tunnel.stats();
        let handshake = since.map(|d| {
            let at = time::OffsetDateTime::now_utc() - d;
            at.replace_nanosecond(0).unwrap_or(at)
        });
        *self.traffic.lock().unwrap() = Some(Traffic { rx: rx as u64, tx: tx as u64, handshake });
    }
    pub fn traffic(&self) -> Option<Traffic> {
        *self.traffic.lock().unwrap()
    }
    #[cfg(test)]
    pub(crate) fn set_for_test(&self, direct: Option<SocketAddr>, region: u16, relay: Option<(SocketAddr, u32)>, traffic: Option<Traffic>) {
        *self.recent.lock().unwrap() = Some((Instant::now(), direct, region, relay));
        *self.traffic.lock().unwrap() = traffic;
    }
    pub(crate) fn subscribe_relay(&self) -> mpsc::Receiver<RelayPath> {
        let (tx, rx) = mpsc::channel(1);
        *self.relay_worker.lock().unwrap() = Some(tx);
        rx
    }
    /// 把握手成功的设备中继路径交给正在跑的传输任务（没有在跑的就丢掉）
    pub(crate) fn install_relay(&self, path: RelayPath) -> bool {
        let seen = path.seen();
        let installed = self.relay_worker.lock().unwrap().as_ref().is_some_and(|tx| tx.try_send(path).is_ok());
        if installed {
            *self.relay_seen.lock().unwrap() = Some(seen);
        }
        installed
    }
    fn relay_confirmed(&self, path: &RelayPath) {
        *self.relay_seen.lock().unwrap() = Some(path.seen());
    }
    #[cfg(test)]
    pub(crate) fn set_relay_for_test(&self, seen: Option<RelaySeen>) {
        *self.relay_seen.lock().unwrap() = seen;
    }
    /// 设备中继这会儿还能用（不用再申请）
    pub(crate) fn relay_alive(&self) -> bool {
        self.relay_seen.lock().unwrap().as_ref().is_some_and(|r| r.at.elapsed() < RELAY_TRUST)
    }
    /// 这会儿到对端的路是不是经设备中继（状态里的 peerRelay）：最后一次确认在 [RELAY_STICKY] 内，而且之后没有在中继
    /// 不可信时改从别的路收到过包（中继不通、流量回落到 DERP 时就不算了）。闲着没流量时照报，同官方 PeerRelay。
    /// 直连优先由调用方判断。
    pub fn peer_relay(&self) -> Option<RelaySeen> {
        let seen = self.relay_seen.lock().unwrap().clone()?;
        if seen.at.elapsed() >= RELAY_STICKY {
            return None;
        }
        let fell_back = self
            .recent
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(t, _, _, relay)| relay.is_none() && *t > seen.at + RELAY_TRUST);
        (!fell_back).then_some(seen)
    }
    /// 最近 [within] 内有认证过的包、并且是直连来的
    pub(crate) fn direct_within(&self, within: Duration) -> bool {
        self.recent.lock().unwrap().as_ref().is_some_and(|(t, addr, _, _)| addr.is_some() && t.elapsed() < within)
    }
    /// 最近 [within] 内有认证过的包（不管哪条路）
    pub(crate) fn active_within(&self, within: Duration) -> bool {
        self.recent.lock().unwrap().as_ref().is_some_and(|(t, ..)| t.elapsed() < within)
    }
    pub(crate) fn subscribe(&self) -> mpsc::Receiver<DirectPath> {
        let (tx, rx) = mpsc::channel(1);
        *self.worker.lock().unwrap() = Some(tx);
        rx
    }
    pub(crate) fn install(&self, path: DirectPath) -> Result<(), DirectPath> {
        match self.worker.lock().unwrap().as_ref() {
            Some(tx) => tx.try_send(path).map_err(|e| e.into_inner()),
            None => Err(path),
        }
    }
    pub fn recent(&self) -> Option<(Option<SocketAddr>, u16)> {
        self.recent
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(t, ..)| t.elapsed() < Duration::from_secs(60))
            .map(|(_, addr, region, _)| (*addr, *region))
    }
}
pub(crate) enum Link {
    Udp(UdpSocket, IpAddr),
    Routed(crate::udp::PacketSocket, IpAddr),
    Mesh {
        to_relay: crate::tailscale::RelayQueue,
        from_relay: mpsc::Receiver<Vec<u8>>,
        handover: mpsc::Receiver<DirectPath>,
        key: x25519_dalek::PublicKey,
        direct: Option<DirectPath>,
        previous: Option<(Arc<PeerSocket>, Instant)>,
        status: Arc<PathState>,
        region: u16,
        relay: Option<RelayPath>,
        relay_handover: mpsc::Receiver<RelayPath>,
    },
}
impl Link {
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, Via)> {
        match self {
            Self::Udp(s, _) => Ok((s.recv(buf).await?, Via::Derp)),
            Self::Routed(s, _) => Ok((s.recv(buf).await?, Via::Derp)),
            Self::Mesh {
                from_relay,
                handover,
                previous,
                direct,
                to_relay,
                key,
                relay,
                relay_handover,
                status,
                ..
            } => {
                let read_udp = async {
                    match direct.as_ref() {
                        Some(p) => p.socket.recv(buf).await,
                        None => std::future::pending().await,
                    }
                };
                let read_relay = async {
                    match relay.as_mut() {
                        Some(RelayPath { socket, buf, .. }) => socket.recv(buf).await,
                        None => std::future::pending().await,
                    }
                };
                let packet = tokio::select! {
                    Some(path) = handover.recv() => {
                        if let Some(old) = direct.replace(path) {
                            *previous = Some((old.socket, Instant::now()));
                        }
                        return Ok((0, Via::Derp));
                    }
                    Some(path) = relay_handover.recv() => {
                        *relay = Some(path);
                        return Ok((0, Via::Derp));
                    }
                    r = read_relay => {
                        use meow_ts_control::disco::{Geneve, Received, GENEVE_DISCO, GENEVE_LEN, GENEVE_WIREGUARD};
                        let Some(path) = relay.as_mut() else { return Ok((0, Via::Derp)) };
                        let Ok(n) = r else {
                            // 中继不在了（端口不可达）：丢掉这条路径，退回 DERP
                            *relay = None;
                            return Ok((0, Via::Derp));
                        };
                        let Some(head) = Geneve::decode(&path.buf[..n]).filter(|h| h.vni == path.vni && !h.control) else {
                            return Ok((0, Via::Derp));
                        };
                        let body = GENEVE_LEN..n;
                        match head.protocol {
                            GENEVE_WIREGUARD if body.len() <= buf.len() => {
                                buf[..body.len()].copy_from_slice(&path.buf[body.clone()]);
                                return Ok((body.len(), Via::Relay));
                            }
                            GENEVE_DISCO => match path.disco.receive(&path.buf[body], path.socket.peer) {
                                Received::Reply(pong) => {
                                    let _ = path.socket.send(&path.frame(GENEVE_DISCO, &pong)).await;
                                }
                                Received::Confirmed(_) => {
                                    path.alive = Instant::now();
                                    path.rtt = path.last_ping.map(|t| t.elapsed());
                                    status.relay_confirmed(path);
                                }
                                Received::Ignore => {}
                            },
                            _ => {}
                        }
                        return Ok((0, Via::Derp));
                    }
                    r=read_udp=>match r {
                        Ok(n)=>{
                            if meow_ts_control::disco::Disco::is_message(&buf[..n]) {
                                if let Some(path)=direct.as_mut() {
                                    if let Some(keys)=&mut path.discovery {
                                        let addr = path.socket.peer;
                                        match keys.receive(&buf[..n],addr){
                                            meow_ts_control::disco::Received::Reply(p)=>{let _=path.socket.send(&p).await;},
                                            meow_ts_control::disco::Received::Confirmed(observed) => {
                                                path.last_authenticated = Some(Instant::now());
                                                *path.observed.lock().unwrap() = Some(observed);
                                                if path.announced != Some(observed) {
                                                    let hint = keys.call_me_maybe(observed)?;
                                                    to_relay.send((*key, hint)).await?;
                                                    path.announced = Some(observed);
                                                }
                                            },
                                            meow_ts_control::disco::Received::Ignore=>{}
                                        }
                                    }
                                }
                                return Ok((0,Via::Derp));
                            }
                            return Ok((n,Via::Direct));
                        },
                        Err(_)=>{*direct=None;return Ok((0,Via::Derp));}
                    },
                    p=from_relay.recv()=>p.ok_or(invalid("mesh connection closed"))?,
                };
                if packet.len() > buf.len() {
                    return Err(invalid("oversized WireGuard datagram"));
                }
                buf[..packet.len()].copy_from_slice(&packet);
                Ok((packet.len(), Via::Derp))
            }
        }
    }
    fn authenticated(&mut self, via: Via) {
        let received_direct = via == Via::Direct;
        if let Self::Mesh {
            status,
            region,
            direct,
            relay,
            ..
        } = self
        {
            let addr = if received_direct {
                direct.as_ref().map(|p| p.socket.peer)
            } else {
                None
            };
            let relayed = match relay.as_mut() {
                Some(path) if via == Via::Relay => {
                    path.alive = Instant::now();
                    status.relay_confirmed(path);
                    Some(path.label())
                }
                _ => None,
            };
            *status.recent.lock().unwrap() = Some((Instant::now(), addr, *region, relayed));
        }
        if let Self::Mesh {
            direct: Some(path), ..
        } = self
        {
            path.established = true;
            path.probe = None;
            if received_direct {
                path.last_authenticated = Some(Instant::now());
            }
        }
    }
    fn retry_roaming_handshake(&mut self) -> bool {
        let Self::Mesh {
            direct: Some(path), ..
        } = self
        else {
            return false;
        };
        let Some(started) = path.first_handshake else {
            return false;
        };
        // A peer can receive our initiation from the new NAT port but reply to
        // its previously trusted endpoint. A replay of that initiation is ignored.
        // Once discovery has confirmed the new port, originate a fresh initiation.
        if path.established || path.announced.is_none() || path.fast_retries >= 2 {
            return false;
        }
        let after = if path.fast_retries == 0 { 1 } else { 3 };
        if started.elapsed() < Duration::from_secs(after) {
            return false;
        }
        path.fast_retries += 1;
        true
    }
    async fn retry_probe(&mut self) -> io::Result<()> {
        if let Self::Mesh { relay: slot @ Some(_), .. } = self {
            let path = slot.as_mut().unwrap();
            if path.alive.elapsed() >= RELAY_DROP {
                *slot = None;
            } else if path.last_ping.is_none_or(|t| t.elapsed() >= RELAY_PING) {
                let _ = path.ping().await;
            }
        }
        if let Self::Mesh {
            direct: Some(path),
            to_relay,
            key,
            relay,
            ..
        } = self
        {
            let observed = *path.observed.lock().unwrap();
            if let (Some(observed), Some(keys)) = (observed.filter(|addr| Some(*addr) != path.announced), &path.discovery) {
                to_relay.send((*key, keys.call_me_maybe(observed)?)).await?;
                path.announced = Some(observed);
            }
            if path
                .last_ping
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(4))
            {
                let _ = path.probe().await;
            }
            if path
                .probe
                .as_ref()
                .is_some_and(|(t, _)| t.elapsed() >= Duration::from_millis(350))
            {
                if let Some((_, data)) = path.probe.take() {
                    // 直连没回音的握手改走设备中继（通着的话），否则走 DERP
                    match relay.as_ref().filter(|r| r.trusted()) {
                        Some(r) if r.socket.send(&r.frame(meow_ts_control::disco::GENEVE_WIREGUARD, &data)).await.is_ok() => {}
                        _ => to_relay.send((*key, data)).await?,
                    }
                }
            }
        }
        Ok(())
    }
    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Routed(s, _) => { s.send(data).await?; Ok(()) },
            Self::Udp(s, _) => {
                s.send(data).await?;
                Ok(())
            }
            Self::Mesh {
                to_relay,
                key,
                direct,
                previous,
                relay,
                ..
            } => {
                if let Some(path) = direct {
                    let initiation = data.first() == Some(&1);
                    let active = path
                        .last_authenticated
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(5));
                    if (initiation || active || previous.is_some())
                        && data.len() <= 1280 + 32
                        && path.socket.send(data).await.is_ok()
                    {
                        if initiation {
                            path.first_handshake.get_or_insert_with(Instant::now);
                            path.probe = Some((Instant::now(), data.to_vec()));
                        }
                        return Ok(());
                    }
                }
                // 直连 > 设备中继 > DERP
                if let Some(r) = relay.as_ref().filter(|r| r.trusted() && data.len() <= 1280 + 32) {
                    if r.socket.send(&r.frame(meow_ts_control::disco::GENEVE_WIREGUARD, data)).await.is_ok() {
                        return Ok(());
                    }
                }
                to_relay.send((*key, data.to_vec())).await
            }
        }
    }
}
pub(crate) struct WireSession {
    tunnel: Tunn,
    flows: HashMap<(Ends, bool), Instant>,
    fragments6: crate::ipv6_packets::Decoder,
    fragments4: crate::ipv4_fragments::Reassembly,
    last_direct: Option<(Arc<PeerSocket>, Instant)>,
}
impl WireSession {
    pub(crate) fn new(peer: &Peer) -> io::Result<Self> {
        let mut idx = [0; 4];
        SystemRandom::new()
            .fill(&mut idx)
            .map_err(|_| invalid("randomness unavailable"))?;
        Ok(Self {
            tunnel: Tunn::new(
                StaticSecret::from(peer.private),
                PublicKey::from(peer.public),
                peer.psk,
                peer.keepalive,
                u32::from_ne_bytes(idx) >> 8,
                None,
            ),
            flows: HashMap::new(),
            fragments6: Default::default(),
            fragments4: Default::default(),
            last_direct: None,
        })
    }
}
pub(crate) async fn transfer_session(
    rx: &mut mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
    local: Ipv4Addr,
    peer: &Peer,
    mut link: Link,
    state: &mut WireSession,
    mut inbound: Option<crate::mesh_inbound::Peer>,
) -> io::Result<()> {
    let WireSession {
        tunnel,
        flows,
        fragments6,
        fragments4,
        last_direct,
    } = state;
    let source = match &mut link {
        Link::Udp(_, ip) | Link::Routed(_, ip) => Some((*ip).into()),
        Link::Mesh {
            previous, direct, ..
        } => {
            if let Some((socket, last_rx)) = last_direct.take() {
                if last_rx.elapsed() < Duration::from_secs(12)
                    && direct
                        .as_ref()
                        .is_some_and(|p| p.socket.peer == socket.peer)
                {
                    if let Some(path) = direct.as_mut().filter(|p| Arc::ptr_eq(&socket, &p.socket)) {
                        path.last_authenticated = Some(last_rx);
                    } else {
                        *previous = Some((socket, Instant::now()));
                    }
                }
            }
            None
        }
    };
    // The old network may still carry authenticated responses during the short
    // interval in which the peer learns our new NAT mapping.
    let mut old_input = vec![
        0;
        if matches!(
            &link,
            Link::Mesh {
                previous: Some(_),
                ..
            }
        ) {
            65536
        } else {
            0
        }
    ];
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut sweep = Instant::now();
    let mut output = vec![0; 65536 + 64];
    let mut input = vec![0; 65536];
    let mut batch = matches!(link, Link::Udp(..)).then(Batch::new);
    loop {
        let old_socket = match &link {
            Link::Mesh {
                previous: Some((s, _)),
                ..
            } => Some(s.clone()),
            _ => None,
        };
        let mut result = tokio::select! {
            Some(packet) = async {
                match &mut inbound {
                    Some(listener) => listener.replies.recv().await,
                    None => std::future::pending().await,
                }
            } => tunnel.encapsulate(&packet, &mut output),
            data=rx.recv()=>{
                let Some(mut packet)=data else{return Ok(())};
                let Some((flow,udp,h,n))=endpoints(&packet)else{continue};packet.truncate(n);
                let Some(overlay)=peer.local[usize::from(flow.src.is_ipv6())]else{continue};
                if !peer.allowed.iter().any(|p|p.contains(&flow.dst.ip())){continue;}
                if !flows.contains_key(&(flow,udp))&&flows.len()>=16384{continue}
                if translate(&mut packet,true,overlay,udp,h,peer.mtu).is_err(){continue}
                flows.insert((flow,udp),Instant::now());
                // DERP can carry a whole UDP datagram over its reliable stream. The
                // tsnet userspace receiver checks transport checksums before gVisor
                // reassembles IPv6 fragments. Keep its UDP checksum verifiable.
                let whole_relay = udp && flow.src.is_ipv6() && matches!(link, Link::Mesh{..}) && n <= MAX_WHOLE_MESH_PACKET;
                if n>usize::from(peer.mtu) && !whole_relay {
                    if peer.mesh && udp && overlay.is_ipv4() && packet[0] == 0x45 {
                        for part in crate::ipv4_fragments::split(packet, usize::from(peer.mtu)) {
                            if let TunnResult::WriteToNetwork(bytes)=tunnel.encapsulate(&part,&mut output) {
                                bytes[1..4].copy_from_slice(&peer.reserved);link.send(bytes).await?;
                            }
                        }
                    } else if let (IpAddr::V6(src),SocketAddr::V6(dst))=(overlay,flow.dst) {
                        if udp {
                            let src=std::net::SocketAddrV6::new(src,flow.src.port(),0,0);
                            for part in crate::ip_stack::udp6_reply(src,dst,&packet[h+8..n],usize::from(peer.mtu)) {
                                if let TunnResult::WriteToNetwork(bytes)=tunnel.encapsulate(&part,&mut output) {
                                    bytes[1..4].copy_from_slice(&peer.reserved);link.send(bytes).await?;
                                }
                            }
                        } else {
                            // RFC 4443 requires the quoted packet to retain its original addresses.
                            if let IpAddr::V6(local)=flow.src.ip() {
                                translate(&mut packet,true,local.into(),false,h,peer.mtu)?;
                                let _=replies.try_send(too_big(&packet,peer.mtu));
                            }
                        }
                    }
                    continue;
                }
                tunnel.encapsulate(&packet,&mut output)
            }
            count=async {
                match old_socket {
                    Some(s)=>s.recv(&mut old_input).await,
                    None=>std::future::pending().await,
                }
            }=>{
                match count {
                    Ok(n) if n>=4 && !meow_ts_control::disco::Disco::is_message(&old_input[..n])=>{
                        old_input[1..4].fill(0);
                        tunnel.decapsulate(source,&old_input[..n],&mut output)
                    }
                    Ok(_)=>continue,
                    Err(_)=>{if let Link::Mesh{previous,..}=&mut link{*previous=None;}continue;}
                }
            }
            packet=async {
                if let (Some(batch), Link::Udp(socket, _)) = (&mut batch, &link) {
                    return batch.next(socket).await.map(|packet| (packet, Via::Derp));
                }
                let (n, via) = link.recv(&mut input).await?;
                Ok::<_, io::Error>((&mut input[..n], via))
            }=>{
                let (packet, via) = packet?;
                if packet.len() < 4 { continue; }
                packet[1..4].fill(0);
                let result=tunnel.decapsulate(source,packet,&mut output);
                if matches!(&result,TunnResult::WriteToTunnelV4(..)|TunnResult::WriteToTunnelV6(..)) || (packet[0]==2 && matches!(&result,TunnResult::WriteToNetwork(_))){
                    link.authenticated(via);
                    if via == Via::Direct {
                        if let Link::Mesh{direct:Some(path), previous,..}=&mut link {
                            *last_direct=Some((path.socket.clone(),Instant::now()));
                            *previous=None;
                        }
                    }
                }
                result
            }
            _=tick.tick()=>{
                if let Link::Mesh{previous,..}=&mut link {
                    if previous.as_ref().is_some_and(|(_,t)| t.elapsed() >= Duration::from_secs(3)) { *previous=None; }
                }
                link.retry_probe().await?;
                if sweep.elapsed()>=Duration::from_secs(30){
                    fragments4.sweep(Instant::now());
                    flows.retain(|(_,udp),time|time.elapsed()<Duration::from_secs(if *udp{120}else{7200}));sweep=Instant::now();
                    if flows.is_empty() && !inbound.as_mut().is_some_and(|p| p.active()) && peer.keepalive.unwrap_or(0) == 0 {
                        return Ok(());
                    }
                }
                if let Link::Mesh{status,..}=&link { status.record(tunnel); }
                if link.retry_roaming_handshake() {
                    tunnel.format_handshake_initiation(&mut output, true)
                } else {
                    tunnel.update_timers(&mut output)
                }
            }
        };
        loop {
            match result {
                TunnResult::WriteToNetwork(bytes) => {
                    bytes[1..4].copy_from_slice(&peer.reserved);
                    link.send(bytes).await?;
                }
                TunnResult::WriteToTunnelV4(bytes, _) | TunnResult::WriteToTunnelV6(bytes, _) => {
                    let mut assembled;
                    let bytes = if peer.mesh && bytes.len() >= 20 && bytes[0] >> 4 == 4
                        && word(bytes, 6) & 0x3fff != 0
                    {
                        let src = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
                        let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
                        if bytes[9] != 17 || peer.local[0] != Some(dst.into())
                            || !peer.allowed.iter().any(|p| p.contains(&IpAddr::V4(src)))
                        {
                            break;
                        }
                        let Some(datagram) = fragments4.accept_mesh(bytes, src, Instant::now()) else {
                            break;
                        };
                        assembled = datagram.into_owned();
                        assembled.as_mut_slice()
                    } else if bytes[0] >> 4 == 6 && !matches!(bytes[6], 6 | 17 | 58) {
                        let Some(ip) = fragments6.accept(bytes.to_vec(), Instant::now()) else {
                            break;
                        };
                        assembled = ip;
                        assembled.as_mut_slice()
                    } else {
                        bytes
                    };
                    if let Some((reverse, udp, h, n)) = endpoints(bytes) {
                        if crate::icmp::protocol(bytes) && !matches!(bytes[h],0|129) { break; }
                        let local_ip = if reverse.dst.is_ipv4() {
                            IpAddr::V4(local)
                        } else {
                            IpAddr::V6(LOCAL6)
                        };
                        let orig = Ends {
                            src: SocketAddr::new(local_ip, reverse.dst.port()),
                            dst: reverse.src,
                        };
                        if Some(reverse.dst.ip()) != peer.local[usize::from(reverse.dst.is_ipv6())]
                        {
                            break;
                        }
                        if let Some(time) = flows.get_mut(&(orig, udp)) {
                            *time = Instant::now();
                            if translate(&mut bytes[..n], false, local_ip, udp, h, peer.mtu).is_ok()
                                && replies.send(bytes[..n].to_vec()).await.is_err()
                            {
                                return Ok(());
                            }
                        } else if let Some(listener) = &mut inbound {
                            listener.accept(reverse, udp, h, &bytes[..n]);
                        }
                    }
                }
                _ => break,
            }
            result = tunnel.decapsulate(None, &[], &mut output);
        }
    }
}

/// WireGuard 对端域名用哪个解析器（每次建链 / 换网重连都从 udp_link 走）
#[cfg(test)]
mod endpoint_dns_tests {
    use super::*;
    use crate::dns::node_fixture::{scenarios, HOST};

    fn peer() -> serde_json::Value {
        serde_json::json!([{"name":"wg","type":"wireguard","server":HOST,"port":51820,"ip":"172.16.0.2","udp":true,
            "private-key":"eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=","public-key":"Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo="}])
    }

    #[tokio::test]
    async fn wireguard_endpoint_resolves_through_the_node_resolver() {
        for case in scenarios(Some(Ipv4Addr::LOCALHOST), None).await {
            let cfg = case.config(peer());
            let Ok(Link::Udp(_, ip)) = udp_link(&cfg, &cfg.proxies[0], &case.net).await else {
                panic!("{}：没建出直连的 UDP 链路", case.label)
            };
            assert_eq!(ip, IpAddr::V4(Ipv4Addr::LOCALHOST), "{}", case.label);
            case.check(false);
        }
    }

    /// 没有 A 记录时退到 AAAA，同样走节点解析
    #[tokio::test]
    async fn wireguard_endpoint_falls_back_to_aaaa_through_the_node_resolver() {
        if std::net::UdpSocket::bind("[::1]:0").is_err() {
            return;
        }
        for case in scenarios(None, Some(Ipv6Addr::LOCALHOST)).await {
            let cfg = case.config(peer());
            let Ok(Link::Udp(_, ip)) = udp_link(&cfg, &cfg.proxies[0], &case.net).await else {
                panic!("{}：没建出直连的 UDP 链路", case.label)
            };
            assert_eq!(ip, IpAddr::V6(Ipv6Addr::LOCALHOST), "{}", case.label);
            case.check(false);
            case.check(true);
        }
    }
}

#[cfg(test)]
mod peer_relay_tests {
    use super::*;
    use meow_ts_control::{
        disco::{BindCommon, Disco, Geneve, Message, RelayEndpoint, GENEVE_DISCO, GENEVE_LEN, GENEVE_WIREGUARD},
        Identity,
    };
    use tokio::time::timeout;

    /// 按官方 net/udprelay 的行为写的最小中继：Bind 回 Challenge（挑战值绑在来源地址上），Answer 对上就绑定这一端，
    /// 两端都绑定后原样转发不带 control 的包。返回分配给 [a]、[b] 的端点。
    async fn mock_relay(a: [u8; 32], b: [u8; 32]) -> (RelayEndpoint, tokio::task::JoinHandle<[u64; 2]>) {
        let server = Identity::generate().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = RelayEndpoint {
            server: *meow_ts_control::PublicKey::from(&server.disco).as_bytes(),
            clients: [a, b],
            lamport: 1,
            vni: 0x0a_bcde,
            bind_lifetime: Duration::from_secs(30),
            steady_lifetime: Duration::from_secs(300),
            addrs: vec![socket.local_addr().unwrap()],
        };
        let vni = endpoint.vni;
        let task = tokio::spawn(async move {
            let boxes = [a, b].map(|k| Disco::new(&server, meow_ts_control::PublicKey::from(k)).unwrap());
            let mut bound: [Option<SocketAddr>; 2] = [None, None];
            let mut forwarded = [0u64; 2];
            let mut buf = vec![0; 65536];
            let challenge = |from: SocketAddr| *blake3::hash(from.to_string().as_bytes()).as_bytes();
            loop {
                let Ok(Ok((n, from))) = timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await else { return forwarded };
                let Some(h) = Geneve::decode(&buf[..n]).filter(|h| h.vni == vni) else { continue };
                if h.control {
                    let Some(sender) = Disco::sender(&buf[GENEVE_LEN..n]) else { continue };
                    let Some(i) = [a, b].iter().position(|k| *k == sender) else { continue };
                    let other = [a, b][1 - i];
                    match boxes[i].open(&buf[GENEVE_LEN..n]) {
                        Some(Message::Bind(c)) if c.vni == vni && c.remote == other && c.generation != 0 => {
                            let reply = Message::Challenge(BindCommon { challenge: challenge(from), ..c });
                            let mut out = Geneve { control: true, protocol: GENEVE_DISCO, vni }.encode().to_vec();
                            out.extend(boxes[i].seal_message(&reply).unwrap());
                            socket.send_to(&out, from).await.unwrap();
                        }
                        Some(Message::Answer(c)) if c.challenge == challenge(from) && c.remote == other => bound[i] = Some(from),
                        _ => {}
                    }
                } else if let (Some(x), Some(y)) = (bound[0], bound[1]) {
                    let (i, to) = if from == x { (0, y) } else if from == y { (1, x) } else { continue };
                    forwarded[i] += 1;
                    socket.send_to(&buf[..n], to).await.unwrap();
                }
            }
        });
        (endpoint, task)
    }

    /// 先握完手的一端照传输任务的做法继续回对端的 ping 两秒（握手成功后路径交给传输任务，由它回 pong）
    async fn answering(path: io::Result<RelayPath>) -> io::Result<RelayPath> {
        let mut path = path?;
        let mut buf = vec![0; 2048];
        while let Ok(Ok(n)) = timeout(Duration::from_secs(2), path.socket.recv(&mut buf)).await {
            if let meow_ts_control::disco::Received::Reply(pong) = path.disco.receive(&buf[GENEVE_LEN..n], path.socket.peer) {
                path.socket.send(&path.frame(GENEVE_DISCO, &pong)).await?;
            }
        }
        Ok(path)
    }

    fn mesh_link(path: RelayPath, to_derp: mpsc::Sender<(x25519_dalek::PublicKey, Vec<u8>)>) -> (Link, mpsc::Sender<Vec<u8>>, Arc<PathState>) {
        let (from_tx, from_relay) = mpsc::channel(8);
        let status = Arc::new(PathState::default());
        let (_, handover) = mpsc::channel(1);
        let link = Link::Mesh {
            to_relay: crate::tailscale::RelayQueue::for_test(to_derp),
            from_relay,
            handover,
            key: x25519_dalek::PublicKey::from([9; 32]),
            direct: None,
            previous: None,
            status: status.clone(),
            region: 7,
            relay: Some(path),
            relay_handover: status.subscribe_relay(),
        };
        (link, from_tx, status)
    }

    #[tokio::test]
    async fn two_clients_bind_ping_and_exchange_wireguard_through_a_peer_relay() {
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let key = |i: &Identity| *meow_ts_control::PublicKey::from(&i.disco).as_bytes();
        let (endpoint, relay) = mock_relay(key(&a), key(&b)).await;
        let server = meow_ts_control::PublicKey::from(endpoint.server);
        let side = |me: &Identity, other: &Identity, generation| {
            let server = Disco::new(me, server).unwrap();
            let peer = Disco::new(me, meow_ts_control::PublicKey::from(&other.disco)).unwrap();
            let endpoint = endpoint.clone();
            async move { answering(bind_relay(&crate::ingress::SystemNet, None, server, peer, &endpoint, generation, Some("qwrt".into())).await).await }
        };
        let (pa, pb) = timeout(Duration::from_secs(10), async { tokio::join!(side(&a, &b, 1), side(&b, &a, 7)) }).await.unwrap();
        let (pa, pb) = (pa.unwrap(), pb.unwrap());
        assert_eq!(pa.label(), (endpoint.addrs[0], endpoint.vni));
        assert!(pa.rtt.is_some_and(|r| r < Duration::from_secs(1)), "{:?}", pa.rtt);
        // A 的传输层经中继发 WireGuard（带 Geneve 头）；没有直连时设备中继优先于 DERP
        let (derp_tx, mut derp_rx) = mpsc::channel(8);
        let (mut link, _keep, status) = mesh_link(pa, derp_tx);
        link.send(b"wireguard-from-a").await.unwrap();
        let mut buf = vec![0; 2048];
        let n = timeout(Duration::from_secs(3), pb.socket.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(Geneve::decode(&buf[..n]), Some(Geneve { control: false, protocol: GENEVE_WIREGUARD, vni: endpoint.vni }));
        assert_eq!(&buf[GENEVE_LEN..n], b"wireguard-from-a");
        assert!(derp_rx.try_recv().is_err());
        // B 经中继回的 WireGuard 剥掉 Geneve 头、认作经中继来的
        pb.socket.send(&pb.frame(GENEVE_WIREGUARD, b"reply-from-b")).await.unwrap();
        let mut input = vec![0; 65536];
        let (n, via) = loop {
            let r = timeout(Duration::from_secs(3), link.recv(&mut input)).await.unwrap().unwrap();
            if r.0 > 0 { break r; }
        };
        assert_eq!((&input[..n], via), (&b"reply-from-b"[..], Via::Relay));
        link.authenticated(via);
        let seen = status.peer_relay().unwrap();
        assert_eq!((seen.addr, seen.vni, seen.via.as_deref()), (endpoint.addrs[0], endpoint.vni, Some("qwrt")));
        assert!(status.relay_alive() && !status.direct_within(Duration::from_secs(60)));
        // 对端经中继 ping，本机回 pong
        let mut pb = pb;
        let ping = pb.disco.ping().unwrap();
        pb.socket.send(&pb.frame(GENEVE_DISCO, &ping)).await.unwrap();
        let _ = timeout(Duration::from_millis(500), link.recv(&mut input)).await;
        let n = timeout(Duration::from_secs(3), pb.socket.recv(&mut buf)).await.unwrap().unwrap();
        assert!(matches!(pb.disco.receive(&buf[GENEVE_LEN..n], pb.socket.peer), meow_ts_control::disco::Received::Confirmed(_)));
        // 中继太久没确认：退回 DERP
        if let Link::Mesh { relay: Some(r), .. } = &mut link {
            r.alive = Instant::now() - RELAY_TRUST;
        }
        link.send(b"via-derp").await.unwrap();
        assert_eq!(derp_rx.recv().await.unwrap().1, b"via-derp");
        drop(link);
        drop(pb);
        let forwarded = relay.await.unwrap();
        assert!(forwarded[0] >= 2 && forwarded[1] >= 2, "{forwarded:?}");
    }

    #[test]
    fn an_idle_peer_relay_is_still_the_path_for_five_minutes_unless_traffic_fell_back() {
        let addr: SocketAddr = "198.51.100.25:40000".parse().unwrap();
        let seen = |ago: u64| RelaySeen { at: Instant::now() - Duration::from_secs(ago), addr, vni: 7, via: Some("qwrt".into()), rtt: None };
        let s = PathState::default();
        // 闲了两分钟（没有包、过了可信期）：照报经设备中继
        s.set_relay_for_test(Some(seen(120)));
        assert_eq!(s.peer_relay().map(|r| r.vni), Some(7));
        assert!(!s.relay_alive());
        // 中继不可信之后流量改从 DERP 来：不算了
        s.set_for_test(None, 7, None, None);
        assert_eq!(s.peer_relay(), None);
        // 经中继来的包、或中继还可信时从 DERP 来的包（对端的握手经 DERP）：照算
        s.set_for_test(None, 7, Some((addr, 7)), None);
        assert!(s.peer_relay().is_some());
        s.set_relay_for_test(Some(seen(1)));
        s.set_for_test(None, 7, None, None);
        assert!(s.peer_relay().is_some());
        // 最后一次确认超过 5 分钟
        s.set_relay_for_test(Some(seen(301)));
        *s.recent.lock().unwrap() = None;
        assert_eq!(s.peer_relay(), None);
    }

    #[test]
    fn bind_retries_back_off_to_eight_seconds() {
        let waits: Vec<_> = (0..6).map(|n| bind_retry_after(n).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 8, 8]);
        // 中继一直不回挑战：30 秒握手期里每个地址在 0、1、3、7、15、23 秒各发一次
        let mut at = 0;
        let times: Vec<u64> = std::iter::once(0)
            .chain((0..).map(|n| {
                at += bind_retry_after(n).as_secs();
                at
            }))
            .take_while(|t| *t < 30)
            .collect();
        assert_eq!(times, [0, 1, 3, 7, 15, 23]);
    }

    #[tokio::test]
    async fn a_wrong_challenge_or_peer_never_completes_the_handshake() {
        let (a, b, c) = (Identity::generate().unwrap(), Identity::generate().unwrap(), Identity::generate().unwrap());
        let key = |i: &Identity| *meow_ts_control::PublicKey::from(&i.disco).as_bytes();
        // 中继分配给的是 A 与 C，A 却以为对端是 B：中继不认 RemoteKey，不回挑战
        let (mut endpoint, _relay) = mock_relay(key(&a), key(&c)).await;
        endpoint.bind_lifetime = Duration::from_secs(2);
        let server = Disco::new(&a, meow_ts_control::PublicKey::from(endpoint.server)).unwrap();
        let peer = Disco::new(&a, meow_ts_control::PublicKey::from(&b.disco)).unwrap();
        let r = bind_relay(&crate::ingress::SystemNet, None, server, peer, &endpoint, 1, None).await;
        assert!(r.is_err());
        // 没有可用地址
        endpoint.addrs = vec!["0.0.0.0:0".parse().unwrap()];
        let server = Disco::new(&a, meow_ts_control::PublicKey::from(endpoint.server)).unwrap();
        let peer = Disco::new(&a, meow_ts_control::PublicKey::from(&c.disco)).unwrap();
        assert!(bind_relay(&crate::ingress::SystemNet, None, server, peer, &endpoint, 1, None).await.is_err());
    }

    /// 本机编的分配请求 / CallMeMaybeVia / 绑定消息交给官方 disco.Parse 解，官方编的分配应答交给本机解
    #[tokio::test]
    #[ignore = "needs MEOWX_RELAY_FIXTURE (official tailscale udprelay server)"]
    async fn relay_messages_round_trip_through_the_official_codec() {
        use std::io::{BufRead, Write};
        let program = std::env::var("MEOWX_RELAY_FIXTURE").expect("MEOWX_RELAY_FIXTURE");
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut child = std::process::Command::new(program)
            .arg(port.to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut input = child.stdin.take().unwrap();
        let mut ready = String::new();
        out.read_line(&mut ready).unwrap();
        assert_eq!(ready.trim(), "ready");
        let mut ask = |line: String| {
            writeln!(input, "{line}").unwrap();
            let mut reply = String::new();
            out.read_line(&mut reply).unwrap();
            reply.trim().to_owned()
        };
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let (a, b) = ([0x11; 32], [0x22; 32]);
        let request: serde_json::Value = serde_json::from_str(&ask(format!("parse {}", hex(&Message::AllocateRequest { clients: [a, b], generation: 42 }.encode())))).unwrap();
        assert_eq!(request["type"], "*disco.AllocateUDPRelayEndpointRequest");
        assert_eq!(request["msg"]["Generation"], 42);
        assert_eq!(request["msg"]["ClientDisco"][0], format!("discokey:{}", hex(&a)));
        let endpoint = RelayEndpoint {
            server: [0x33; 32],
            clients: [a, b],
            lamport: 9,
            vni: 0x00ab_cdef,
            bind_lifetime: Duration::from_secs(30),
            steady_lifetime: Duration::from_secs(300),
            addrs: vec!["203.0.113.7:40000".parse().unwrap(), "[2001:db8::7]:40000".parse().unwrap()],
        };
        let via: serde_json::Value = serde_json::from_str(&ask(format!("parse {}", hex(&Message::CallMeMaybeVia(endpoint.clone()).encode())))).unwrap();
        assert_eq!(via["type"], "*disco.CallMeMaybeVia");
        assert_eq!((via["msg"]["VNI"].as_u64(), via["msg"]["LamportID"].as_u64()), (Some(0xab_cdef), Some(9)));
        assert_eq!(via["msg"]["AddrPorts"], serde_json::json!(["203.0.113.7:40000", "[2001:db8::7]:40000"]));
        assert_eq!(via["msg"]["BindLifetime"].as_u64(), Some(30_000_000_000));
        let common = BindCommon { vni: 5, generation: 6, remote: b, challenge: [0x44; 32] };
        for (m, kind) in [(Message::Bind(common), "*disco.BindUDPRelayEndpoint"), (Message::Answer(common), "*disco.BindUDPRelayEndpointAnswer")] {
            let v: serde_json::Value = serde_json::from_str(&ask(format!("parse {}", hex(&m.encode())))).unwrap();
            assert_eq!(v["type"], kind, "{v}");
            assert_eq!((v["msg"]["VNI"].as_u64(), v["msg"]["Generation"].as_u64()), (Some(5), Some(6)));
        }
        let raw = ask(format!("marshal-response {} {}", hex(&a), hex(&b)));
        let bytes: Vec<u8> = (0..raw.len() / 2).map(|i| u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).unwrap()).collect();
        let Some(Message::AllocateResponse { generation, endpoint }) = Message::parse(&bytes) else { panic!("{raw}") };
        assert_eq!(generation, 77);
        assert_eq!(endpoint.addrs, vec![SocketAddr::from(([127, 0, 0, 1], port)), "[2001:db8::7]:40000".parse().unwrap()]);
        let mut clients = endpoint.clients;
        clients.sort();
        assert_eq!(clients, [a, b]);
        assert_eq!((endpoint.bind_lifetime, endpoint.vni), (Duration::from_secs(30), 1));
        let _ = child.kill();
    }

    /// 和官方 tailscale 的 udprelay.Server 互通（scratchpad 里的 relayfixture：用参考源码编的小程序，
    /// 标准输入给两端 disco 公钥、标准输出回分配结果）。设 MEOWX_RELAY_FIXTURE=程序路径 再跑
    #[tokio::test]
    #[ignore = "needs MEOWX_RELAY_FIXTURE (official tailscale udprelay server)"]
    async fn interoperates_with_the_official_udp_relay_server() {
        use std::io::{BufRead, Write};
        let program = std::env::var("MEOWX_RELAY_FIXTURE").expect("MEOWX_RELAY_FIXTURE");
        let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut child = std::process::Command::new(program)
            .arg(port.to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut input = child.stdin.take().unwrap();
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
        let hex = |i: &Identity| meow_ts_control::PublicKey::from(&i.disco).as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        writeln!(input, "{} {}", hex(&a), hex(&b)).unwrap();
        line.clear();
        out.read_line(&mut line).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        let raw = |s: &str| <[u8; 32]>::try_from((0..32).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>()).unwrap();
        let endpoint = RelayEndpoint {
            server: raw(v["server"].as_str().unwrap()),
            clients: [raw(v["clients"][0].as_str().unwrap()), raw(v["clients"][1].as_str().unwrap())],
            lamport: v["lamport"].as_u64().unwrap(),
            vni: v["vni"].as_u64().unwrap() as u32,
            bind_lifetime: Duration::from_nanos(v["bind_ns"].as_u64().unwrap()),
            steady_lifetime: Duration::from_nanos(v["steady_ns"].as_u64().unwrap()),
            addrs: v["addrs"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().parse().unwrap()).collect(),
        };
        let server = meow_ts_control::PublicKey::from(endpoint.server);
        let side = |me: &Identity, other: &Identity, generation| {
            let server = Disco::new(me, server).unwrap();
            let peer = Disco::new(me, meow_ts_control::PublicKey::from(&other.disco)).unwrap();
            let endpoint = endpoint.clone();
            async move { answering(bind_relay(&crate::ingress::SystemNet, None, server, peer, &endpoint, generation, None).await).await }
        };
        let (pa, pb) = timeout(Duration::from_secs(15), async { tokio::join!(side(&a, &b, 3), side(&b, &a, 4)) }).await.unwrap();
        let (pa, pb) = (pa.unwrap(), pb.unwrap());
        pa.socket.send(&pa.frame(GENEVE_WIREGUARD, b"hello through the official relay")).await.unwrap();
        let mut buf = vec![0; 2048];
        let n = timeout(Duration::from_secs(3), pb.socket.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[GENEVE_LEN..n], b"hello through the official relay");
        writeln!(input, "sessions").unwrap();
        line.clear();
        out.read_line(&mut line).unwrap();
        let sessions: serde_json::Value = serde_json::from_str(&line).unwrap();
        let s = &sessions[0];
        assert_eq!(s["VNI"].as_u64(), Some(endpoint.vni as u64));
        for c in ["Client1", "Client2"] {
            assert!(!s[c]["Endpoint"].as_str().unwrap().is_empty(), "{sessions}");
        }
        assert!(s["Client1"]["PacketsTx"].as_u64().unwrap() + s["Client2"]["PacketsTx"].as_u64().unwrap() >= 3, "{sessions}");
        let _ = child.kill();
    }
}

#[cfg(test)]
mod reserved_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn ipv6_translation_preserves_endpoints_and_udp_checksum() {
        let src = std::net::SocketAddrV6::new(LOCAL6, 54321, 0, 0);
        let dst = "[fd12:233::9]:443".parse().unwrap();
        let overlay = "fd12:233::3".parse::<Ipv6Addr>().unwrap();
        let mut packet = crate::ip_stack::udp6_reply(src, dst, b"odd bytes", 1280)
            .pop()
            .unwrap();
        translate(&mut packet, true, overlay.into(), true, 40, 1280).unwrap();
        let expected = crate::ip_stack::udp6_reply(
            std::net::SocketAddrV6::new(overlay, src.port(), 0, 0),
            dst,
            b"odd bytes",
            1280,
        );
        assert_eq!(packet, expected[0]);
        assert_eq!(endpoints(&packet).unwrap().0.dst, SocketAddr::V6(dst));
        packet[4..6].copy_from_slice(&1u16.to_be_bytes());
        assert!(endpoints(&packet).is_none());
    }
    #[test]
    fn ios_wireguard_encodings_set_the_same_wire_bytes() {
        let key = STANDARD.encode([42; 32]);
        for alias in ["preshared-key", "pre-shared-key"] {
            for reserved in [json!([209, 98, 59]), json!(" 0WI7 ")] {
                let opts: Options = serde_json::from_value(json!({"ip":"192.0.2.2","private-key":key,"public-key":key,(alias):key,"reserved":reserved})).unwrap();
                let peer = opts.parse().unwrap();
                assert_eq!(peer.reserved, [209, 98, 59]);
                assert_eq!(peer.psk, Some([42; 32]));
            }
        }
        for bad in [json!([1]), json!([1, 256, 3]), json!("AA=="), json!("!")] {
            assert!(serde_json::from_value::<Options>(json!({"reserved":bad})).is_err());
        }
    }
}
