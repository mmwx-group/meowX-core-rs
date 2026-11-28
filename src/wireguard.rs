//! Authenticated IP forwarding for standalone WireGuard and Tailscale peers.
use crate::{
    config::{invalid, Config, Kind, Target},
    nat::{checksum, word, Flow},
    relay::Network,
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
                    crate::tailscale::run(rx, replies, index, local, cfg, net).await;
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
            transfer_session(&mut rx, replies.clone(), local, peer, link, &mut state).await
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
    let host = node.server.trim_start_matches('[').trim_end_matches(']');
    let ip = if let Ok(ip) = host.parse::<IpAddr>() {
        ip
    } else if let Some(v) = net
        .resolve(host)
        .await
        .unwrap_or_default()
        .into_iter()
        .next()
    {
        IpAddr::V4(v)
    } else {
        IpAddr::V6(
            net.resolve6(host)
                .await?
                .into_iter()
                .next()
                .ok_or(invalid("no WireGuard endpoint"))?,
        )
    };
    let parent = cfg.packet_parent(node)?;
    if !matches!(parent,Target::Direct) {
        return Ok(Link::Routed(crate::udp::packet_socket(cfg,parent,(ip,node.port).into(),net).await?, ip));
    }
    let raw = unbound(ip)?;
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
        if let Some(via) = underlay {
            let (cfg,target) = via.selected()?;
            if !matches!(target, Target::Direct) {
                let outer = crate::udp::packet_socket(&cfg,target,addr,net).await?;
                let (raw,_,bridge) = crate::quic_path::bridge(outer).await?;
                let socket = PeerSocket {udp:UdpSocket::from_std(raw)?,peer:addr,_bridge:Some(bridge)};
                return Ok(Self::from_socket(Arc::new(socket),discovery));
            }
        }
        let raw = unbound(addr.ip())?;
        net.protect_to(crate::socket::handle(&raw), addr.ip())?;
        let udp = UdpSocket::from_std(raw)?;
        udp.connect(addr).await?;
        Ok(Self::from_socket(Arc::new(PeerSocket{udp,peer:addr,_bridge:None}),discovery))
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
    recent: std::sync::Mutex<Option<(Instant, Option<SocketAddr>, u16)>>,
    worker: std::sync::Mutex<Option<mpsc::Sender<DirectPath>>>,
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
    pub(crate) fn set_for_test(&self, direct: Option<SocketAddr>, region: u16, traffic: Option<Traffic>) {
        *self.recent.lock().unwrap() = Some((Instant::now(), direct, region));
        *self.traffic.lock().unwrap() = traffic;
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
            .filter(|(t, _, _)| t.elapsed() < Duration::from_secs(60))
            .map(|(_, addr, region)| (*addr, *region))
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
    },
}
impl Link {
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(usize, bool)> {
        match self {
            Self::Udp(s, _) => Ok((s.recv(buf).await?, false)),
            Self::Routed(s, _) => Ok((s.recv(buf).await?, false)),
            Self::Mesh {
                from_relay,
                handover,
                previous,
                direct,
                to_relay,
                key,
                ..
            } => {
                let read_udp = async {
                    match direct.as_ref() {
                        Some(p) => p.socket.recv(buf).await,
                        None => std::future::pending().await,
                    }
                };
                let packet = tokio::select! {
                    Some(path) = handover.recv() => {
                        if let Some(old) = direct.replace(path) {
                            *previous = Some((old.socket, Instant::now()));
                        }
                        return Ok((0, false));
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
                                return Ok((0,false));
                            }
                            return Ok((n,true));
                        },
                        Err(_)=>{*direct=None;return Ok((0,false));}
                    },
                    p=from_relay.recv()=>p.ok_or(invalid("mesh connection closed"))?,
                };
                if packet.len() > buf.len() {
                    return Err(invalid("oversized WireGuard datagram"));
                }
                buf[..packet.len()].copy_from_slice(&packet);
                Ok((packet.len(), false))
            }
        }
    }
    fn authenticated(&mut self, received_direct: bool) {
        if let Self::Mesh {
            status,
            region,
            direct,
            ..
        } = self
        {
            let addr = if received_direct {
                direct.as_ref().map(|p| p.socket.peer)
            } else {
                None
            };
            *status.recent.lock().unwrap() = Some((Instant::now(), addr, *region));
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
        if let Self::Mesh {
            direct: Some(path),
            to_relay,
            key,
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
                    to_relay.send((*key, data)).await?;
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
                to_relay.send((*key, data.to_vec())).await
            }
        }
    }
}
pub(crate) struct WireSession {
    tunnel: Tunn,
    flows: HashMap<(Ends, bool), Instant>,
    fragments6: crate::ipv6_packets::Decoder,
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
) -> io::Result<()> {
    let WireSession {
        tunnel,
        flows,
        fragments6,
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
    loop {
        let old_socket = match &link {
            Link::Mesh {
                previous: Some((s, _)),
                ..
            } => Some(s.clone()),
            _ => None,
        };
        let mut result = tokio::select! {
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
                let whole_relay = udp && flow.src.is_ipv6() && matches!(link, Link::Mesh{..}) && n<=65488;
                if n>usize::from(peer.mtu) && !whole_relay {
                    if let (IpAddr::V6(src),SocketAddr::V6(dst))=(overlay,flow.dst) {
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
            count=link.recv(&mut input)=>{
                let (n,direct)=count?;if n<4{continue}input[1..4].fill(0);
                let result=tunnel.decapsulate(source,&input[..n],&mut output);
                if matches!(&result,TunnResult::WriteToTunnelV4(..)|TunnResult::WriteToTunnelV6(..)) || (input[0]==2 && matches!(&result,TunnResult::WriteToNetwork(_))){
                    link.authenticated(direct);
                    if direct {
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
                    flows.retain(|(_,udp),time|time.elapsed()<Duration::from_secs(if *udp{120}else{7200}));sweep=Instant::now();
                    if flows.is_empty() && peer.keepalive.unwrap_or(0)==0{return Ok(())}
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
                    let bytes = if bytes[0] >> 4 == 6 && !matches!(bytes[6], 6 | 17 | 58) {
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
                        }
                    }
                }
                _ => break,
            }
            result = tunnel.decapsulate(None, &[], &mut output);
        }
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
