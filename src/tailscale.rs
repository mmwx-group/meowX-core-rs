//! Dual-stack Tailscale outbound. The Android TUN and WireGuard dataplane share the same
//! flow checks; only the control session and the peer's DERP transport differ.
mod map_update;

use crate::{
    config::{invalid, Config},
    relay::Network,
    transport::{BoxStream, Tls},
    wireguard::{self, Link, Peer},
};
use futures_util::{future::BoxFuture, FutureExt};
use http::uri::Authority;
use ipnet::IpNet;
use meow_ts_control::{derp::{Greeting, Relay}, Identity, MapStream, PublicKey, Session};
use serde_json::Value;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

// The control and TUN configurations are independently parsed. Publish only a
// weak reference so cancellation immediately withdraws the old peer map.
struct ActiveRoutes {
    status: Value,
    paths: HashMap<u64, Arc<wireguard::PathState>>,
    /// DERP 区域编号 → 区域代码（DERPMap 的 RegionCode，形如 meowx-7 / meowx-7-alt），状态里的 relay 报区域代码
    region_codes: HashMap<u16, String>,
    routes: Arc<Vec<Route>>,
    exit: Option<String>,
    accept_routes: bool,
    expires: i64,
}
static STATUS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, std::sync::Weak<ActiveRoutes>>>,
> = std::sync::LazyLock::new(Default::default);
/// The control session stays registered while replacing a peer map. Only the
/// local identity survives that transition. Forwarding still requires ActiveRoutes.
struct Registration {
    own: Value,
    expires: i64,
}
static REGISTERED: std::sync::LazyLock<
    std::sync::Mutex<HashMap<String, std::sync::Weak<Registration>>>,
> = std::sync::LazyLock::new(Default::default);

impl Registration {
    fn publish(node: &Node, own: Value, expires: i64) -> Arc<Self> {
        let registration = Arc::new(Self { own, expires });
        let mut registered = REGISTERED.lock().unwrap();
        registered.retain(|_, entry| entry.strong_count() > 0);
        registered.insert(node.storage_id.clone(), Arc::downgrade(&registration));
        registration
    }
}

pub fn status(node: &Node) -> Value {
    let mut maps = STATUS.lock().unwrap();
    maps.retain(|_, v| v.strong_count() != 0);
    maps.get(&node.storage_id)
        .and_then(std::sync::Weak::upgrade)
        .map(|v| {
            let mut status = v.status.clone();
            for peer in status["peers"].as_array_mut().into_iter().flatten() {
                let Some(path) = peer["id"].as_u64().and_then(|id| v.paths.get(&id)) else {
                    continue;
                };
                let recent = path.recent();
                if let Some((direct, region)) = recent {
                    peer["active"] = true.into();
                    peer["online"] = true.into();
                    if let Some(addr) = direct {
                        peer["curAddr"] = addr.to_string().into();
                    } else {
                        peer["relay"] = region_code(&v.region_codes, region).into();
                    }
                }
                // 直连优先；不直连时经设备中继的路闲下来 5 分钟内照报（同官方 PeerRelay：报当前最佳路径）
                if let Some(r) = path.peer_relay().filter(|_| recent.is_none_or(|(direct, _)| direct.is_none())) {
                    // 同官方 tailscaled 的 PeerRelay：ip:port:vni:N（IPv6 为 [ip]:port:vni:N）
                    peer["peerRelay"] = format!("{}:vni:{}", r.addr, r.vni).into();
                    if let Some(via) = r.via {
                        peer["peerRelayVia"] = via.into();
                    }
                    if let Some(rtt) = r.rtt {
                        peer["peerRelayLatencyMs"] = (rtt.as_millis().max(1) as u64).into();
                    }
                }
                if let Some(t) = path.traffic() {
                    peer["rxBytes"] = t.rx.into();
                    peer["txBytes"] = t.tx.into();
                    if let Some(at) = t.handshake.and_then(|at| at.format(&time::format_description::well_known::Rfc3339).ok()) {
                        peer["lastHandshake"] = at.into();
                    }
                }
            }
            status
        })
        .or_else(|| {
            let registration = REGISTERED.lock().unwrap().get(&node.storage_id)?.upgrade()?;
            (registration.expires > now()).then(|| {
                serde_json::json!({"state":"Running", "self":registration.own, "peers":[]})
            })
        })
        .unwrap_or_else(|| serde_json::json!({"state":"NotStarted"}))
}
/// 区域代码；DERPMap 里这一区没有 RegionCode（旧控制服务器）时退回区域编号
fn region_code(codes: &HashMap<u16, String>, region: u16) -> String {
    codes.get(&region).cloned().unwrap_or_else(|| region.to_string())
}
fn region_codes(regions: &Value) -> HashMap<u16, String> {
    regions
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(id, r)| {
            let code = r["RegionCode"].as_str().filter(|c| !c.is_empty())?;
            Some((id.parse().ok()?, code.to_owned()))
        })
        .collect()
}
fn summarize(peer: &Value) -> Value {
    let dns = peer["Name"].as_str().unwrap_or("").trim_end_matches('.');
    let name = peer["Hostinfo"]["Hostname"].as_str().unwrap_or(dns);
    let ips: Vec<_> = prefixes(&peer["Addresses"])
        .filter(|n| host_route(n))
        .map(|n| n.addr().to_string())
        .collect();
    serde_json::json!({"id":peer["ID"],"name":name,"dnsName":dns,"addresses":ips,"online":peer["Online"],"lastSeen":peer["LastSeen"]})
}

#[derive(Clone)]
pub(crate) struct Underlay(std::sync::Weak<Config>, usize);
impl Underlay {
    pub fn selected(&self) -> io::Result<(Arc<Config>,crate::config::Target)> {
        let cfg = self.0.upgrade().ok_or(invalid("mesh configuration expired"))?;
        let target = cfg.packet_parent(&cfg.proxies[self.1])?;
        Ok((cfg,target))
    }
}
pub struct Node {
    underlay: std::sync::OnceLock<Underlay>,
    pub(crate) network_handover: bool,
    pub directory: crate::mesh_dns::Directory,
    authority: Authority,
    secure: bool,
    auth: String,
    hostname: String,
    roots: Vec<String>,
    pub(crate) identity: Identity,
    pub(crate) storage_id: String,
    ephemeral: bool,
    accept_routes: bool,
    pub(crate) accept_inbound: bool,
    pub(crate) inbound_host: Arc<crate::mesh_inbound::Host>,
    exit: Option<String>,
    allow_lan: bool,
}
impl Node {
    pub fn new(
        auth: Option<String>,
        ephemeral: bool,
        storage: String,
        url: Option<String>,
        hostname: Option<String>,
        accept_routes: bool,
        exit: Option<String>,
        allow_lan: bool,
        roots: Vec<String>,
    ) -> io::Result<Self> {
        let uri: http::Uri = url
            .as_deref()
            .unwrap_or("https://controlplane.tailscale.com")
            .parse()
            .map_err(|_| invalid("invalid control URL"))?;
        let authority = uri
            .authority()
            .cloned()
            .ok_or(invalid("missing control authority"))?;
        let secure = match uri.scheme_str() {
            Some("https") => true,
            Some("http")
                if authority
                    .host()
                    .parse::<Ipv4Addr>()
                    .is_ok_and(|v| v.is_loopback()) =>
            {
                false
            }
            _ => return Err(invalid("Tailscale requires HTTPS or loopback control")),
        };
        if authority.as_str().contains('@')
            || uri.path() != "/" && !uri.path().is_empty()
            || uri.query().is_some()
        {
            return Err(invalid("invalid control URL"));
        }
        let auth = auth.unwrap_or_default();
        if auth.len() > 4096 {
            return Err(invalid("invalid Tailscale auth-key"));
        }
        let hostname = hostname.unwrap_or_else(|| "meow-android".into());
        if hostname.is_empty()
            || hostname.len() > 63
            || !hostname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(invalid("invalid Tailscale hostname"));
        }
        if storage.is_empty() || storage.len() > 256 {
            return Err(invalid("invalid mesh state name"));
        }
        let storage_id = format!("{}://{}\n{}", uri.scheme_str().unwrap(), authority, storage);
        Ok(Self {
            underlay: Default::default(),
            network_handover: false,
            accept_inbound: false,
            inbound_host: Default::default(),
            directory: Default::default(),
            storage_id,
            ephemeral,
            authority,
            secure,
            auth,
            hostname,
            roots,
            identity: Identity::generate()?,
            accept_routes,
            exit,
            allow_lan,
        })
    }
    #[cfg(any(target_os = "linux", windows))]
    pub fn load_identity(&mut self, home: &std::path::Path) -> io::Result<()> {
        use std::{fs, io::Write};
        if home.as_os_str().is_empty() {
            return Err(invalid("missing mesh state directory"));
        }
        let dir = home.join("mesh-identity");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)?;
        }
        #[cfg(windows)]
        fs::create_dir_all(&dir)?;
        let key = blake3::hash(self.storage_id.as_bytes())
            .to_hex()
            .to_string();
        let path = dir.join(key);
        let read = || -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
            if fs::symlink_metadata(&path)?.len() > 4096 {
                return Err(invalid("invalid stored mesh identity"));
            }
            let bytes = fs::read(&path)?;
            #[cfg(windows)]
            let bytes = crate::desktop::identity_blob(&bytes, false)?;
            Ok(zeroize::Zeroizing::new(bytes))
        };
        let bytes = match read() {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let data = zeroize::Zeroizing::new(
                    [
                        self.identity.machine.to_bytes(),
                        self.identity.node.to_bytes(),
                        self.identity.disco.to_bytes(),
                    ]
                    .concat(),
                );
                #[cfg(windows)]
                let sealed = zeroize::Zeroizing::new(crate::desktop::identity_blob(&data, true)?);
                #[cfg(not(windows))]
                let sealed = &data;
                let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
                tmp.write_all(&sealed)?;
                tmp.as_file().sync_all()?;
                match tmp.persist_noclobber(&path) {
                    Ok(_) => return Ok(()),
                    Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => read()?,
                    Err(e) => return Err(e.error),
                }
            }
            Err(e) => return Err(e),
        };
        if bytes.len() != 96 {
            return Err(invalid("invalid stored mesh identity"));
        }
        let part = |i| {
            meow_ts_control::StaticSecret::from(<[u8; 32]>::try_from(&bytes[i..i + 32]).unwrap())
        };
        self.identity = Identity {
            machine: part(0),
            node: part(32),
            disco: part(64),
        };
        Ok(())
    }
    /// A LAN destination uses the physical interface only when an active exit
    /// owns the default route and no approved, more-specific peer route wins.
    pub fn allows_local(&self, ip: IpAddr) -> bool {
        if !self.allow_lan || self.exit.is_none() || !private_lan(ip) {
            return false;
        }
        let map = STATUS
            .lock()
            .unwrap()
            .get(&self.storage_id)
            .and_then(std::sync::Weak::upgrade);
        map.is_some_and(|m| {
            m.exit == self.exit
                && m.accept_routes == self.accept_routes
                && m.expires > now()
                && local_via_exit(&m.routes, ip, now())
        })
    }
    async fn connect(
        roots: &[String],
        underlay: Option<&Underlay>,
        net: &impl Network,
        auth: &Authority,
        ip: Option<IpAddr>,
        secure: bool,
    ) -> io::Result<BoxStream> {
        let port = auth.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let host = auth.host().trim_start_matches('[').trim_end_matches(']');
        if let Some(via) = underlay {
            let (cfg,target) = via.selected()?;
            if !matches!(target,crate::config::Target::Direct) {
                let mut endpoint = url::Url::parse("http://localhost/").map_err(io::Error::other)?;
                match ip {
                    Some(addr) => endpoint.set_ip_host(addr).map_err(|_|invalid("invalid mesh address"))?,
                    None => endpoint.set_host(Some(auth.host())).map_err(io::Error::other)?,
                }
                endpoint.set_port(Some(port)).map_err(|_|invalid("invalid mesh port"))?;
                let raw = crate::provider_http::socket(cfg,target,&endpoint).await?;
                return if secure { Tls::new(host.into(),roots,&["http/1.1".into()])?.connect(raw).await } else { Ok(raw) };
            }
        }
        let ips = match ip.or_else(|| host.parse().ok()) {
            Some(v) => vec![v],
            None => {
                let mut ips: Vec<IpAddr> = net
                    .resolve(host)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(IpAddr::V4)
                    .collect();
                ips.extend(
                    net.resolve6(host)
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .map(IpAddr::V6),
                );
                ips
            }
        };
        let mut last = invalid("no reachable control endpoint");
        for ip in ips {
            let sock = if ip.is_ipv6() {
                TcpSocket::new_v6()?
            } else {
                TcpSocket::new_v4()?
            };
            if let Err(e) = net.protect_to(crate::socket::handle(&sock), ip) {
                last = e;
                continue;
            }
            match timeout(
                Duration::from_secs(5),
                sock.connect(SocketAddr::new(ip, port)),
            )
            .await
            {
                Ok(Ok(raw)) => {
                    raw.set_nodelay(true)?;
                    let stream: BoxStream = Box::new(raw);
                    return if secure {
                        Tls::new(host.to_owned(), roots, &["http/1.1".into()])?
                            .connect(stream)
                            .await
                    } else {
                        Ok(stream)
                    };
                }
                Ok(Err(e)) => last = e,
                Err(e) => last = e.into(),
            }
        }
        Err(last)
    }
    async fn open(&self, net: &impl Network) -> io::Result<Session> {
        let mut stream =
            Self::connect(&self.roots, self.underlay.get(),net, &self.authority, None, self.secure).await?;
        stream
            .write_all(
                format!(
                    "GET /key?v={} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    meow_ts_control::CAPABILITY_VERSION,
                    self.authority
                )
                .as_bytes(),
            )
            .await?;
        let mut reply = Vec::new();
        stream.take(65537).read_to_end(&mut reply).await?;
        let off = reply
            .windows(4)
            .position(|v| v == b"\r\n\r\n")
            .ok_or(invalid("invalid control key response"))?;
        if reply.len() > 65536
            || !reply.starts_with(b"HTTP/1.")
            || reply.get(8..13) != Some(b" 200 ")
        {
            return Err(invalid("control key request rejected"));
        }
        let json: Value = serde_json::from_slice(&reply[off + 4..])
            .map_err(|_| invalid("invalid control key document"))?;
        let key = key(&json["publicKey"], "mkey:")?;
        let raw = Self::connect(&self.roots, self.underlay.get(),net, &self.authority, None, self.secure).await?;
        Session::connect(raw, self.authority.clone(), &self.identity.machine, key).await
    }
}
fn key(value: &Value, prefix: &str) -> io::Result<PublicKey> {
    let text = value
        .as_str()
        .and_then(|s| s.strip_prefix(prefix))
        .filter(|s| s.len() == 64 && s.is_ascii())
        .ok_or(invalid("invalid Tailscale key encoding"))?;
    let mut raw = [0; 32];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
            .map_err(|_| invalid("invalid Tailscale key"))?;
    }
    if raw == [0; 32] {
        return Err(invalid("invalid zero Tailscale key"));
    }
    Ok(PublicKey::from(raw))
}
fn prefixes(v: &Value) -> impl Iterator<Item = IpNet> + '_ {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str()?.parse().ok())
}
fn expiration(v: &Value) -> Option<i64> {
    if v["Expired"] == true
        || v["MachineAuthorized"] == false
        || v["UnsignedPeerAPIOnly"] == true
        || v["IsJailed"] == true
    {
        return None;
    }
    match v["KeyExpiry"].as_str() {
        None => Some(i64::MAX),
        Some(s) if s.starts_with("0001-01-01T") => Some(i64::MAX),
        Some(s) => time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
            .ok()
            .map(|v| v.unix_timestamp()),
    }
}
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
type Key = [u8; 32];
type Datagram = (PublicKey, Vec<u8>);
#[derive(Clone)]
struct Route {
    endpoint: Option<SocketAddr>,
    disco: Option<PublicKey>,
    prefix: IpNet,
    peer: Key,
    region: u16,
    until: i64,
}
fn host_route(n: &IpNet) -> bool {
    n.prefix_len() == if n.addr().is_ipv4() { 32 } else { 128 }
}
fn private_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local(),
        IpAddr::V6(v) => v.is_unique_local() || v.is_unicast_link_local(),
    }
}
fn local_via_exit(routes: &[Route], ip: IpAddr, at: i64) -> bool {
    private_lan(ip)
        && routes
            .iter()
            .find(|r| r.until > at && r.prefix.contains(&ip))
            .is_some_and(|r| r.prefix.prefix_len() == 0)
}
/// 对端的 DERP 家区域（0 = 没报）
fn home_region(p: &Value) -> u16 {
    p["HomeDERP"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|r| *r != 0)
        .or_else(|| {
            p["DERP"]
                .as_str()?
                .strip_prefix("127.3.3.40:")?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// 设备中继（官方 tailscaled 1.86 起的 peer relay）的使用方：打不通直连的对端，经网络映射里授权给本机的中继设备转发 UDP。
// 参照官方 wgengine/magicsock/relaymanager.go 与 disco 4–9 号消息的行为（BSD-3）重写，没有逐行翻译。
// 流程：本机经 DERP 向中继设备要一个端点（Allocate 请求 / 应答，封给中继设备节点的 disco 公钥）→ 经 DERP 把端点
// 告诉对端（CallMeMaybeVia）→ 两端各自和中继握手（Bind / Challenge / Answer，封给端点里的 ServerDisco）→ 经中继互相
// ping 通 → WireGuard 包加 Geneve 头经中继走。对端先申请时（它发来 CallMeMaybeVia）本机只握手。
// 选路：直连 > 设备中继 > DERP（见 wireguard::Link::send）。

/// 官方 tailscaled 能力版本 ≥121 才认中继端点分配（magicsock.capVerIsRelayCapable）
const RELAY_CAPABLE_VERSION: u64 = 121;
/// 授权某台设备给本机当中继：包过滤里「从中继设备的地址到本机地址」的 CapGrant 带这个能力（控制服务器按
/// tailscale.com/cap/relay 授权同时给使用方生成）
const CAP_RELAY_TARGET: &str = "tailscale.com/cap/relay-target";
/// 同一个对端两轮申请至少隔这么久（官方 discoverUDPRelayPathsInterval）
const RELAY_DISCOVERY: Duration = Duration::from_secs(30);
/// 分配请求等应答的期限（官方 allocateUDPRelayEndpointRequestTimeout）
const RELAY_ALLOCATE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq)]
struct RelayServer {
    node: Key,
    disco: PublicKey,
    region: u16,
}
#[derive(Default)]
struct PeerRelays {
    /// 网络映射授权给本机用的中继设备
    servers: Vec<RelayServer>,
    /// 能力版本够、带 disco 公钥的对端：可以和它经设备中继
    capable: HashMap<Key, PublicKey>,
    /// 等应答的分配请求：（中继设备, 请求代次）→（为哪个对端, 发出时刻）
    pending: HashMap<(Key, u32), (Key, Instant)>,
    /// 每个对端上一轮申请的时刻
    tried: HashMap<Key, Instant>,
    /// 正在握手的端点：（ServerDisco, VNI）→（LamportID, 开始时刻）；同一端点只握一次，LamportID 更大的才替换
    binding: HashMap<([u8; 32], u32), (u64, Instant)>,
    generation: u32,
    /// 认中继设备的名字用：每个对端的短名（MagicDNS 名去掉后缀，没有就用主机名）、网络映射里各对端公网端点的 IP、
    /// 本机分配到的端点「ServerDisco → 中继设备节点」（中继服务自己的 disco 公钥认不出是哪台，只能记下来）
    names: HashMap<Key, String>,
    endpoint_ips: Vec<(IpAddr, Key)>,
    server_nodes: HashMap<[u8; 32], Key>,
}
/// 包过滤里 SrcIPs / Dsts 的一项：`*`、单个地址、网段，或 `a-b` 地址区间
pub(crate) fn ip_spec_matches(spec: &str, ip: IpAddr) -> bool {
    if spec == "*" {
        return true;
    }
    if let Some((a, b)) = spec.split_once('-') {
        return match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
            (Ok(a), Ok(b)) => {
                a.is_ipv4() == b.is_ipv4() && a.is_ipv4() == ip.is_ipv4() && a <= ip && ip <= b
            }
            _ => false,
        };
    }
    match spec.parse::<IpNet>() {
        Ok(n) => n.contains(&ip),
        Err(_) => spec.parse::<IpAddr>().is_ok_and(|a| a == ip),
    }
}
/// [src] 对 [dst] 有没有 [cap] 这个对端能力（同官方 nodeHasCap：两端各取第一个同族的主机地址来比）
fn has_peer_cap(rules: &[&Value], src: &[IpAddr], dst: &[IpAddr], cap: &str) -> bool {
    let Some((s, d)) = src.iter().find_map(|s| Some((*s, *dst.iter().find(|d| d.is_ipv4() == s.is_ipv4())?))) else {
        return false;
    };
    let strings = |v: &Value| v.as_array().into_iter().flatten().filter_map(|x| x.as_str()).map(str::to_owned).collect::<Vec<_>>();
    rules.iter().any(|rule| {
        strings(&rule["SrcIPs"]).iter().any(|x| ip_spec_matches(x, s))
            && rule["CapGrant"].as_array().into_iter().flatten().any(|grant| {
                strings(&grant["Dsts"]).iter().any(|x| ip_spec_matches(x, d))
                    && (grant["CapMap"].get(cap).is_some() || strings(&grant["Caps"]).iter().any(|c| c == cap))
            })
    })
}
impl PeerRelays {
    fn from_map(map: &Value) -> Self {
        let mine: Vec<IpAddr> = prefixes(&map["Node"]["Addresses"]).filter(host_route).map(|n| n.addr()).collect();
        let mut rules: Vec<&Value> = map["PacketFilter"].as_array().into_iter().flatten().collect();
        for list in map["PacketFilters"].as_object().into_iter().flatten().map(|(_, v)| v) {
            rules.extend(list.as_array().into_iter().flatten());
        }
        let mut out = Self::default();
        for p in map["Peers"].as_array().into_iter().flatten() {
            if let Ok(node) = key(&p["Key"], "nodekey:") {
                let dns = p["Name"].as_str().and_then(|n| n.split('.').next()).filter(|n| !n.is_empty());
                if let Some(name) = dns.or_else(|| p["Hostinfo"]["Hostname"].as_str().filter(|n| !n.is_empty())) {
                    out.names.insert(node.to_bytes(), name.to_owned());
                }
                for ip in p["Endpoints"].as_array().into_iter().flatten().filter_map(|e| e.as_str()?.parse::<SocketAddr>().ok()) {
                    out.endpoint_ips.push((ip.ip(), node.to_bytes()));
                }
            }
            if p["UnsignedPeerAPIOnly"] == true || p["Cap"].as_u64().unwrap_or(0) < RELAY_CAPABLE_VERSION {
                continue;
            }
            let (Ok(node), Ok(disco)) = (key(&p["Key"], "nodekey:"), key(&p["DiscoKey"], "discokey:")) else {
                continue;
            };
            out.capable.insert(node.to_bytes(), disco);
            let addrs: Vec<IpAddr> = prefixes(&p["Addresses"]).filter(host_route).map(|n| n.addr()).collect();
            if has_peer_cap(&rules, &addrs, &mine, CAP_RELAY_TARGET) {
                out.servers.push(RelayServer { node: node.to_bytes(), disco, region: home_region(p) });
            }
        }
        out
    }
    fn next_generation(&mut self) -> u32 {
        self.generation = self.generation.wrapping_add(1).max(1);
        self.generation
    }
    /// 这个端点是哪台中继设备（显示「经 X 中继」用，不影响能不能用）：本机向它申请到的（[server_node]，或以前记下的
    /// ServerDisco）最准；对端经 CallMeMaybeVia 给的，按中继地址的 IP 对网络映射里各设备的公网端点——几台都对上时
    /// 先挑授权给本机当中继的，还分不出就不认（同一个家里的设备公网 IP 相同）
    fn relay_name(&self, server_node: Option<Key>, endpoint: &meow_ts_control::disco::RelayEndpoint) -> Option<String> {
        let node = server_node.or_else(|| self.server_nodes.get(&endpoint.server).copied()).or_else(|| {
            let mut hits: Vec<Key> = self
                .endpoint_ips
                .iter()
                .filter(|(ip, _)| endpoint.addrs.iter().any(|a| a.ip() == *ip))
                .map(|(_, k)| *k)
                .collect();
            hits.sort();
            hits.dedup();
            hits.iter()
                .find(|k| self.servers.iter().any(|s| &s.node == *k))
                .copied()
                .or_else(|| (hits.len() == 1).then(|| hits[0]))
        })?;
        self.names.get(&node).cloned()
    }
}
/// 端点的两个客户端正好是本机与这个对端（顺序不论）
fn relay_pair(endpoint: &meow_ts_control::disco::RelayEndpoint, own: &PublicKey, peer: &PublicKey) -> bool {
    let mut want = [*own.as_bytes(), *peer.as_bytes()];
    let mut got = endpoint.clients;
    want.sort();
    got.sort();
    want == got && endpoint.server != [0; 32] && !endpoint.addrs.is_empty()
}

fn routes(node: &Node, map: &Value) -> Vec<Route> {
    let mut entries = Vec::new();
    for p in map["Peers"].as_array().into_iter().flatten() {
        let Ok(public) = key(&p["Key"], "nodekey:") else {
            continue;
        };
        let Some(until) = expiration(p).filter(|t| *t > now()) else {
            continue;
        };
        let region = home_region(p);
        let addrs: Vec<_> = prefixes(&p["Addresses"]).collect();
        let primary: Vec<_> = prefixes(&p["PrimaryRoutes"]).collect();
        let exit = node.exit.as_deref().is_some_and(|selected| {
            [
                p["Name"].as_str(),
                p["StableID"].as_str(),
                p["Hostinfo"]["Hostname"].as_str(),
            ]
            .into_iter()
            .flatten()
            .any(|name| {
                name.trim_end_matches('.')
                    .eq_ignore_ascii_case(selected.trim_end_matches('.'))
            }) || selected
                .parse::<IpAddr>()
                .is_ok_and(|ip| addrs.iter().any(|a| a.addr() == ip))
        });
        let endpoint = p["Endpoints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str()?.parse::<SocketAddr>().ok())
            .filter(|a| {
                a.port() != 0
                    && !a.ip().is_multicast()
                    && !a.ip().is_unspecified()
                    && !matches!(a.ip(),IpAddr::V4(v) if v.is_broadcast())
                    && (!a.ip().is_loopback()
                        || node
                            .authority
                            .host()
                            .parse::<Ipv4Addr>()
                            .is_ok_and(|v| v.is_loopback()))
            })
            .min_by_key(|a| {
                // An OS tunnel can advertise a documentation prefix alongside real
                // LAN candidates. Keep it available for labs, but try routable addresses first.
                let documentation = match a.ip() {
                    IpAddr::V4(v) => v.is_documentation(),
                    IpAddr::V6(v) => v.segments()[..2] == [0x2001, 0xdb8],
                };
                (documentation, private_lan(a.ip()) || a.ip().is_loopback(), a.is_ipv6())
            });
        let disco = key(&p["DiscoKey"], "discokey:").ok();
        let allowed = if p["AllowedIPs"].is_null() {
            &p["Addresses"]
        } else {
            &p["AllowedIPs"]
        };
        for prefix in prefixes(allowed) {
            if addrs.contains(&prefix)
                || (prefix.prefix_len() == 0 && exit && p["Online"].as_bool() != Some(false))
                || (node.accept_routes && prefix.prefix_len() > 0 && primary.contains(&prefix))
            {
                entries.push(Route {
                    endpoint,
                    disco,
                    prefix,
                    peer: public.to_bytes(),
                    region,
                    until,
                });
            }
        }
    }
    entries.sort_by_key(|r| (std::cmp::Reverse(r.prefix.prefix_len()), r.peer));
    entries
}
async fn full(stream: &mut MapStream) -> io::Result<Value> {
    loop {
        let v = stream.next().await?;
        if v["Node"].is_object() {
            return Ok(v);
        }
    }
}
#[derive(Clone)]
pub(crate) struct RelayQueue {
    packets: mpsc::Sender<Datagram>,
    ready: Arc<std::sync::atomic::AtomicBool>,
}
impl RelayQueue {
    #[cfg(test)]
    pub(crate) fn for_test(packets: mpsc::Sender<Datagram>) -> Self {
        Self { packets, ready: Arc::new(true.into()) }
    }
    pub(crate) async fn send(&self, packet: Datagram) -> io::Result<()> {
        if self.ready.load(std::sync::atomic::Ordering::Acquire) {
            return self
                .packets
                .send(packet)
                .await
                .map_err(|_| invalid("DERP closed"));
        }
        // A failed or slow relay dial must not stop this peer from receiving
        // UDP handshakes and DISCO replies on its independently usable path.
        match self.packets.try_send(packet) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(invalid("DERP closed")),
        }
    }
}
struct Channels {
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: mpsc::Sender<Vec<u8>>,
}
// Owned by one installed configuration and one node identity. These entries
// contain WireGuard state only; the current control map authorizes each use.
struct Retained {
    expires: i64,
    overlay: [Option<IpAddr>; 2],
    prefixes: Vec<IpNet>,
    disco: Option<PublicKey>,
    state: Arc<tokio::sync::Mutex<wireguard::WireSession>>,
}
type PeerSessions = HashMap<Key, Retained>;
#[derive(Default)]
struct SessionBank {
    peers: PeerSessions,
    permissions: Option<blake3::Hash>,
    expires: i64,
    paused_at: Option<Instant>,
}

impl SessionBank {
    fn authorize(&mut self, map: &Value, expires: i64, mobile: bool) -> io::Result<()> {
        let mut policy = blake3::Hasher::new();
        serde_json::to_writer(
            &mut policy,
            &(
                &map["PacketFilter"],
                &map["PacketFilters"],
                &map["Node"]["User"],
                &map["Node"]["Tags"],
            ),
        )?;
        let policy = policy.finalize();
        if !mobile
            || self.permissions != Some(policy)
            || self.expires <= now()
            || self
                .paused_at
                .is_some_and(|t| t.elapsed() > Duration::from_secs(5))
        {
            self.peers.clear();
        }
        self.expires = expires;
        self.permissions = Some(policy);
        Ok(())
    }
}

// Mark the end of service even when Android cancels the old control future.
struct PauseOnDrop<'a>(&'a mut Option<Instant>);
impl Drop for PauseOnDrop<'_> {
    fn drop(&mut self) {
        *self.0 = Some(Instant::now());
    }
}
type RelayEndpoint = (Authority, Option<IpAddr>);
fn relay_endpoints(regions: &Value, region: u16) -> Vec<RelayEndpoint> {
    regions[region.to_string()]["Nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|server| {
            if server["STUNOnly"] == true {
                return None;
            }
            let host = server["HostName"].as_str()?;
            let port = server["DERPPort"]
                .as_u64()
                .filter(|p| *p != 0)
                .unwrap_or(443);
            let authority = format!("{host}:{port}").parse::<Authority>().ok()?;
            let ip = ["IPv4", "IPv6"]
                .into_iter()
                .find_map(|k| server[k].as_str()?.parse().ok());
            Some((authority, ip))
        })
        .collect()
}

type RelayConnection = BoxFuture<'static, io::Result<Relay<BoxStream>>>;
#[derive(Default)]
struct WarmPaths {
    direct: HashMap<Key, (SocketAddr, PublicKey, wireguard::DirectPath)>,
    relay: Option<(u16, RelayEndpoint, RelayConnection)>,
}

// Owned by a single live, authorized map. A worker only takes a copy of
// endpoint hints on a real network change; it cannot use them to admit traffic.
struct HandoverHints {
    preparing: tokio::sync::watch::Sender<Option<u16>>,
    live: tokio::sync::watch::Receiver<()>,
    until: i64,
    home: u16,
    policy: blake3::Hash,
    relay_endpoints: HashMap<u16, RelayEndpoint>,
    routes: Arc<Vec<Route>>,
    paths: HashMap<Key, (u64, Arc<wireguard::PathState>)>,
}
#[derive(Default)]
struct HintState {
    live: std::sync::Weak<HandoverHints>,
    last_relay: Option<(Instant, i64, u16, RelayEndpoint)>,
    discovery: Vec<DiscoveryHint>,
    withdrawn: Option<Instant>,
}
type LiveHints = std::sync::Mutex<HintState>;
struct MapHints<'a>(&'a LiveHints, Arc<HandoverHints>, #[allow(dead_code)] tokio::sync::watch::Sender<()>);
impl Drop for MapHints<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock().unwrap();
        // No routes, tunnel keys or forwarding rights survive map withdrawal.
        // Discovery can ask a recently active peer to test a new NAT port.
        let plan = HandoverPlan::from_live(&self.1);
        state.discovery = plan.direct;
        for hint in &mut state.discovery { hint.worker = Default::default(); }
        state.withdrawn = Some(Instant::now());
        let fallback = self
            .1
            .relay_endpoints
            .get(&self.1.home)
            .cloned()
            .map(|ep| (self.1.home, ep));
        state.last_relay = plan
            .relay
            .or(fallback)
            .map(|(r, ep)| (Instant::now(), self.1.until, r, ep));
    }
}

fn map_policy(map: &Value) -> blake3::Hash {
    // A changed authorization or peer map must take effect without waiting for
    // a relay handshake. Ignore transport bookkeeping such as ControlTime.
    let mut digest = blake3::Hasher::new();
    for node in std::iter::once(&map["Node"]).chain(map["Peers"].as_array().into_iter().flatten()) {
        // Peer identity, routes, expiry, tags and capabilities remain part of the
        // policy comparison. Timestamps and physical endpoint changes do not.
        let fields: std::collections::BTreeMap<_, _> = node
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(key, _)| !matches!(key.as_str(), "LastSeen" | "Endpoints" | "Online"))
            .collect();
        serde_json::to_writer(&mut digest, &fields).expect("in-memory writer");
    }
    serde_json::to_writer(&mut digest, &(&map["PacketFilter"], &map["PacketFilters"]))
        .expect("in-memory writer");
    digest.finalize()
}

#[derive(Clone)]
struct DiscoveryHint {
    region: u16,
    worker: std::sync::Weak<wireguard::PathState>,
    node: Key,
    key: PublicKey,
    endpoint: SocketAddr,
    until: i64,
}
#[derive(Default)]
struct HandoverPlan {
    preparing: Option<tokio::sync::watch::Sender<Option<u16>>>,
    live: Option<tokio::sync::watch::Receiver<()>>,
    direct: Vec<DiscoveryHint>,
    relay: Option<(u16, RelayEndpoint)>,
    using_relay: bool,
    policy: Option<blake3::Hash>,
}
impl HandoverPlan {
    fn current(hints: &LiveHints) -> Self {
        let state = hints.lock().unwrap();
        let mut plan = if let Some(live) = state.live.upgrade() {
            Self::from_live(&live)
        } else {
            let mut plan = Self::default();
            if state.withdrawn.is_some_and(|t| t.elapsed() <= Duration::from_secs(4)) {
                plan.direct.extend(state.discovery.iter().filter(|h| h.until > now()).cloned());
            }
            plan
        };
        if plan.relay.is_none() {
            if let Some((last, until, region, endpoint)) = &state.last_relay {
                if last.elapsed() <= Duration::from_secs(4) && *until > now() {
                    plan.relay = Some((*region, endpoint.clone()));
                }
            }
        }
        plan
    }
    fn from_live(hints: &HandoverHints) -> Self {
        let mut plan = Self::default();
        let at = now();
        if hints.until <= at {
            return plan;
        }
        plan.policy = Some(hints.policy);
        plan.live = Some(hints.live.clone());
        plan.preparing = Some(hints.preparing.clone());
        for (key, (_, path)) in &hints.paths {
            let Some((address, region)) = path.recent() else {
                continue;
            };
            let Some(route) = hints.routes.iter().find(|r| &r.peer == key && r.until > at) else {
                continue;
            };
            let region = if region == 0 { hints.home } else { region };
            if plan.relay.is_none() || (address.is_none() && !plan.using_relay) {
                if let Some(endpoint) = hints.relay_endpoints.get(&region) {
                    plan.relay = Some((region, endpoint.clone()));
                    plan.using_relay = address.is_none();
                }
            }
            if let (Some(endpoint), Some(disco)) = (address, route.disco) {
                if route.endpoint == Some(endpoint) && plan.direct.len() < 8 {
                    plan.direct.push(DiscoveryHint {
                        region,
                        worker: Arc::downgrade(path),
                        node: *key,
                        key: disco,
                        endpoint,
                        until: hints.until.min(route.until),
                    });
                }
            }
        }
        plan
    }
}

struct Mesh<'a, N> {
    preparing: tokio::sync::watch::Receiver<Option<u16>>,
    node: &'a Node,
    sessions: &'a mut PeerSessions,
    network: Arc<N>,
    regions: &'a Value,
    warm: WarmPaths,
    overlay: [Option<IpAddr>; 2],
    local: Ipv4Addr,
    replies: &'a mpsc::Sender<Vec<u8>>,
    incoming: mpsc::Sender<Datagram>,
    routes: Arc<Vec<Route>>,
    workers: HashMap<Key, Channels>,
    paths: HashMap<Key, (u64, Arc<wireguard::PathState>)>,
    relays: HashMap<u16, RelayQueue>,
    jobs: JoinSet<()>,
    peer_relays: PeerRelays,
    inbound_rules: HashMap<Key, crate::mesh_inbound::Policy>,
}
impl<N: Network + Send + Sync + 'static> Mesh<'_, N> {
    /// 经 DERP 发一条 disco 消息（[region] 是对方的家区域，0 = 本机的）
    async fn send_disco(&mut self, to: Key, region: u16, home: u16, packet: Vec<u8>) {
        let region = if region == 0 { home } else { region };
        if let Ok(queue) = self.region(region) {
            let _ = queue.send((PublicKey::from(to), packet)).await;
        }
    }
    fn peer_region(&self, peer: &Key) -> u16 {
        self.routes.iter().find(|r| &r.peer == peer).map(|r| r.region).unwrap_or(0)
    }
    /// 经 DERP 收到的 disco 消息里与设备中继有关的两种：分配应答、对端的 CallMeMaybeVia。处理了返回 true，
    /// 其它的照旧交给对端的传输任务
    async fn relay_disco(&mut self, from: Key, data: &[u8], home: u16) -> bool {
        use meow_ts_control::disco::{Disco, Message};
        let Some(sender) = Disco::sender(data) else { return false };
        let opened = |disco: &PublicKey| {
            (disco.as_bytes() == &sender)
                .then(|| Disco::new(&self.node.identity, *disco).ok()?.open(data))
                .flatten()
        };
        let server = self.peer_relays.servers.iter().find(|s| s.node == from).map(|s| s.disco);
        let peer = self.peer_relays.capable.get(&from).copied();
        match server.as_ref().and_then(opened).or_else(|| peer.as_ref().and_then(opened)) {
            Some(Message::AllocateResponse { generation, endpoint }) if server.is_some() => {
                let Some((peer, _)) = self.peer_relays.pending.remove(&(from, generation)) else { return true };
                let Some(peer_disco) = self.peer_relays.capable.get(&peer).copied() else { return true };
                if !relay_pair(&endpoint, &PublicKey::from(&self.node.identity.disco), &peer_disco) {
                    return true;
                }
                self.peer_relays.server_nodes.insert(endpoint.server, from);
                let via = self.peer_relays.relay_name(Some(from), &endpoint);
                // 告诉对端经这个端点找本机，再自己去握手
                if let Ok(packet) = Disco::new(&self.node.identity, peer_disco)
                    .and_then(|d| d.seal_message(&Message::CallMeMaybeVia(endpoint.clone())))
                {
                    let region = self.peer_region(&peer);
                    self.send_disco(peer, region, home, packet).await;
                }
                self.bind_relay(peer, peer_disco, endpoint, via);
                true
            }
            Some(Message::CallMeMaybeVia(endpoint)) if peer.is_some() => {
                let peer_disco = peer.unwrap();
                // 本机没在和它通信（没有传输任务）就不理：这边的喵窝只发起、不接受入站
                if self.workers.contains_key(&from)
                    && relay_pair(&endpoint, &PublicKey::from(&self.node.identity.disco), &peer_disco)
                {
                    let via = self.peer_relays.relay_name(None, &endpoint);
                    self.bind_relay(from, peer_disco, endpoint, via);
                }
                true
            }
            _ => false,
        }
    }
    fn bind_relay(&mut self, peer: Key, peer_disco: PublicKey, endpoint: meow_ts_control::disco::RelayEndpoint, via: Option<String>) {
        let Some((_, status)) = self.paths.get(&peer) else { return };
        if status.relay_alive() {
            return;
        }
        let id = (endpoint.server, endpoint.vni);
        if let Some((lamport, at)) = self.peer_relays.binding.get(&id) {
            if *lamport >= endpoint.lamport && at.elapsed() < RELAY_DISCOVERY {
                return;
            }
        }
        let (Ok(server), Ok(remote)) = (
            meow_ts_control::disco::Disco::new(&self.node.identity, PublicKey::from(endpoint.server)),
            meow_ts_control::disco::Disco::new(&self.node.identity, peer_disco),
        ) else {
            return;
        };
        self.peer_relays.binding.insert(id, (endpoint.lamport, Instant::now()));
        let generation = self.peer_relays.next_generation();
        let status = status.clone();
        let network = self.network.clone();
        let underlay = self.node.underlay.get().cloned();
        self.jobs.spawn(async move {
            let name = via.clone();
            match wireguard::bind_relay(network.as_ref(), underlay.as_ref(), server, remote, &endpoint, generation, via).await {
                Ok(path) => {
                    let (addr, vni) = path.label();
                    if status.install_relay(path) {
                        let name = name.map(|n| format!("{n}（{addr}）")).unwrap_or_else(|| addr.to_string());
                        crate::observe::log("info", &format!("喵窝：经设备中继 {name} 连上对端（vni {vni}）"));
                    }
                }
                Err(e) => crate::observe::log("debug", &format!("喵窝：设备中继握手失败 {e}")),
            }
        });
    }
    /// 定时（5 秒一轮）：正在通信、近 6.5 秒没有直连、设备中继也不通的对端，每 [RELAY_DISCOVERY] 向授权的中继设备
    /// 申请一次端点。对端刚开始通信时先等几秒，给直连打洞留时间
    async fn discover_relays(&mut self, home: u16) {
        use meow_ts_control::disco::{Disco, Message};
        self.peer_relays.pending.retain(|_, (_, t)| t.elapsed() < RELAY_ALLOCATE_TIMEOUT);
        self.peer_relays.binding.retain(|_, (_, t)| t.elapsed() < RELAY_DISCOVERY * 2);
        let peers: Vec<Key> = self.workers.iter().filter(|(_, ch)| !ch.outgoing.is_closed()).map(|(k, _)| *k).collect();
        self.peer_relays.tried.retain(|k, _| peers.contains(k));
        if self.peer_relays.servers.is_empty() {
            return;
        }
        let own = PublicKey::from(&self.node.identity.disco);
        let now = Instant::now();
        for k in peers {
            let Some(peer_disco) = self.peer_relays.capable.get(&k).copied() else { continue };
            let Some((_, status)) = self.paths.get(&k) else { continue };
            if status.direct_within(Duration::from_millis(6500)) || status.relay_alive() || !status.active_within(Duration::from_secs(60)) {
                continue;
            }
            let first = now.checked_sub(RELAY_DISCOVERY - Duration::from_secs(5)).unwrap_or(now);
            if self.peer_relays.tried.entry(k).or_insert(first).elapsed() < RELAY_DISCOVERY {
                continue;
            }
            self.peer_relays.tried.insert(k, now);
            let mut clients = [*own.as_bytes(), *peer_disco.as_bytes()];
            clients.sort();
            let servers: Vec<_> = self.peer_relays.servers.iter().filter(|s| s.node != k).take(4).cloned().collect();
            for server in servers {
                let generation = self.peer_relays.next_generation();
                let Ok(packet) = Disco::new(&self.node.identity, server.disco)
                    .and_then(|d| d.seal_message(&Message::AllocateRequest { clients, generation }))
                else {
                    continue;
                };
                self.peer_relays.pending.insert((server.node, generation), (k, now));
                self.send_disco(server.node, server.region, home, packet).await;
            }
        }
    }
    fn region(&mut self, region: u16) -> io::Result<RelayQueue> {
        if let Some(sender) = self.relays.get(&region) {
            return Ok(sender.clone());
        }
        let endpoints = relay_endpoints(self.regions, region);
        if endpoints.is_empty() {
            return Err(invalid("no usable DERP server"));
        }
        let (packets, mut queue) = mpsc::channel(128);
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let out = RelayQueue {
            packets,
            ready: ready.clone(),
        };
        let incoming = self.incoming.clone();
        let network = self.network.clone();
        let roots = self.node.roots.clone();
        let underlay = self.node.underlay.get().cloned();
        let key = self.node.identity.node.clone();
        let prepared = if self
            .warm
            .relay
            .as_ref()
            .is_some_and(|(id, endpoint, _)| *id == region && endpoints.contains(endpoint))
        {
            self.warm.relay.take().map(|(_, _, open)| open)
        } else {
            None
        };
        // An authenticated map authorizes the direct peer already. Dial the
        // relay in parallel, retaining the first fallback frames in its queue.
        let mut reservation = self.preparing.clone();
        self.jobs.spawn(async move {
            if let Some(open) = prepared {
                if let Ok(Ok(relay)) = timeout(Duration::from_secs(2), open).await {
                    ready.store(true, std::sync::atomic::Ordering::Release);
                    let _ = relay.pump(&mut queue, &incoming).await;
                    ready.store(false, std::sync::atomic::Ordering::Release);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            let mut delay = 1;
            'reconnect: loop {
                // A prepared connection for this region will own the node's
                // DERP slot. Keep an established incumbent, but do not race
                // another registration against its replacement after EOF.
                if reservation.wait_for(|owner| *owner != Some(region)).await.is_err() {
                    return;
                }
                for (authority, ip) in &endpoints {
                    let open = async {
                        let socket =
                            Node::connect(&roots,underlay.as_ref(), network.as_ref(), authority, *ip, true).await?;
                        Relay::connect(socket, authority, &key).await
                    };
                    let result = tokio::select! {
                        biased;
                        change = reservation.wait_for(|owner| *owner == Some(region)) => {
                            if change.is_err() { return; }
                            continue 'reconnect;
                        }
                        result = timeout(Duration::from_secs(6), open) => result,
                    };
                    if let Ok(Ok(relay)) = result {
                        ready.store(true, std::sync::atomic::Ordering::Release);
                        let _ = relay.pump(&mut queue, &incoming).await;
                        ready.store(false, std::sync::atomic::Ordering::Release);
                        delay = 1;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_secs(delay)).await;
                delay = (delay * 2).min(30);
            }
        });
        self.relays.insert(region, out.clone());
        Ok(out)
    }
    async fn outbound(&mut self, packet: Vec<u8>, home: u16) -> io::Result<()> {
        let Some((flow, _, _, _)) = wireguard::endpoints(&packet) else {
            return Ok(());
        };
        let t = now();
        let Some(route) = self
            .routes
            .iter()
            .find(|r| r.until > t && r.prefix.contains(&flow.dst.ip()))
        else {
            return Ok(());
        };
        if self.node.allow_lan && route.prefix.prefix_len() == 0 && private_lan(flow.dst.ip()) {
            // Includes first packets queued while the control map was loading.
            return Ok(());
        }
        let k = route.peer;
        if let Some(worker) = self.workers.get(&k) {
            if !worker.outgoing.is_closed() {
                let _ = worker.outgoing.try_send(packet);
                return Ok(());
            }
            self.workers.remove(&k);
        }
        self.start_peer(route.clone(), home).await?;
        if let Some(ch) = self.workers.get(&k) {
            let _ = ch.outgoing.try_send(packet);
        }
        Ok(())
    }
    async fn start_peer(&mut self, route: Route, home: u16) -> io::Result<()> {
        if self.workers.len() >= 128 {
            return Ok(());
        }
        let k = route.peer;
        let region = if route.region == 0 {
            home
        } else {
            route.region
        };
        let endpoint = route.endpoint;
        let disco = route
            .disco
            .and_then(|k| meow_ts_control::disco::Disco::new(&self.node.identity, k).ok());
        let relay = self.region(region)?;
        let direct = match self.warm.direct.remove(&k) {
            Some((addr, key, path)) if Some(addr) == endpoint && Some(key) == route.disco => {
                Some(path)
            }
            _ => match endpoint {
                Some(addr) => wireguard::DirectPath::new(self.network.as_ref(),self.node.underlay.get(), addr, disco)
                    .await
                    .ok(),
                None => None,
            },
        };
        let (outgoing, mut rx) = mpsc::channel(128);
        let (incoming, from_relay) = mpsc::channel(128);
        let status = self.paths.get(&k).map(|(_, p)| p.clone()).unwrap_or_default();
        let handover = status.subscribe();
        let relay_handover = status.subscribe_relay();
        let link = Link::Mesh {
            to_relay: relay,
            from_relay,
            key: PublicKey::from(k),
            status,
            handover,
            region,
            direct,
            previous: None,
            relay: None,
            relay_handover,
        };
        let prefixes: Vec<_> = self
            .routes
            .iter()
            .filter(|r| r.peer == k)
            .map(|r| r.prefix)
            .collect();
        let peer = Peer::mesh(
            self.overlay,
            self.node.identity.node.to_bytes(),
            k,
            prefixes.clone(),
        );
        if self.sessions.len() >= 128 && !self.sessions.contains_key(&k) {
            // Expired idle workers need no reserved slot.
            self.sessions
                .retain(|key, _| self.workers.contains_key(key));
        }
        let state = match self.sessions.get(&k) {
            Some(old)
                if old.expires > now()
                    && old.overlay == self.overlay
                    && old.prefixes == prefixes
                    && old.disco == route.disco =>
            {
                old.state.clone()
            }
            _ => {
                let state = Arc::new(tokio::sync::Mutex::new(wireguard::WireSession::new(&peer)?));
                self.sessions.insert(
                    k,
                    Retained {
                        expires: route.until,
                        overlay: self.overlay,
                        prefixes,
                        disco: route.disco,
                        state: state.clone(),
                    },
                );
                state
            }
        };
        let replies = self.replies.clone();
        let local = self.local;
        let inbound = self.inbound_rules.get(&k).map(|policy| {
            crate::mesh_inbound::Peer::new(policy.clone(), self.node.inbound_host.clone(), peer.mtu)
        });
        self.jobs.spawn(async move {
            // Exclusive for the lifetime of this transport, never per packet.
            let mut state = state.lock().await;
            let transfer = wireguard::transfer_session(&mut rx, replies, local, &peer, link, &mut state, inbound);
            if route.until == i64::MAX {
                let _ = transfer.await;
            } else {
                let remaining =
                    Duration::from_secs(route.until.saturating_sub(now()).max(0) as u64);
                let _ = timeout(remaining, transfer).await;
            }
        });
        self.workers.insert(k, Channels { outgoing, incoming });
        Ok(())
    }
    async fn inbound(&mut self, key: PublicKey, data: Vec<u8>, home: u16) {
        let k = key.to_bytes();
        if meow_ts_control::disco::Disco::is_message(&data) && self.relay_disco(k, &data, home).await {
            return;
        }
        let Some(route) = self.routes.iter().find(|r| r.peer == k && r.until > now()) else {
            return;
        };
        if !self.workers.contains_key(&k) && self.inbound_rules.contains_key(&k)
            && matches!(boringtun::noise::Tunn::parse_incoming_packet(&data),
                Ok(boringtun::noise::Packet::HandshakeInit(_)))
        {
            let _ = self.start_peer(route.clone(), home).await;
        }
        if let Some(peer) = self.workers.get(&k) {
            let _ = peer.incoming.try_send(data);
        }
    }
}
// A hint can survive replacing the Android TUN. It contains no route or authorization.
type HintKey = (Authority, Key);
static HOME_HINTS: std::sync::LazyLock<std::sync::Mutex<HashMap<HintKey, u16>>> =
    std::sync::LazyLock::new(Default::default);
fn hint_key(node: &Node) -> HintKey {
    (
        node.authority.clone(),
        PublicKey::from(&node.identity.node).to_bytes(),
    )
}
fn region_hint(node: &Node) -> u16 {
    HOME_HINTS
        .lock()
        .unwrap()
        .get(&hint_key(node))
        .copied()
        .unwrap_or(0)
}
fn preferred_region(map: &Value, hint: u16) -> io::Result<u16> {
    let regions = map["DERPMap"]["Regions"]
        .as_object()
        .ok_or(invalid("no DERP map"))?;
    let usable = |v: &Value| {
        v["Nodes"].as_array().is_some_and(|nodes| {
            nodes.iter().any(|n| {
                n["STUNOnly"] != true && n["HostName"].as_str().is_some_and(|h| !h.is_empty())
            })
        })
    };
    if hint != 0 && regions.get(&hint.to_string()).is_some_and(usable) {
        return Ok(hint);
    }
    regions
        .iter()
        .filter(|(_, v)| usable(v))
        .filter_map(|(k, _)| k.parse::<u16>().ok())
        .filter(|r| *r != 0)
        .min()
        .ok_or(invalid("no DERP region"))
}
type FullMap = (MapStream, Value, u16, WarmPaths);

fn authorized(node: &Node, map: &Value, resuming: bool) -> io::Result<i64> {
    let own = &map["Node"];
    if key(&own["Key"], "nodekey:")? != PublicKey::from(&node.identity.node) {
        return Err(invalid("Tailscale identity mismatch"));
    }
    if resuming && own["MachineAuthorized"] != true {
        return Err(invalid("Tailscale authorization needs registration"));
    }
    expiration(own)
        .filter(|expiry| *expiry > now())
        .ok_or(invalid("Tailscale node expired"))
}
async fn fetch_map(node: &Node, session: &mut Session) -> io::Result<FullMap> {
    // Remember only the region number. Every route, peer key and address must
    // still come from this connection's authenticated, unexpired full map.
    let hint = region_hint(node);
    timeout(Duration::from_secs(15), async {
        let mut stream = session
            .map_stream(&node.identity, &node.hostname, hint)
            .await?;
        let mut map = full(&mut stream).await?;
        let home = preferred_region(&map, hint)?;
        if hint != home {
            drop(stream);
            stream = session
                .map_stream(&node.identity, &node.hostname, home)
                .await?;
            map = full(&mut stream).await?;
        }
        Ok::<_, io::Error>((stream, map, home, WarmPaths::default()))
    })
    .await?
}

async fn snapshot<N: Network + Send + Sync + 'static>(
    node: &Node,
    net: Arc<N>,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    replies: &mpsc::Sender<Vec<u8>>,
    local: Ipv4Addr,
    full: &mut FullMap,
    registration: &mut Option<Arc<Registration>>,
    resuming: bool,
    bank: &mut SessionBank,
    hints: &LiveHints,
    accept_inbound: bool,
) -> io::Result<Option<Value>> {
    let (stream, map, home, warm) = full;
    let map = &*map;
    let home = *home;
    let warm = std::mem::take(warm);
    let until = authorized(node, map, resuming)?;
    let own = &map["Node"];
    let mut overlay = [None, None];
    for n in prefixes(&own["Addresses"]).filter(host_route) {
        overlay[usize::from(n.addr().is_ipv6())].get_or_insert(n.addr());
    }
    if overlay == [None, None] {
        return Err(invalid("missing local mesh address"));
    }
    let mobile = net.network_changes().is_some();
    bank.authorize(map, until, mobile)?;
    let _pause = PauseOnDrop(&mut bank.paused_at);
    let sessions = &mut bank.peers;
    let (incoming, mut encrypted) = mpsc::channel::<Datagram>(128);
    let approved = routes(node, map);
    sessions
        .retain(|key, state| state.overlay == overlay && approved.iter().any(|r| &r.peer == key));
    let existing: Vec<_> = sessions
        .keys()
        .filter_map(|key| approved.iter().find(|r| &r.peer == key).cloned())
        .collect();
    let (preparing, prepared_region) = tokio::sync::watch::channel(None);
    let mut inbound_rules = HashMap::new();
    if accept_inbound {
        for p in map["Peers"].as_array().into_iter().flatten() {
            let Ok(peer_key) = key(&p["Key"], "nodekey:") else {
                continue;
            };
            let k = peer_key.to_bytes();
            let sources = prefixes(&p["Addresses"])
                .filter(host_route)
                .filter(|ip| approved.iter().any(|r| r.peer == k && r.prefix == *ip))
                .map(|ip| ip.addr());
            let policy = crate::mesh_inbound::Policy::from_map(map, sources, overlay);
            if !policy.is_empty() {
                inbound_rules.insert(k, policy);
            }
        }
    }
    let mut mesh = Mesh {
        preparing: prepared_region,
        node,
        sessions,
        network: net,
        regions: &map["DERPMap"]["Regions"],
        warm,
        overlay,
        paths: map["Peers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| {
                Some((
                    key(&p["Key"], "nodekey:").ok()?.to_bytes(),
                    (p["ID"].as_u64()?, Arc::default()),
                ))
            })
            .collect(),
        local,
        replies,
        incoming,
        routes: Arc::new(approved),
        jobs: JoinSet::new(),
        workers: HashMap::new(),
        relays: HashMap::new(),
        peer_relays: PeerRelays::from_map(map),
        inbound_rules,
    };
    let _current_map = mobile.then(|| {
        let (lifetime, live) = tokio::sync::watch::channel(());
        let live = Arc::new(HandoverHints {
            preparing: preparing.clone(),
            live,
            until,
            home,
            policy: map_policy(map),
            paths: mesh.paths.clone(),
            routes: mesh.routes.clone(),
            relay_endpoints: mesh
                .regions
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(id, _)| {
                    let id = id.parse().ok()?;
                    Some((id, relay_endpoints(mesh.regions, id).into_iter().next()?))
                })
                .collect(),
        });
        hints.lock().unwrap().live = Arc::downgrade(&live);
        MapHints(hints, live, lifetime)
    });
    mesh.region(home)?;
    {
        let mut hints = HOME_HINTS.lock().unwrap();
        if hints.len() >= 64 && !hints.contains_key(&hint_key(node)) {
            hints.clear();
        }
        hints.insert(hint_key(node), home);
    }
    let mut names = HashMap::new();
    for peer in map["Peers"].as_array().into_iter().flatten() {
        let Some(name) = peer["Name"].as_str() else {
            continue;
        };
        let Ok(key) = key(&peer["Key"], "nodekey:") else {
            continue;
        };
        for addr in prefixes(&peer["Addresses"]).filter(host_route) {
            if let Some(allowed) = mesh
                .routes
                .iter()
                .find(|r| r.prefix == addr && r.peer == key.to_bytes())
            {
                names
                    .entry(name.trim_end_matches('.').to_ascii_lowercase())
                    .or_insert_with(Vec::new)
                    .push((addr.addr(), until.min(allowed.until)));
            }
        }
    }
    let peers: Vec<_> = map["Peers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(summarize)
        .collect();
    let _status = Arc::new(ActiveRoutes {
        status: serde_json::json!({"state":"Running","self":summarize(own),"peers":peers}),
        routes: mesh.routes.clone(),
        paths: mesh.paths.values().cloned().collect(),
        region_codes: region_codes(mesh.regions),
        exit: node.exit.clone(),
        accept_routes: node.accept_routes,
        expires: until,
    });
    {
        let mut maps = STATUS.lock().unwrap();
        maps.retain(|_, v| v.strong_count() != 0);
        maps.insert(node.storage_id.clone(), Arc::downgrade(&_status));
    }
    *registration = Some(Registration::publish(node, summarize(own), until));
    node.directory.publish(Some(names));
    // Withdrawing the map also withdraws DNS answers when the worker is cancelled.
    struct ActiveMap<'a>(&'a crate::mesh_dns::Directory);
    impl Drop for ActiveMap<'_> {
        fn drop(&mut self) {
            self.0.publish(None)
        }
    }
    let _active = ActiveMap(&node.directory);
    for route in existing {
        mesh.start_peer(route, home).await?;
    }
    if accept_inbound {
        mesh.region(home)?;
    }
    mesh.warm = WarmPaths::default();

    let expiration = async {
        if until == i64::MAX {
            std::future::pending().await
        } else {
            tokio::time::sleep(Duration::from_secs(
                until.saturating_sub(now()).max(0) as u64
            ))
            .await
        }
    };
    tokio::pin!(expiration);
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(150);
    let mut relay_tick = tokio::time::interval(Duration::from_secs(5));
    relay_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if until <= now() {
            return Err(invalid("Tailscale node expired"));
        }
        tokio::select! {
            biased;
            _=&mut expiration=>return Err(invalid("Tailscale node expired")),
            change=stream.next()=>{
                let change=change?;
                deadline=tokio::time::Instant::now()+Duration::from_secs(150);
                if change["KeepAlive"] == true { continue; }
                // Withdraw this snapshot before installing a changed peer map.
                if node.exit.is_some() && change.get("OnlineChange").is_some() {return Ok(Some(change));}
                if change.as_object().is_none_or(|obj|obj.keys().any(|k|!matches!(k.as_str(),"KeepAlive"|"ControlTime"|"PingRequest"|"OnlineChange"|"PeerSeenChange"))) {return Ok(Some(change));}
            }
            _=tokio::time::sleep_until(deadline)=>return Err(invalid("network map timed out")),
            Some(_)=mesh.jobs.join_next()=>{
                mesh.workers.retain(|_,v|!v.outgoing.is_closed());
                mesh.sessions.retain(|key,_|mesh.workers.contains_key(key));
                if mesh.relays.values().any(|tx|tx.packets.is_closed()){return Ok(None);}
            }
            Some((key,packet))=encrypted.recv()=>mesh.inbound(key,packet,home).await,
            _=relay_tick.tick()=>mesh.discover_relays(home).await,
            packet=rx.recv()=>mesh.outbound(packet.ok_or(invalid("TUN closed"))?,home).await?,
        }
    }
}
async fn changed(changes: &mut Option<tokio::sync::watch::Receiver<u64>>) {
    if let Some(watch) = changes {
        if watch.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending().await
}

struct ReservedRelay(tokio::sync::watch::Sender<Option<u16>>);
impl Drop for ReservedRelay {
    fn drop(&mut self) { self.0.send_replace(None); }
}

enum StagedRelay {
    Greeting(Greeting<BoxStream>),
    Connected(Relay<BoxStream>),
}
// Continue serving the incumbent authorized map while opening the control
// connection on the replacement network. A newer Android callback supersedes
// the unfinished dial. The old session still processes revocations meanwhile.
async fn prepare_handover<N: Network>(
    node: &Node,
    net: &N,
    changes: &mut Option<tokio::sync::watch::Receiver<u64>>,
    started: &std::sync::atomic::AtomicBool,
    hints: &LiveHints,
    already_changed: bool,
) -> io::Result<(Session, FullMap)> {
    if !already_changed {
        changed(changes).await;
    }
    started.store(true, std::sync::atomic::Ordering::Relaxed);
    loop {
        let prepare = async {
            let plan = HandoverPlan::current(hints);
            let _reservation = plan.preparing.zip(plan.relay.as_ref()).map(|(owner, (region, _))| {
                owner.send_replace(Some(*region));
                ReservedRelay(owner)
            });
            let mut direct = Vec::new();
            for hint in plan.direct {
                let Ok(disco) = meow_ts_control::disco::Disco::new(&node.identity, hint.key) else {
                    continue;
                };
                if let Ok(mut path) = wireguard::DirectPath::new(net,node.underlay.get(), hint.endpoint, Some(disco)).await {
                    if path.probe().await.is_ok() {
                        let mut needs_discovery = true;
                        if let Some(worker) = hint.worker.upgrade() {
                            if let Ok(disco) = meow_ts_control::disco::Disco::new(&node.identity, hint.key) {
                                let next = path.on_same_socket(disco);
                                match worker.install(path) {
                                    Ok(()) => { path = next; needs_discovery = false; }
                                    Err(unused) => path = unused,
                                }
                            }
                        }
                        direct.push((hint, path, needs_discovery));
                    }
                }
            }
            let greeting = plan.relay.map(|(region, endpoint)| {
                let address = endpoint.clone();
                let network = net.clone();
                let roots = node.roots.clone();
                let underlay = node.underlay.get().cloned();
                let key = node.identity.node.clone();
                let live = plan.live;
                let peers: Vec<_> = direct.iter().filter(|(hint, _, _)| {
                    !plan.using_relay && hint.region == region && hint.worker.upgrade().is_some()
                }).filter_map(|(hint, path, _)| {
                    let disco = meow_ts_control::disco::Disco::new(&node.identity, hint.key).ok()?;
                    Some((hint.clone(), path.observed.clone(), disco))
                }).collect();
                let mut task = JoinSet::new();
                task.spawn(async move {
                    let raw = Node::connect(&roots,underlay.as_ref(), &network, &address.0, address.1, true).await?;
                    let greeting = Greeting::read(raw, &address.0).await?;
                    let permitted = || live.as_ref().is_some_and(|lease| lease.has_changed().is_ok());
                    if permitted() && peers.iter().any(|(h, _, _)| h.until > now()) {
                        let relay = greeting.authenticate_with_discovery(&key, || {
                            if !permitted() { return Vec::new(); }
                            peers.iter().filter(|(h, _, _)| h.until > now()).filter_map(|(h, observed, disco)| {
                                let addr = (*observed.lock().unwrap())?;
                                Some((PublicKey::from(h.node), disco.call_me_maybe(addr).ok()?))
                            }).collect()
                        }).await?;
                        Ok::<_, io::Error>(StagedRelay::Connected(relay))
                    } else {
                        Ok(StagedRelay::Greeting(greeting))
                    }
                });
                (region, endpoint, task)
            });
            let control = async {
                let mut session = node.open(net).await?;
                let map = fetch_map(node, &mut session).await?;
                authorized(node, &map.1, true)?;
                Ok::<_, io::Error>((session, map))
            };
            // Drive the reverse challenge while awaiting control. Business
            // packets arriving here are never decrypted or delivered.
            let (session, mut map) = {
                let probes = futures_util::future::join_all(direct.iter_mut().filter_map(|(hint, path, needed)| {
                    needed.then(|| path.discover_until(hint.until))
                }));
                tokio::pin!(control);
                tokio::select! {
                    biased;
                    map = &mut control => map?,
                    _ = probes => control.await?,
                }
            };
            map.3.direct.extend(direct.into_iter().map(|(hint, path, _)| {
                (hint.node, (hint.endpoint, hint.key, path))
            }));
            if let Some((region, endpoint, mut task)) = greeting {
                if relay_endpoints(&map.1["DERPMap"]["Regions"], region).contains(&endpoint) {
                    let key = node.identity.node.clone();
                    let mut open: RelayConnection = async move {
                        let result = task
                            .join_next()
                            .await
                            .ok_or(invalid("relay preparation cancelled"))?;
                        match result.map_err(io::Error::other)?? {
                            StagedRelay::Greeting(greeting) => greeting.authenticate(&key).await,
                            StagedRelay::Connected(relay) => Ok(relay),
                        }
                    }
                    .boxed();
                    if plan.using_relay && plan.policy == Some(map_policy(&map.1)) {
                        // Incumbent traffic still flows here. If the new relay is
                        // slow, the worker takes over the same unfinished future.
                        if let Ok(result) = timeout(Duration::from_millis(950), &mut open).await {
                            open = std::future::ready(result).boxed();
                        }
                    }
                    map.3.relay = Some((region, endpoint, open));
                }
            }
            Ok((session, map))
        };
        tokio::select! {
            biased;
            _ = changed(changes) => continue,
            outcome = timeout(Duration::from_secs(3), prepare) => return outcome?,
        }
    }
}

pub(crate) async fn run<N: Network + Send + Sync + 'static>(
    mut rx: mpsc::Receiver<Vec<u8>>,
    replies: mpsc::Sender<Vec<u8>>,
    index: usize,
    local: Ipv4Addr,
    cfg: Arc<Config>,
    net: Arc<N>,
    receive: bool,
) {
    let Some(node) = cfg.proxies[index].tailscale.as_ref() else {
        return;
    };
    if cfg.proxies[index].dialer.is_some() {
        node.underlay.get_or_init(|| Underlay(Arc::downgrade(&cfg),index));
    }
    let mut delay = 1;
    let mut resume = node.network_handover && region_hint(node) != 0;
    let mut changes = net.network_changes();
    let mut prepared = None;
    let mut sessions = SessionBank::default();
    let hints = LiveHints::default();
    while !rx.is_closed() {
        let attempt_resume = resume;
        let serving = async {
            let (mut session, first) = match prepared.take() {
                Some((session, map)) => (session, Some(map)),
                None => (
                    timeout(Duration::from_secs(25), node.open(net.as_ref())).await??,
                    None,
                ),
            };
            if !attempt_resume {
                sessions.peers.clear();
                let mut pending = None;
                timeout(
                    Duration::from_secs(600),
                    session.register_with_login(
                        &node.identity,
                        &node.hostname,
                        &node.auth,
                        node.ephemeral,
                        |url| {
                            let state = Arc::new(ActiveRoutes {
                                status: serde_json::json!({"state":"NeedsLogin","authURL":url}),
                                routes: Arc::new(Vec::new()),
                                paths: HashMap::new(),
                                region_codes: HashMap::new(),
                                exit: None,
                                accept_routes: false,
                                expires: 0,
                            });
                            STATUS
                                .lock()
                                .unwrap()
                                .insert(node.storage_id.clone(), Arc::downgrade(&state));
                            pending = Some(state);
                            Ok(())
                        },
                    ),
                )
                .await??;
            }
            let mut registration = None;
            let mut map = match first {
                Some(map) => map,
                None => fetch_map(node, &mut session).await?,
            };
            loop {
                let delta = snapshot(
                    node,
                    net.clone(),
                    &mut rx,
                    &replies,
                    local,
                    &mut map,
                    &mut registration,
                    attempt_resume,
                    &mut sessions,
                    &hints,
                    node.accept_inbound && receive,
                )
                .await?;
                delay = 1;
                if rx.is_closed() {
                    return Ok::<(), io::Error>(());
                }
                if !delta.is_some_and(|delta| map_update::apply(&mut map.1, &delta).is_some()) {
                    map = fetch_map(node, &mut session).await?;
                }
            }
        };
        let started = std::sync::atomic::AtomicBool::new(false);
        let outcome = {
            let preparation =
                prepare_handover(node, net.as_ref(), &mut changes, &started, &hints, false);
            tokio::pin!(preparation);
            tokio::select! {
                biased;
                next = &mut preparation => Ok(next),
                result = serving => {
                    // Losing the old control socket can race opening the new one.
                    if started.load(std::sync::atomic::Ordering::Relaxed) { Ok(preparation.await) } else { Err(result) }
                }
            }
        };
        let result = match outcome {
            Ok(next) => {
                prepared = next.ok();
                resume = region_hint(node) != 0;
                delay = 1;
                continue;
            }
            Err(result) => result,
        };
        if let Err(e) = result {
            crate::observe::log("warning", &format!("Tailscale connection: {e}"));
        }
        if rx.is_closed() {
            break;
        }
        // A closed control stream suspends forwarding. Try a fresh authorized
        // map first if the old one was live, otherwise register normally.
        resume = !attempt_resume && region_hint(node) != 0;
        tokio::select! {
            _ = changed(&mut changes) => {
                resume = region_hint(node) != 0;
                delay = 1;
                if resume {
                    prepared = prepare_handover(node, net.as_ref(), &mut changes, &started, &hints, true).await.ok();
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(delay)) => {delay=(delay*2).min(60);}
        }
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn retired_map_can_only_prepare_unexpired_discovery_and_relay_greetings() {
        let hints = LiveHints::default();
        let endpoint = ("relay.example:443".parse().unwrap(), None);
        for (age, expiry, usable) in [
            (1, now() + 60, true),
            (6, now() + 60, false),
            (0, now() - 1, false),
        ] {
            hints.lock().unwrap().last_relay = Some((
                Instant::now() - Duration::from_secs(age),
                expiry,
                7,
                endpoint.clone(),
            ));
            {
                let mut state = hints.lock().unwrap();
                state.withdrawn = Some(Instant::now() - Duration::from_secs(age));
                state.discovery = vec![DiscoveryHint {
                    region: 7,
                    worker: Default::default(),
                    node: [1; 32],
                    key: PublicKey::from([2; 32]),
                    endpoint: "127.0.0.1:1234".parse().unwrap(),
                    until: expiry,
                }];
            }
            let plan = HandoverPlan::current(&hints);
            assert_eq!(plan.relay.is_some(), usable);
            assert_eq!(!plan.direct.is_empty(), usable);
            assert!(plan.direct.iter().all(|h| h.worker.upgrade().is_none()));
            assert!(!plan.using_relay && plan.policy.is_none());
        }
    }

    #[test]
    fn relay_overlap_requires_unchanged_authorization() {
        let a = json!({"Node":{"Key":"self"},"Peers":[{"Key":"one","Online":true,"AllowedIPs":["fd00::1/128"]}]});
        let mut b = a.clone();
        b["Peers"][0]["Online"] = false.into();
        b["Peers"][0]["LastSeen"] = "later".into();
        assert_eq!(map_policy(&a), map_policy(&b));
        b["Peers"][0]["AllowedIPs"] = json!([]);
        assert_ne!(map_policy(&a), map_policy(&b));
        b = a.clone();
        b["PacketFilters"] = json!({"default":[]});
        assert_ne!(map_policy(&a), map_policy(&b));
    }
    #[test]
    fn a_handover_only_reuses_live_sessions_under_the_same_policy() {
        let key = [5; 32];
        let local = [Some("100.64.0.2".parse().unwrap()), None];
        let route = "100.64.0.1/32".parse::<IpNet>().unwrap();
        let peer = Peer::mesh(local, [7; 32], key, vec![route]);
        let state = Arc::new(tokio::sync::Mutex::new(
            wireguard::WireSession::new(&peer).unwrap(),
        ));
        let map = json!({"Node":{"User":4},"PacketFilter":[{"SrcIPs":["*"]}]});
        let new_policy = json!({"Node":{"User":4},"PacketFilter":[]});
        let mut bank = SessionBank::default();
        for (policy, mobile, expiry, idle, retained) in [
            (&map, true, i64::MAX, 1, true),
            (&new_policy, true, i64::MAX, 1, false),
            (&map, true, now() - 1, 1, false),
            (&map, true, i64::MAX, 6, false),
            (&map, false, i64::MAX, 1, false),
        ] {
            bank.authorize(&map, expiry, true).unwrap();
            bank.peers.insert(
                key,
                Retained {
                    overlay: local,
                    prefixes: vec![route],
                    disco: None,
                    expires: i64::MAX,
                    state: state.clone(),
                },
            );
            bank.paused_at = Some(Instant::now() - Duration::from_secs(idle));
            bank.authorize(policy, i64::MAX, mobile).unwrap();
            assert_eq!(bank.peers.contains_key(&key), retained);
        }
    }

    #[test]
    fn status_reports_region_codes_and_wireguard_counters() {
        let node = Node::new(None, true, "status-test".into(), None, None, false, None, false, vec![]).unwrap();
        let regions = json!({"7":{"RegionCode":"meowx-7","Nodes":[]},"8":{"RegionCode":"meowx-7-alt"},"9":{}});
        let derp = Arc::new(wireguard::PathState::default());
        let handshake = time::OffsetDateTime::from_unix_timestamp(1_795_860_000).unwrap();
        derp.set_for_test(None, 8, None, Some(wireguard::Traffic { rx: 300, tx: 500, handshake: Some(handshake) }));
        let direct = Arc::new(wireguard::PathState::default());
        direct.set_for_test(Some("198.51.100.9:41641".parse().unwrap()), 7, None, None);
        let numbered = Arc::new(wireguard::PathState::default());
        numbered.set_for_test(None, 9, None, Some(wireguard::Traffic { rx: 1, tx: 2, handshake: None }));
        let active = Arc::new(ActiveRoutes {
            status: json!({"state":"Running","peers":[{"id":1},{"id":2},{"id":3},{"id":4}]}),
            paths: HashMap::from([(1, derp), (2, direct), (3, numbered)]),
            region_codes: region_codes(&regions),
            routes: Arc::new(Vec::new()),
            exit: None,
            accept_routes: false,
            expires: i64::MAX,
        });
        STATUS.lock().unwrap().insert(node.storage_id.clone(), Arc::downgrade(&active));
        let v = status(&node);
        let peers = v["peers"].as_array().unwrap();
        assert_eq!(peers[0]["relay"], "meowx-7-alt");
        assert_eq!((peers[0]["rxBytes"].as_u64(), peers[0]["txBytes"].as_u64()), (Some(300), Some(500)));
        assert_eq!(peers[0]["lastHandshake"], "2026-11-28T10:00:00Z");
        assert_eq!(peers[1]["curAddr"], "198.51.100.9:41641");
        assert!(peers[1]["relay"].is_null() && peers[1]["rxBytes"].is_null());
        // 控制服务器没给区域代码时退回编号；没握手过的不报 lastHandshake
        assert_eq!(peers[2]["relay"], "9");
        assert!(peers[2]["lastHandshake"].is_null());
        assert!(peers[3]["active"].is_null() && peers[3]["rxBytes"].is_null());
    }

    #[test]
    fn relay_servers_come_only_from_relay_target_grants_on_capable_peers() {
        let k = |b: u8| format!("nodekey:{}", format!("{b:02x}").repeat(32));
        let d = |b: u8| format!("discokey:{}", format!("{b:02x}").repeat(32));
        let peer = |b: u8, ip: &str, cap: u64| json!({"Key":k(b),"DiscoKey":d(b),"Addresses":[format!("{ip}/32")],"Cap":cap,"HomeDERP":7});
        let grant = |src: &str, dst: &str, cap: &str| json!({"SrcIPs":[src],"CapGrant":[{"Dsts":[dst],"CapMap":{cap:null}}]});
        let mut map = json!({
            "Node":{"Addresses":["100.64.0.5/32","fd7a:115c:a1e0::5/128"]},
            "Peers":[
                peer(1, "100.64.0.15", 121),           // 授权给本机的中继设备
                peer(2, "100.64.0.16", 120),           // 能力版本不够
                peer(3, "100.64.0.17", 150),           // 授权给的是别的设备
                peer(4, "100.64.0.18", 150),           // 普通对端（没有授权）
                {"Key":k(5),"Addresses":["100.64.0.19/32"],"Cap":150} // 没有 disco 公钥
            ],
            "PacketFilter":[
                {"SrcIPs":["100.64.0.0/10"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]},
                grant("100.64.0.15", "100.64.0.5/32", CAP_RELAY_TARGET),
                grant("100.64.0.16", "100.64.0.5/32", CAP_RELAY_TARGET),
                grant("100.64.0.17", "100.64.0.99/32", CAP_RELAY_TARGET),
                grant("100.64.0.18", "100.64.0.5/32", "tailscale.com/cap/relay"),
            ]
        });
        let relays = PeerRelays::from_map(&map);
        assert_eq!(relays.servers, vec![RelayServer { node: [1; 32], disco: PublicKey::from([1; 32]), region: 7 }]);
        assert_eq!(relays.capable.keys().copied().collect::<std::collections::BTreeSet<_>>(), [[1; 32], [3; 32], [4; 32]].into());
        // 新协议的 PacketFilters、旧写法 Caps、地址区间
        map["PacketFilter"] = json!([]);
        map["PacketFilters"] = json!({"base":[{"SrcIPs":["100.64.0.10-100.64.0.20"],"CapGrant":[{"Dsts":["100.64.0.5"],"Caps":[CAP_RELAY_TARGET]}]}]});
        let nodes = |m: &Value| PeerRelays::from_map(m).servers.into_iter().map(|s| s.node[0]).collect::<Vec<_>>();
        assert_eq!(nodes(&map), [1, 3, 4]);
        map["Peers"][0]["UnsignedPeerAPIOnly"] = true.into();
        assert_eq!(nodes(&map), [3, 4]);
        assert!(nodes(&json!({})).is_empty());
    }
    #[test]
    fn the_relay_device_is_named_by_allocation_or_by_its_public_address() {
        let k = |b: u8| format!("nodekey:{}", format!("{b:02x}").repeat(32));
        let d = |b: u8| format!("discokey:{}", format!("{b:02x}").repeat(32));
        let map = json!({
            "Node":{"Addresses":["100.64.0.5/32"]},
            "Peers":[
                {"Key":k(1),"DiscoKey":d(1),"Name":"qwrt.mesh.example.com.","Addresses":["100.64.0.15/32"],"Cap":121,
                 "Endpoints":["198.51.100.25:41641","192.168.1.1:41641"]},
                {"Key":k(2),"Name":"","Hostinfo":{"Hostname":"home-nas"},"Endpoints":["198.51.100.25:51820"]},
                {"Key":k(3),"Name":"office.mesh.example.com.","Endpoints":["203.0.113.9:41641"]},
                {"Key":k(4),"Name":"laptop.mesh.example.com.","Endpoints":["203.0.113.9:41642"]}
            ],
            "PacketFilter":[{"SrcIPs":["100.64.0.15"],"CapGrant":[{"Dsts":["100.64.0.5/32"],"CapMap":{CAP_RELAY_TARGET:null}}]}]
        });
        let mut relays = PeerRelays::from_map(&map);
        let endpoint = |addr: &str, server: u8| meow_ts_control::disco::RelayEndpoint {
            server: [server; 32],
            clients: [[8; 32], [9; 32]],
            lamport: 1,
            vni: 1,
            bind_lifetime: Duration::ZERO,
            steady_lifetime: Duration::ZERO,
            addrs: vec![addr.parse().unwrap()],
        };
        // 本机申请到的：按回应答的节点
        assert_eq!(relays.relay_name(Some([2; 32]), &endpoint("198.51.100.1:40000", 50)).as_deref(), Some("home-nas"));
        // 对端给的：中继端口和设备的 WireGuard 端口不同，按 IP 对；同一个公网 IP 有两台时挑授权给本机的中继
        assert_eq!(relays.relay_name(None, &endpoint("198.51.100.25:40000", 51)).as_deref(), Some("qwrt"));
        // 两台都不是中继、分不出：不认
        assert_eq!(relays.relay_name(None, &endpoint("203.0.113.9:40000", 52)), None);
        assert_eq!(relays.relay_name(None, &endpoint("192.0.2.1:40000", 53)), None);
        // 以前申请时记下的 ServerDisco
        relays.server_nodes.insert([52; 32], [3; 32]);
        assert_eq!(relays.relay_name(None, &endpoint("203.0.113.9:40000", 52)).as_deref(), Some("office"));
    }
    #[test]
    fn packet_filter_address_specs() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(ip_spec_matches("*", ip("fd7a::1")));
        assert!(ip_spec_matches("100.64.0.0/10", ip("100.100.1.1")));
        assert!(!ip_spec_matches("100.64.0.0/10", ip("10.0.0.1")));
        assert!(ip_spec_matches("100.64.0.5", ip("100.64.0.5")));
        assert!(ip_spec_matches("100.64.0.1-100.64.0.9", ip("100.64.0.9")));
        assert!(!ip_spec_matches("100.64.0.1-100.64.0.9", ip("100.64.0.10")));
        assert!(!ip_spec_matches("100.64.0.1-100.64.0.9", ip("::1")));
        assert!(!ip_spec_matches("autogroup:member", ip("100.64.0.5")));
    }
    #[test]
    fn a_relay_endpoint_must_be_for_exactly_this_pair() {
        let (own, peer) = (PublicKey::from([1; 32]), PublicKey::from([2; 32]));
        let mut e = meow_ts_control::disco::RelayEndpoint {
            server: [3; 32],
            clients: [[2; 32], [1; 32]],
            lamport: 1,
            vni: 1,
            bind_lifetime: Duration::ZERO,
            steady_lifetime: Duration::ZERO,
            addrs: vec!["203.0.113.7:40000".parse().unwrap()],
        };
        assert!(relay_pair(&e, &own, &peer));
        e.clients = [[1; 32], [9; 32]];
        assert!(!relay_pair(&e, &own, &peer));
        e.clients = [[1; 32], [2; 32]];
        e.server = [0; 32];
        assert!(!relay_pair(&e, &own, &peer));
        e.server = [3; 32];
        e.addrs.clear();
        assert!(!relay_pair(&e, &own, &peer));
    }
    #[test]
    fn status_reports_the_peer_relay_like_tailscaled() {
        let node = Node::new(None, true, "relay-status-test".into(), None, None, false, None, false, vec![]).unwrap();
        let seen = |addr: &str, vni, via: Option<&str>, ago: u64| wireguard::RelaySeen {
            at: Instant::now() - Duration::from_secs(ago),
            addr: addr.parse().unwrap(),
            vni,
            via: via.map(str::to_owned),
            rtt: Some(Duration::from_millis(23)),
        };
        let relayed = Arc::new(wireguard::PathState::default());
        relayed.set_for_test(None, 7, Some(("203.0.113.7:40000".parse().unwrap(), 12345)), None);
        relayed.set_relay_for_test(Some(seen("203.0.113.7:40000", 12345, Some("qwrt"), 0)));
        let v6 = Arc::new(wireguard::PathState::default());
        v6.set_relay_for_test(Some(seen("[2001:db8::7]:40000", 9, None, 120)));
        // 直连优先：中继还通也报直连
        let direct = Arc::new(wireguard::PathState::default());
        direct.set_for_test(Some("198.51.100.9:41641".parse().unwrap()), 7, None, None);
        direct.set_relay_for_test(Some(seen("203.0.113.7:40000", 3, None, 0)));
        let active = Arc::new(ActiveRoutes {
            status: json!({"state":"Running","peers":[{"id":1},{"id":2},{"id":3}]}),
            paths: HashMap::from([(1, relayed), (2, v6), (3, direct)]),
            region_codes: HashMap::from([(7, "meowx-7".into())]),
            routes: Arc::new(Vec::new()),
            exit: None,
            accept_routes: false,
            expires: i64::MAX,
        });
        STATUS.lock().unwrap().insert(node.storage_id.clone(), Arc::downgrade(&active));
        let v = status(&node);
        assert_eq!(v["peers"][0]["peerRelay"], "203.0.113.7:40000:vni:12345");
        assert_eq!((v["peers"][0]["peerRelayVia"].as_str(), v["peers"][0]["peerRelayLatencyMs"].as_u64()), (Some("qwrt"), Some(23)));
        assert!(v["peers"][0]["curAddr"].is_null());
        // 闲了两分钟（没有认证过的包）照报经设备中继，名字认不出就不带
        assert_eq!(v["peers"][1]["peerRelay"], "[2001:db8::7]:40000:vni:9");
        assert!(v["peers"][1]["peerRelayVia"].is_null() && v["peers"][1]["active"].is_null());
        assert_eq!(v["peers"][2]["curAddr"], "198.51.100.9:41641");
        assert!(v["peers"][2]["peerRelay"].is_null());
    }

    #[test]
    fn region_hint_must_still_be_usable_in_the_new_map() {
        let relay = json!({"Nodes":[{"HostName":"relay.example"}]});
        let map = json!({"DERPMap":{"Regions":{"1":null,"2":{"Nodes":[{"HostName":"stun.example","STUNOnly":true}]},"8":relay,"9":relay}}});
        assert_eq!(preferred_region(&map, 9).unwrap(), 9);
        for old in [0, 1, 2, 90] {
            assert_eq!(preferred_region(&map, old).unwrap(), 8);
        }
        assert!(preferred_region(&json!({}), 8).is_err());
    }
    #[tokio::test]
    async fn pending_relay_cannot_stall_the_peer_when_its_queue_fills() {
        let (packets, mut receiver) = mpsc::channel(1);
        let relay = RelayQueue {
            packets,
            ready: Default::default(),
        };
        let key = PublicKey::from([1; 32]);
        relay.send((key, vec![1])).await.unwrap();
        timeout(Duration::from_millis(100), relay.send((key, vec![2])))
            .await
            .unwrap()
            .unwrap();
        relay
            .ready
            .store(true, std::sync::atomic::Ordering::Release);
        let sending = relay.send((key, vec![3]));
        tokio::pin!(sending);
        assert!(timeout(Duration::from_millis(10), &mut sending)
            .await
            .is_err());
        assert_eq!(receiver.recv().await.unwrap().1, vec![1]);
        sending.await.unwrap();
        assert_eq!(receiver.recv().await.unwrap().1, vec![3]);
        drop(receiver);
        assert!(relay.send((key, vec![])).await.is_err());
    }
    /// 本机真 Headscale 联调（能力版本 121）：两台设备用预授权 key 入网、拉网络映射；互相看得见、对端的能力版本够、
    /// 按 tailscale.com/cap/relay 授权互为中继（Headscale 给使用方生成 relay-target）。
    /// MEOWX_HEADSCALE_URL=http://127.0.0.1:端口 MEOWX_HEADSCALE_KEYS=key1,key2
    #[tokio::test]
    #[ignore = "needs a local Headscale (MEOWX_HEADSCALE_URL, MEOWX_HEADSCALE_KEYS)"]
    async fn registers_and_maps_against_a_real_headscale() {
        let url = std::env::var("MEOWX_HEADSCALE_URL").expect("MEOWX_HEADSCALE_URL");
        let keys = std::env::var("MEOWX_HEADSCALE_KEYS").expect("MEOWX_HEADSCALE_KEYS");
        let keys: Vec<&str> = keys.split(',').map(str::trim).collect();
        let join = |key: &str, name: &str| {
            let node = Node::new(Some(key.to_owned()), true, format!("hs-{name}"), Some(url.clone()), Some(name.to_owned()), false, None, false, vec![]).unwrap();
            async move {
                let mut session = timeout(Duration::from_secs(10), node.open(&crate::ingress::SystemNet)).await.unwrap().unwrap();
                session
                    .register_with_login(&node.identity, &node.hostname, &node.auth, node.ephemeral, |u| Err(invalid(format!("unexpected login page {u}").leak())))
                    .await
                    .unwrap();
                let map = fetch_map(&node, &mut session).await.unwrap();
                (node, session, map)
            }
        };
        let (a, mut session_a, first) = join(keys[0], "relay-a").await;
        assert!(authorized(&a, &first.1, true).is_ok());
        assert_eq!(first.2, 900);
        let (b, _session_b, _) = join(keys[1], "relay-b").await;
        let (_, map, _, _) = fetch_map(&a, &mut session_a).await.unwrap();
        let peer = map["Peers"].as_array().unwrap().iter().find(|p| p["Name"].as_str().is_some_and(|n| n.starts_with("relay-b"))).unwrap_or_else(|| panic!("{map}"));
        eprintln!("peer Cap = {} filter = {}", peer["Cap"], map["PacketFilter"]);
        let b_key = PublicKey::from(&b.identity.node).to_bytes();
        let relays = PeerRelays::from_map(&map);
        assert!(relays.capable.contains_key(&b_key), "peer Cap {}", peer["Cap"]);
        assert_eq!(relays.servers.iter().map(|s| s.node).collect::<Vec<_>>(), [b_key], "{}", map["PacketFilter"]);
        assert_eq!(relays.names.get(&b_key).map(String::as_str), Some("relay-b"));
        assert_eq!(region_codes(&map["DERPMap"]["Regions"]).get(&900).map(String::as_str), Some("meowx-900"));
    }

    #[tokio::test]
    #[ignore = "requires a local Headscale server and a reusable preauth key"]
    async fn headscale_keeps_registered_node_online() {
        let url = std::env::var("MEOW_TEST_HEADSCALE_URL").unwrap();
        let key = std::env::var("MEOW_TEST_HEADSCALE_KEY").unwrap();
        let start = |name: &str| {
            let config = serde_json::json!({
                "proxies": [{"name":name, "type":"tailscale", "control-url":url,
                             "state-dir":name, "auth-key":key, "hostname":name}]
            });
            let cfg = Arc::new(Config::parse(&serde_json::to_vec(&config).unwrap()).unwrap());
            let index = cfg.proxies.iter().position(|p| p.tailscale.is_some()).unwrap();
            let (mut hub, replies) = wireguard::Hub::new();
            hub.start(index, Ipv4Addr::LOCALHOST, &cfg, &Arc::new(crate::ingress::SystemNet));
            (hub, replies, cfg, index)
        };
        let (hub, _replies, cfg, index) = start("mesh-observer");
        let observer = cfg.proxies[index].tailscale.as_ref().unwrap();
        timeout(Duration::from_secs(20), async {
            while status(observer)["state"] != "Running" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("first node never registered");
        let (_peer, _peer_replies, peer_cfg, peer_index) = start("mesh-arrival");
        let arrival = peer_cfg.proxies[peer_index].tailscale.as_ref().unwrap();
        timeout(Duration::from_secs(20), async {
            loop {
                let current = status(observer);
                assert_eq!(current["state"], "Running");
                if let Some(id) = status(arrival)["self"]["id"].as_u64() {
                    if current["peers"].as_array().is_some_and(|list| {
                        list.iter().any(|p| p["id"].as_u64() == Some(id))
                    }) {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("peer update never arrived");
        drop(hub);
        timeout(Duration::from_secs(2), async {
            while status(observer)["state"] != "NotStarted" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("stopped worker still reported connected");
    }

    #[tokio::test]
    #[ignore = "connects to the official Tailscale control plane"]
    async fn official_control_offers_interactive_login() {
        let node = Node::new(
            None,
            true,
            "interactive-test".into(),
            None,
            Some("meowx-login-check".into()),
            false,
            None,
            false,
            vec![],
        )
        .unwrap();
        let mut session = timeout(
            Duration::from_secs(25),
            node.open(&crate::ingress::SystemNet),
        )
        .await
        .unwrap()
        .unwrap();
        let mut offered = false;
        let _ = timeout(
            Duration::from_secs(15),
            session.register_with_login(&node.identity, &node.hostname, "", true, |url| {
                offered = url.starts_with("https://login.tailscale.com/");
                Err(invalid("login page received"))
            }),
        )
        .await
        .unwrap()
        .map_err(|e| eprintln!("register: {e}"));
        assert!(offered);
    }

    #[test]
    fn route_ownership_requires_an_authorized_peer_and_selected_exit() {
        let map = json!({"Peers": [
            {"Name":"gateway.lab.", "StableID":"gw1", "Key":format!("nodekey:{}", "01".repeat(32)),
             "Addresses":["100.100.0.1/32"], "AllowedIPs":["100.100.0.1/32","192.0.2.0/24","198.51.100.0/24","0.0.0.0/0"],
             "PrimaryRoutes":["192.0.2.0/24"]},
            {"Name":"expired.lab.", "Key":format!("nodekey:{}", "02".repeat(32)), "Expired":true,
             "Addresses":["100.100.0.2/32"]},
            {"Name":"unauthorized.lab.", "Key":format!("nodekey:{}", "03".repeat(32)), "MachineAuthorized":false,
             "Addresses":["100.100.0.3/32"]},
            {"Name":"jailed.lab.", "Key":format!("nodekey:{}", "04".repeat(32)), "IsJailed":true,
             "Addresses":["100.100.0.4/32"]}
        ]});
        let mut n = Node::new(
            None,
            false,
            "test-state".to_owned(),
            None,
            None,
            true,
            None,
            true,
            vec![],
        )
        .unwrap();
        let prefixes = |n: &Node| {
            routes(n, &map)
                .into_iter()
                .map(|r| r.prefix.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(prefixes(&n), ["100.100.0.1/32", "192.0.2.0/24"]);
        let mut dual = map.clone();
        dual["Peers"][0]["Addresses"] = json!(["100.100.0.1/32", "fd7a:115c:a1e0::1/128"]);
        dual["Peers"][0]["PrimaryRoutes"] = json!(["fd12:dead::/64"]);
        dual["Peers"][0]["AllowedIPs"] = json!([
            "100.100.0.1/32",
            "fd7a:115c:a1e0::1/128",
            "fd12:dead::/64",
            "fd12:bad::/64",
            "::/0"
        ]);
        let allowed = |n: &Node, ip: &str| {
            routes(n, &dual)
                .into_iter()
                .any(|r| r.prefix.contains(&ip.parse::<IpAddr>().unwrap()))
        };
        assert!(allowed(&n, "fd7a:115c:a1e0::1"));
        assert!(allowed(&n, "fd12:dead::22"));
        assert!(!allowed(&n, "fd12:bad::22"));
        n.accept_routes = false;
        assert!(!allowed(&n, "fd12:dead::22"));
        n.exit = Some("fd7a:115c:a1e0::1".into());
        assert!(allowed(&n, "2001:db8:face::7"));
        n.exit = None;
        n.accept_routes = false;
        assert_eq!(prefixes(&n), ["100.100.0.1/32"]);
        for name in ["gw1", "GATEWAY.LAB", "100.100.0.1"] {
            n.exit = Some(name.into());
            assert_eq!(prefixes(&n), ["100.100.0.1/32", "0.0.0.0/0"]);
        }
        let mut lan = map.clone();
        lan["Peers"][0]["PrimaryRoutes"] = json!(["10.20.0.0/16"]);
        lan["Peers"][0]["AllowedIPs"] = json!(["100.100.0.1/32", "10.20.0.0/16", "0.0.0.0/0"]);
        n.accept_routes = true;
        let local =
            |map: &Value, ip: &str| local_via_exit(&routes(&n, map), ip.parse().unwrap(), now());
        assert!(local(&lan, "10.0.1.1"));
        assert!(local(&lan, "169.254.1.1"));
        assert!(!local(&lan, "10.20.1.1"));
        assert!(!local(&lan, "100.64.1.1"));
        assert!(!local(&lan, "8.8.8.8"));
        lan["Peers"][0]["Online"] = json!(false);
        assert!(!local(&lan, "10.0.1.1"));
        n.accept_routes = false;
        n.exit = Some("unadvertised".into());
        assert_eq!(prefixes(&n), ["100.100.0.1/32"]);
    }
}
