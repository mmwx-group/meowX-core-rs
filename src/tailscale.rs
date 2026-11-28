//! Dual-stack Tailscale outbound. The Android TUN and WireGuard dataplane share the same
//! flow checks; only the control session and the peer's DERP transport differ.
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
                if let Some((direct, region)) = path.recent() {
                    peer["active"] = true.into();
                    peer["online"] = true.into();
                    if let Some(addr) = direct {
                        peer["curAddr"] = addr.to_string().into();
                    } else {
                        peer["relay"] = region_code(&v.region_codes, region).into();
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
fn routes(node: &Node, map: &Value) -> Vec<Route> {
    let mut entries = Vec::new();
    for p in map["Peers"].as_array().into_iter().flatten() {
        let Ok(public) = key(&p["Key"], "nodekey:") else {
            continue;
        };
        let Some(until) = expiration(p).filter(|t| *t > now()) else {
            continue;
        };
        let region = p["HomeDERP"]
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
            .unwrap_or(0);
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
}
impl<N: Network + Send + Sync + 'static> Mesh<'_, N> {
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
        let link = Link::Mesh {
            to_relay: relay,
            from_relay,
            key: PublicKey::from(k),
            status,
            handover,
            region,
            direct,
            previous: None,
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
        self.jobs.spawn(async move {
            // Exclusive for the lifetime of this transport, never per packet.
            let mut state = state.lock().await;
            let transfer = wireguard::transfer_session(&mut rx, replies, local, &peer, link, &mut state);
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
    fn inbound(&self, key: PublicKey, data: Vec<u8>) {
        let k = key.to_bytes();
        if self.routes.iter().any(|r| r.peer == k && r.until > now()) {
            if let Some(peer) = self.workers.get(&k) {
                let _ = peer.incoming.try_send(data);
            }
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
    full: FullMap,
    resuming: bool,
    bank: &mut SessionBank,
    hints: &LiveHints,
) -> io::Result<()> {
    let (mut stream, map, home, warm) = full;
    let until = authorized(node, &map, resuming)?;
    let own = &map["Node"];
    let mut overlay = [None, None];
    for n in prefixes(&own["Addresses"]).filter(host_route) {
        overlay[usize::from(n.addr().is_ipv6())].get_or_insert(n.addr());
    }
    if overlay == [None, None] {
        return Err(invalid("missing local mesh address"));
    }
    let mobile = net.network_changes().is_some();
    bank.authorize(&map, until, mobile)?;
    let _pause = PauseOnDrop(&mut bank.paused_at);
    let sessions = &mut bank.peers;
    let (incoming, mut encrypted) = mpsc::channel::<Datagram>(128);
    let approved = routes(node, &map);
    sessions
        .retain(|key, state| state.overlay == overlay && approved.iter().any(|r| &r.peer == key));
    let existing: Vec<_> = sessions
        .keys()
        .filter_map(|key| approved.iter().find(|r| &r.peer == key).cloned())
        .collect();
    let (preparing, prepared_region) = tokio::sync::watch::channel(None);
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
    };
    let _current_map = mobile.then(|| {
        let (lifetime, live) = tokio::sync::watch::channel(());
        let live = Arc::new(HandoverHints {
            preparing: preparing.clone(),
            live,
            until,
            home,
            policy: map_policy(&map),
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
                // Fetch a full map before granting the updated routes to any worker.
                if node.exit.is_some() && change.get("OnlineChange").is_some() {return Ok(());}
                if change.as_object().is_none_or(|obj|obj.keys().any(|k|!matches!(k.as_str(),"KeepAlive"|"ControlTime"|"PingRequest"|"OnlineChange"|"PeerSeenChange"))) {return Ok(());}
            }
            _=tokio::time::sleep_until(deadline)=>return Err(invalid("network map timed out")),
            Some(_)=mesh.jobs.join_next()=>{
                mesh.workers.retain(|_,v|!v.outgoing.is_closed());
                mesh.sessions.retain(|key,_|mesh.workers.contains_key(key));
                if mesh.relays.values().any(|tx|tx.packets.is_closed()){return Ok(());}
            }
            Some((key,packet))=encrypted.recv()=>mesh.inbound(key,packet),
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
            let (mut session, mut first) = match prepared.take() {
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
            loop {
                let map = match first.take() {
                    Some(map) => map,
                    None => fetch_map(node, &mut session).await?,
                };
                snapshot(
                    node,
                    net.clone(),
                    &mut rx,
                    &replies,
                    local,
                    map,
                    attempt_resume,
                    &mut sessions,
                    &hints,
                )
                .await?;
                delay = 1;
                if rx.is_closed() {
                    return Ok::<(), io::Error>(());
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
        derp.set_for_test(None, 8, Some(wireguard::Traffic { rx: 300, tx: 500, handshake: Some(handshake) }));
        let direct = Arc::new(wireguard::PathState::default());
        direct.set_for_test(Some("198.51.100.9:41641".parse().unwrap()), 7, None);
        let numbered = Arc::new(wireguard::PathState::default());
        numbered.set_for_test(None, 9, Some(wireguard::Traffic { rx: 1, tx: 2, handshake: None }));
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
