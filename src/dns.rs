#[cfg(test)]
use std::net::SocketAddrV4;
use std::sync::Arc;
mod stream;
mod quic;
mod arc;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod transport_tests;
use crate::{
    config::{invalid, Config},
    relay::Network,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr},
    sync::{LazyLock, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, UdpSocket},
};
mod hosts;
mod response;
pub use hosts::Hosts;
impl Hosts {
    pub fn ipv4(&self, host: &str) -> Option<Vec<Ipv4Addr>> {
        self.get(host).map(|ips| {
            ips.iter()
                .filter_map(|ip| {
                    if let IpAddr::V4(v) = ip {
                        Some(*v)
                    } else {
                        None
                    }
                })
                .collect()
        })
    }
    fn answer(&self, query: &[u8], host: &str, end: usize, kind: u16) -> Option<Vec<u8>> {
        if !matches!(kind, 1 | 28) {
            return None;
        }
        let ips = self.get(host)?;
        let mut reply = query[..end].to_vec();
        reply[2] = 0x80 | (query[2] & 1);
        reply[3] = 0x80;
        reply[6..12].fill(0);
        for ip in ips.iter().take(255) {
            let data = match (kind, ip) {
                (1, IpAddr::V4(ip)) => {
                    remember(*ip, host, 60);
                    ip.octets().to_vec()
                }
                (28, IpAddr::V6(ip)) => { remember(*ip,host,60); ip.octets().to_vec() },
                _ => continue,
            };
            reply[7] += 1;
            reply.extend_from_slice(&[
                0xc0,
                12,
                0,
                kind as u8,
                0,
                1,
                0,
                0,
                0,
                60,
                0,
                data.len() as u8,
            ]);
            reply.extend_from_slice(&data);
        }
        Some(reply)
    }
}

// Cache wire answers before fake-IP rewriting so policy changes still apply on a hit.
#[derive(Default)]
pub struct Cache {
    entries: std::sync::Mutex<Store>,
    streams: stream::Pool,
    identity: std::sync::OnceLock<u64>,
    flights: std::sync::Mutex<HashMap<Vec<u8>, std::sync::Weak<tokio::sync::OnceCell<Answer>>>>,
}
#[derive(Clone)]
struct Answer {
    wire: Vec<u8>,
    source: String,
}
pub struct Policy {
    rules: Vec<response::Rule>,
    names: crate::provider_dns::NameserverPolicy,
    /// proxy-server-nameserver-policy：只在解析节点服务器的域名时看（见 proxy_server_upstreams），普通查询不看
    proxy_names: crate::provider_dns::NameserverPolicy,
    lazy: bool,
    respect_rules: bool,
    prefer_h3: bool,
    sets: crate::providers::List,
    fallback: Vec<String>,
    domains: Vec<String>,
    ranges: Vec<ipnet::IpNet>,
    country: Option<String>,
}
impl Policy {
    pub fn new(dns: &serde_json::Value, sets: &crate::providers::List) -> io::Result<Self> {
        let filter = &dns["fallback-filter"];
        let strings = |v: &serde_json::Value| -> Vec<String> {
            if let Some(s) = v.as_str() {
                return vec![s.to_owned()];
            }
            v.as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        };
        for value in ["default-nameserver", "nameserver", "fallback", "direct-nameserver", "proxy-server-nameserver"]
            .iter().map(|k| &dns[*k])
            .chain(dns["nameserver-policy"].as_object().into_iter().flat_map(|m| m.values()))
            .chain(dns["proxy-server-nameserver-policy"].as_object().into_iter().flat_map(|m| m.values())) {
            for endpoint in strings(value) { response::Params::parse(&endpoint)?; }
        }
        if crate::provider_dns::proxy_server_policy_lacks_nameserver(dns) {
            crate::observe::log("warning", crate::provider_dns::PROXY_SERVER_POLICY_LACKS_NAMESERVER);
        }
        let mut domains = strings(&filter["domain"]);
        domains.extend(
            strings(&filter["geosite"])
                .into_iter()
                .map(|tag| format!("geosite:{tag}")),
        );
        Ok(Self {
            rules: response::Rule::parse(dns)?,
            names: crate::provider_dns::NameserverPolicy::new(dns),
            proxy_names: crate::provider_dns::NameserverPolicy::proxy_server(dns),
            lazy: dns["fallback-lazy-query"].as_bool().unwrap_or(false),
            prefer_h3: dns["prefer-h3"].as_bool().unwrap_or(false),
            respect_rules: dns["respect-rules"].as_bool().unwrap_or(false),
            sets: sets.clone(),
            domains,
            fallback: strings(&dns["fallback"]),
            ranges: strings(&filter["ipcidr"])
                .iter()
                .map(|s| s.parse().map_err(|_| invalid("invalid DNS fallback CIDR")))
                .collect::<io::Result<_>>()?,
            country: filter["geoip"]
                .as_bool()
                .unwrap_or(true)
                .then(|| filter["geoip-code"].as_str().unwrap_or("CN").to_owned()),
        })
    }
    fn rejects_address(&self, ip: IpAddr) -> bool {
        self.ranges.iter().any(|r| r.contains(&ip))
            || !match ip {
                IpAddr::V4(ip) => {
                    ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
                }
                IpAddr::V6(ip) => {
                    ip.is_unique_local()
                        || ip.is_loopback()
                        || ip.is_unicast_link_local()
                        || ip.is_unspecified()
                }
            } && self.country.as_ref().is_some_and(|code| {
                crate::geodata::ip_db().is_ok_and(|db| {
                    !crate::geodata::country(&db, ip, Some(code)).eq_ignore_ascii_case(code)
                })
            })
    }
}
type CacheKey = (Vec<String>, Vec<u8>);
const CACHE_CAPACITY: usize = 512;
/// 应答放在哪、满了丢谁：缺省是一张表（先清掉过了旧值期限的，还满就丢最早存的）；
/// `dns.cache-algorithm: arc` 换成同样容量的 ARC。两种都照 TTL 过期（见 Cache::get）
enum Store {
    Map(HashMap<CacheKey, Cached>),
    Arc(arc::ArcCache<CacheKey, Cached>),
}
impl Default for Store {
    fn default() -> Self {
        Self::Map(HashMap::new())
    }
}
impl Store {
    fn get_mut(&mut self, key: &CacheKey) -> Option<&mut Cached> {
        match self {
            Self::Map(map) => map.get_mut(key),
            Self::Arc(arc) => arc.get_mut(key),
        }
    }
    fn remove(&mut self, key: &CacheKey) {
        match self {
            Self::Map(map) => {
                map.remove(key);
            }
            Self::Arc(arc) => arc.remove(key),
        }
    }
    fn insert(&mut self, key: CacheKey, value: Cached) {
        let entries = match self {
            Self::Map(map) => map,
            Self::Arc(arc) => return arc.insert(key, value),
        };
        if entries.len() >= CACHE_CAPACITY {
            entries.retain(|_, v| v.stored.elapsed() < v.life + STALE_MAX);
            if entries.len() >= CACHE_CAPACITY {
                if let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, v)| v.stored)
                    .map(|(k, _)| k.clone())
                {
                    entries.remove(&oldest);
                }
            }
        }
        entries.insert(key, value);
    }
    fn clear(&mut self) {
        match self {
            Self::Map(map) => map.clear(),
            Self::Arc(arc) => arc.clear(),
        }
    }
    #[cfg(test)]
    fn values(&self) -> Box<dyn Iterator<Item = &Cached> + '_> {
        match self {
            Self::Map(map) => Box::new(map.values()),
            Self::Arc(arc) => Box::new(arc.values()),
        }
    }
    #[cfg(test)]
    fn values_mut(&mut self) -> Box<dyn Iterator<Item = &mut Cached> + '_> {
        match self {
            Self::Map(map) => Box::new(map.values_mut()),
            Self::Arc(arc) => Box::new(arc.values_mut()),
        }
    }
}
impl Cache {
    /// `dns.cache-algorithm`：只有写 `arc` 才换 ARC，没写或写别的（lru）照旧（同 mihomo）
    pub fn new(dns: &serde_json::Value) -> Self {
        let cache = Self::default();
        if dns["cache-algorithm"] == "arc" {
            *cache.entries.lock().unwrap() = Store::Arc(arc::ArcCache::new(CACHE_CAPACITY));
        }
        cache
    }
    pub fn clear(&self) {
        self.streams.clear();
        self.entries.lock().unwrap().clear();
        self.flights.lock().unwrap().clear();
    }
}
static NETWORK_EPOCH: LazyLock<tokio::sync::watch::Sender<u64>> =
    LazyLock::new(|| tokio::sync::watch::channel(0).0);
/// 只取快照，不能跨异步拨号持有 watch 的读锁。
pub(crate) fn network_epoch() -> u64 {
    *NETWORK_EPOCH.borrow()
}

pub fn network_changed(config: &Config) {
    NETWORK_EPOCH.send_modify(|epoch| *epoch = epoch.wrapping_add(1));
    crate::xhttp::invalidate();
    crate::carrier::invalidate_grpc();
    crate::flow_context::clear();
    crate::dns_trace::clear();
    config.dns_cache.clear();
    config.groups.network_changed();
    crate::naive::network_changed(config);
    for node in &config.proxies {
        node.miu_pool.network_changed();
        node.quic.network_changed();
        node.xwan.network_changed();
    }
    crate::fake_ip::clear_real();
    clear_bootstrap();
    clear();
}

struct Cached {
    source: String,
    wire: Vec<u8>,
    ttls: Vec<(usize, u32)>,
    stored: Instant,
    life: Duration,
    /// 过期后上一次发起后台刷新的时间
    refreshing: Option<Instant>,
}
/// 过期的应答还能当旧值用多久。换网时整张缓存会清掉，旧值不会带到另一个网络上
const STALE_MAX: Duration = Duration::from_secs(3600);
/// 同一条过期应答两次后台刷新之间至少隔多久（上游一直不通时不要每个查询都去刷）
const REFRESH_RETRY: Duration = Duration::from_secs(10);
enum Hit {
    Fresh(Vec<u8>, String),
    /// 已过期但还在可用期内：TTL 全写成 1。最后一项为 true 表示该发起一次后台刷新
    Stale(Vec<u8>, String, bool),
}
impl Cache {
    fn get(&self, upstreams: &[String], q: &[u8]) -> Option<Hit> {
        let mut entries = self.entries.lock().unwrap();
        let key = (upstreams.to_vec(), q[2..].to_vec());
        let entry = entries.get_mut(&key)?;
        let age = entry.stored.elapsed();
        if age >= entry.life + STALE_MAX {
            entries.remove(&key);
            return None;
        }
        let mut wire = entry.wire.clone();
        wire[..2].copy_from_slice(&q[..2]);
        let stale = age >= entry.life;
        for &(offset, ttl) in &entry.ttls {
            let left = if stale { 1 } else { ttl.saturating_sub(age.as_secs() as u32) };
            wire[offset..offset + 4].copy_from_slice(&left.to_be_bytes());
        }
        if !stale {
            return Some(Hit::Fresh(wire, entry.source.clone()));
        }
        let due = entry.refreshing.is_none_or(|at| at.elapsed() >= REFRESH_RETRY);
        if due {
            entry.refreshing = Some(Instant::now());
        }
        Some(Hit::Stale(wire, entry.source.clone(), due))
    }
    fn put(&self, upstreams: &[String], q: &[u8], wire: &[u8], end: usize, source: &str) {
        if wire.len() < 12 || wire.len() > 4096 || q.len() > 512
            || !matches_question(wire, q) || wire[2] & 2 != 0 || !matches!(wire[3] & 15, 0 | 3)
        {
            return;
        }
        let count = |offset| usize::from(u16::from_be_bytes([wire[offset], wire[offset+1]]));
        let answers = count(6);
        let authority_end = answers + count(8);
        let mut negative_ttl = None;
        let mut has_type = false;
        let mut ttls = Vec::new();
        let mut pos = end;
        for record in 0..authority_end + count(10) {
            let Some(i) = skip_name(wire, pos) else { return };
            let Some(h) = wire.get(i..i + 10) else { return };
            let data = i + 10;
            pos = data + usize::from(u16::from_be_bytes([h[8], h[9]]));
            if pos > wire.len() { return }
            if h[..2] == [0, 41] {
                if h[4] != 0 { return } // Extended error.
                continue;
            }
            let mut ttl = u32::from_be_bytes(h[4..8].try_into().unwrap());
            if record < answers && h[..4] == q[end-4..end] { has_type = true; }
            if (answers..authority_end).contains(&record) && h[..4] == [0, 6, 0, 1] {
                let Some(fields) = skip_name(wire, data).and_then(|p| skip_name(wire, p)) else { return };
                if fields + 20 != pos { return }
                let minimum = u32::from_be_bytes(wire[pos-4..pos].try_into().unwrap());
                ttl = ttl.min(minimum);
                negative_ttl = Some(ttl);
            }
            ttls.push((i+4, ttl));
        }
        if (wire[3] & 15 == 3 || !has_type) && negative_ttl.is_none() { return }
        let ttl = ttls.iter().map(|v| v.1).min().unwrap_or(0).min(3600);
        if ttl == 0 || pos != wire.len() { return }
        self.entries.lock().unwrap().insert(
            (upstreams.to_vec(), q[2..].to_vec()),
            Cached {
                source:source.to_owned(),
                wire: wire.to_vec(),
                ttls,
                stored: Instant::now(),
                life: Duration::from_secs(ttl.into()),
                refreshing: None,
            },
        );
    }
}

/// 真实 IP → 域名（redir-host 分流用，也给 AAAA 应答的 v6 地址认域名）。同 iOS HostMapping：有界的环，不按 TTL 过期——
/// App 常在 TTL 过后还拿缓存的 IP 连，按 TTL 过期就认不出域名、DOMAIN 规则失效；满了覆盖最旧的，不整张清空
const NAMES_CAPACITY: usize = 8192;
#[derive(Default)]
struct Names {
    map: HashMap<IpAddr, String>,
    order: std::collections::VecDeque<IpAddr>,
}
static NAMES: LazyLock<RwLock<Names>> = LazyLock::new(Default::default);
// Network changes may arrive while the desktop owns a TProxy listener.
// Keep the latest physical servers so disabling it restores normal resolution.
#[derive(Default)]
struct Servers {
    system: Vec<std::net::SocketAddr>,
    #[cfg(target_os = "linux")]
    transparent: Option<Vec<std::net::SocketAddr>>,
}
impl Servers {
    fn effective(&self) -> &[std::net::SocketAddr] {
        #[cfg(target_os = "linux")]
        if let Some(servers) = &self.transparent { return servers; }
        &self.system
    }
}
static SERVERS: LazyLock<RwLock<Servers>> = LazyLock::new(Default::default);
#[cfg(target_os = "linux")]
pub(crate) fn transparent_servers(list: Option<&str>) {
    SERVERS.write().unwrap().transparent = list.map(|s| s.split(',').filter_map(address).collect());
}
pub fn clear() {
    let mut n = NAMES.write().unwrap();
    n.map.clear();
    n.order.clear();
}
pub fn name(ip: Ipv4Addr) -> Option<String> {
    if let Ok(Some((host, _))) = crate::fake_ip::resolve(ip) {
        return Some(host);
    }
    remembered(ip.into())
}
pub fn remembered(ip: IpAddr) -> Option<String> {
    NAMES.read().unwrap().map.get(&ip).cloned()
}
pub fn set_servers(s: &str) -> bool {
    let next = s.split([',', ' ']).filter_map(address).collect::<Vec<_>>();
    let mut servers = SERVERS.write().unwrap();
    if servers.system == next {
        return false;
    }
    servers.system = next;
    true
}
fn address(s: &str) -> Option<std::net::SocketAddr> {
    let s = s.trim().strip_prefix("udp://").unwrap_or(s.trim());
    s.parse().ok().or_else(|| {
        s.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .ok()
            .map(|ip| std::net::SocketAddr::new(ip, 53))
    })
}
fn udp_socket(ip: IpAddr, net: &impl Network) -> io::Result<UdpSocket> {
    let bind: IpAddr = if ip.is_ipv6() {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    let raw = std::net::UdpSocket::bind((bind, 0))?;
    raw.set_nonblocking(true)?;
    net.protect_to(crate::socket::handle(&raw), ip)?;
    UdpSocket::from_std(raw)
}
fn tcp_socket(ip: IpAddr, net: &impl Network) -> io::Result<TcpSocket> {
    let raw = if ip.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    net.protect_to(crate::socket::handle(&raw), ip)?;
    Ok(raw)
}
/// `_ttl` 不再决定寿命（见 Names），只为兼容调用处保留
fn remember(ip: impl Into<IpAddr>, host: &str, _ttl: u32) {
    let ip = ip.into();
    let mut n = NAMES.write().unwrap();
    if let Some(v) = n.map.get_mut(&ip) {
        if v != host {
            *v = host.to_owned();
        }
        return;
    }
    n.map.insert(ip, host.to_owned());
    n.order.push_back(ip);
    while n.order.len() > NAMES_CAPACITY {
        if let Some(old) = n.order.pop_front() {
            n.map.remove(&old);
        }
    }
}
pub(crate) fn skip_name(b: &[u8], mut p: usize) -> Option<usize> {
    for _ in 0..128 {
        let n = *b.get(p)?;
        p += 1;
        if n == 0 {
            return Some(p);
        }
        if n & 0xc0 == 0xc0 {
            return b.get(p).map(|_| p + 1);
        }
        if n > 63 {
            return None;
        }
        p += n as usize;
    }
    None
}
fn answers(b: &mut [u8], q: &[u8], host: &str, end: usize) -> io::Result<()> {
    if b.len() < end
        || b[..2] != q[..2]
        || b[2] & 0x80 == 0
        || b[4..6] != [0, 1]
        || b[12..end] != q[12..end]
    {
        return Err(invalid("DNS response mismatch"));
    }
    let mut p = end;
    let mut virtual_ip = None;
    for _ in 0..u16::from_be_bytes([b[6], b[7]]) {
        let Some(i) = skip_name(b, p) else { break };
        let Some(h) = b.get(i..i + 10) else { break };
        let n = u16::from_be_bytes([h[8], h[9]]) as usize;
        p = i + 10 + n;
        let Some(data) = b.get(i + 10..p) else { break };
        if h[..4] == [0, 28, 0, 1] && n == 16 {
            remember(std::net::Ipv6Addr::from(<[u8;16]>::try_from(data).unwrap()), host, u32::from_be_bytes(h[4..8].try_into().unwrap()));
        }
        if h[..4] == [0, 1, 0, 1] && n == 4 {
            let ip = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
            let ttl = u32::from_be_bytes(h[4..8].try_into().unwrap()).min(3600);
            remember(ip, host, ttl);
            if virtual_ip.is_none() {
                virtual_ip = crate::fake_ip::map(host, ip, ttl)?;
            }
            if let Some(fake) = virtual_ip {
                b[i + 4..i + 8].copy_from_slice(&ttl.to_be_bytes());
                b[i + 10..p].copy_from_slice(&fake.octets());
            }
        }
    }
    Ok(())
}
async fn framed(stream: &mut dyn crate::transport::Stream, q: &[u8]) -> io::Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(2 + q.len());
    frame.extend_from_slice(&(q.len() as u16).to_be_bytes());
    frame.extend_from_slice(q);
    stream.write_all(&frame).await?;
    let mut body = vec![0; stream.read_u16().await? as usize];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

/// 只有头与问题段的应答（`rcode` = 0 空应答 / 1 FORMERR / 2 SERVFAIL）。`end` 是问题段末尾；问题段解析不了时传 12，只回头部
pub(crate) fn header_reply(query: &[u8], end: usize, rcode: u8) -> Vec<u8> {
    let end = end.min(query.len()).max(12.min(query.len()));
    let mut out = query[..end].to_vec();
    out.resize(end.max(12), 0);
    out[2] = 0x80 | (query.get(2).copied().unwrap_or(0) & 1);
    out[3] = 0x80 | (rcode & 15);
    if end <= 12 {
        out[4..12].fill(0);
    } else {
        out[6..12].fill(0);
    }
    out
}

/// UDP 写回的 DNS 应答装不下（超过 `limit`）时换成只有头与问题段、带 TC 的应答，App 改用 TCP 问
/// （同 iOS SystemStack+UDP 的 udpDNSReply；以前直接不回，App 只能等到超时）
pub fn fit_udp(reply: Vec<u8>, query: &[u8], limit: usize) -> Vec<u8> {
    if reply.len() <= limit || reply.len() < 4 {
        return reply;
    }
    let end = crate::mesh_dns::question(query).map_or(12, |(_, end, _)| end);
    let mut out = header_reply(query, end, reply[3] & 15);
    out[2] = reply[2] | 0x02;
    out[3] = reply[3];
    out
}

/// 拼一个递归查询（`kind` = 1 A / 28 AAAA）
pub(crate) fn build_query(host: &str, kind: u16) -> Option<Vec<u8>> {
    let id = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos()) as u16)
        ^ 0x5a5a;
    let mut q = Vec::with_capacity(32 + host.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&kind.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    Some(q)
}

/// 应答里的 A 记录（地址, TTL）
fn parse_ipv4(reply: &[u8], query: &[u8]) -> Vec<(Ipv4Addr, u32)> {
    let Some((_, end, _)) = crate::mesh_dns::question(query) else {
        return vec![];
    };
    if reply.len() < end || reply[..2] != query[..2] || reply[3] & 15 != 0 {
        return vec![];
    }
    let mut out = vec![];
    let mut p = end;
    for _ in 0..u16::from_be_bytes([reply[6], reply[7]]) {
        let Some(i) = skip_name(reply, p) else { break };
        let Some(h) = reply.get(i..i + 10) else { break };
        let n = u16::from_be_bytes([h[8], h[9]]) as usize;
        p = i + 10 + n;
        let Some(data) = reply.get(i + 10..p) else {
            break;
        };
        if h[..4] == [0, 1, 0, 1] && n == 4 {
            out.push((
                Ipv4Addr::new(data[0], data[1], data[2], data[3]),
                u32::from_be_bytes(h[4..8].try_into().unwrap()),
            ));
        }
    }
    out
}

/// `rcode://success` 这类上游：不发任何查询，直接回这个应答码（mihomo 常用来在 nameserver-policy 里屏蔽域名）
fn fixed_rcode(address: &str) -> Option<u8> {
    Some(match address.strip_prefix("rcode://")? {
        "success" => 0,
        "format_error" => 1,
        "server_failure" => 2,
        "name_error" => 3,
        "not_implemented" => 4,
        "refused" => 5,
        _ => return None,
    })
}

/// `system` / `system://` 与 `dhcp://网卡名`：设备自己的 DNS。`dhcp://` 在 mihomo 里是向指定网卡发 DHCP 请求要 DNS，
/// 安卓应用做不到；DHCP 下发的 DNS 系统本来就在用，按 `system` 处理，网卡名忽略
fn is_system(entry: &str) -> bool {
    let (address, _) = split_outbound(entry);
    matches!(address, "system" | "system://") || address.starts_with("dhcp://")
}

/// 认得的上游写法：udp / tcp / tls / https / quic / h3（不带协议 = udp）、system、dhcp 与 rcode。其余（ts 等）跳过并告警一次，
/// 以前照样去问、每次都报「unknown DNS transport」，只写了这些的订阅所有解析都失败
pub(crate) fn supported(entry: &str) -> bool {
    let (address, _) = split_outbound(entry);
    if is_system(entry) || fixed_rcode(address).is_some() {
        return true;
    }
    let scheme = address.split_once("://").map_or("udp", |(s, _)| s);
    if matches!(scheme, "udp" | "tcp" | "tls" | "https" | "quic" | "h3") {
        return true;
    }
    static WARNED: LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        LazyLock::new(Default::default);
    if WARNED
        .lock()
        .unwrap()
        .insert(scheme.chars().take(32).collect())
    {
        crate::observe::log("warning", "配置含不支持的 DNS 传输，已跳过");
    }
    false
}

/// 把配置里的上游展开成实际要问的：`system` 换成系统 DNS，不支持的写法去掉
fn expand(configured: &[String]) -> Vec<String> {
    let mut servers = Vec::new();
    for entry in configured.iter().filter(|e| supported(e)) {
        if is_system(entry) {
            let fragment=entry.split_once('#').map(|(_,f)|format!("#{f}")).unwrap_or_default();
            servers.extend(SERVERS.read().unwrap().effective().iter().map(|s|format!("{s}{fragment}")));
        } else {
            servers.push(entry.clone());
        }
    }
    servers
}

/// 上游域名的引导地址按网络、解析器和地址族缓存；换网立即失效。
static BOOTSTRAP: LazyLock<
    std::sync::Mutex<HashMap<(u64, Vec<String>, String, bool), (Vec<IpAddr>, Instant)>>,
> = LazyLock::new(Default::default);
pub fn clear_bootstrap() {
    BOOTSTRAP.lock().unwrap().clear();
    RESOLVED.lock().unwrap().clear();
    RESOLVED6.lock().unwrap().clear();
}

/// 只问写成 IP 的明文 UDP / TCP 上游（default-nameserver 按 mihomo 约定就该是 IP）。不经出站、不递归
async fn plain_exchange(endpoint: &str, q: &[u8], net: &impl Network) -> io::Result<Vec<u8>> {
    let params = response::Params::parse(endpoint)?;
    if let Some(wire) = params.empty(q) { return Ok(wire); }
    let rewritten = params.query(q)?;
    let q = rewritten.as_deref().unwrap_or(q);
    let (address, _) = split_outbound(endpoint);
    let (scheme, rest) = address.split_once("://").unwrap_or(("udp", address));
    let dest = self::address(rest.trim_end_matches('/'))
        .ok_or(invalid("default-nameserver must be an IP address"))?;
    if scheme == "udp" {
        let udp = udp_socket(dest.ip(), net)?;
        udp.connect(dest).await?;
        udp.send(q).await?;
        let mut b = vec![0; 65535];
        let n = udp.recv(&mut b).await?;
        b.truncate(n);
        if !b.get(2).is_some_and(|v| v & 2 != 0) {
            return params.reply(b);
        }
    } else if scheme != "tcp" {
        return Err(invalid("default-nameserver must be plain UDP / TCP"));
    }
    params.reply(framed(&mut tcp_socket(dest.ip(), net)?.connect(dest).await?, q).await?)
}

#[cfg(any(windows, target_os = "linux"))]
pub(crate) async fn physical_lookup(host:&str,v6:bool,net:&impl Network)->io::Result<Vec<IpAddr>>{
    let servers=SERVERS.read().unwrap().effective().to_vec();
    let query=build_query(host,if v6{28}else{1}).ok_or(invalid("invalid DNS name"))?;
    for s in servers {
        if let Ok(Ok(reply))=tokio::time::timeout(Duration::from_secs(3),plain_exchange(&s.to_string(),&query,net)).await{
            if matches_question(&reply,&query) && reply[3]&15==0{
                let ips:Vec<_>=answer_ips(&reply,query.len()).filter(|ip|ip.is_ipv6()==v6).collect();
                if !ips.is_empty(){return Ok(ips);}
            }
        }
    }
    Err(invalid("物理网卡 DNS 没有返回地址"))
}
/// 上游地址是域名时先拿 default-nameserver 解析（没写或都没答上才用系统解析）
async fn bootstrap(
    host: &str,
    defaults: &[String],
    net: &impl Network,
    v6: bool,
) -> io::Result<Vec<IpAddr>> {
    crate::dns_trace::start("上游引导解析");
    let key = (
        *NETWORK_EPOCH.borrow(),
        defaults.to_vec(),
        host.to_ascii_lowercase(),
        v6,
    );
    if let Some((ips, until)) = BOOTSTRAP.lock().unwrap().get(&key) {
        if Instant::now() < *until {
            return Ok(ips.clone());
        }
    }
    let q =
        build_query(host, if v6 { 28 } else { 1 }).ok_or(invalid("invalid DNS endpoint name"))?;
    let mut result = None;
    for server in defaults {
        let Ok(Ok(reply)) =
            tokio::time::timeout(Duration::from_secs(3), plain_exchange(server, &q, net)).await
        else {
            continue;
        };
        if !matches_question(&reply, &q) || reply[3] & 15 != 0 {
            continue;
        }
        let mut life = 300;
        let ips: Vec<_> = answer_records(&reply, q.len())
            .filter(|(ip, _)| ip.is_ipv6() == v6)
            .take(8)
            .map(|(ip, ttl)| {
                life = life.min(ttl);
                ip
            })
            .collect();
        if !ips.is_empty() {
            result = Some((ips, life));
            break;
        }
    }
    let (ips, life) = if let Some(answer) = result {
        answer
    } else if v6 {
        (
            net.resolve6(host)
                .await?
                .into_iter()
                .map(IpAddr::V6)
                .take(8)
                .collect(),
            60,
        )
    } else {
        (
            net.resolve(host)
                .await?
                .into_iter()
                .map(IpAddr::V4)
                .take(8)
                .collect(),
            60,
        )
    };
    if ips.is_empty() {
        return Err(invalid("DNS endpoint has no address in this family"));
    }
    let mut cache = BOOTSTRAP.lock().unwrap();
    if cache.len() >= 1024 {
        cache.clear();
    }
    cache.insert(
        key,
        (
            ips.clone(),
            Instant::now() + Duration::from_secs(life.into()),
        ),
    );
    Ok(ips)
}

/// 按用途解析出的地址的短期缓存（键 = 上游组 + 域名）
type ResolvedKey = (u64, Vec<String>, String);
static RESOLVED: LazyLock<std::sync::Mutex<HashMap<ResolvedKey, (Vec<Ipv4Addr>, Instant)>>> =
    LazyLock::new(Default::default);

/// 照主解析器解析（没有专用上游的直连 / 节点域名）时带上的 fallback 与「只问 fallback」标记；None = 不套
type Backup = Option<(Vec<String>, bool)>;

/// 用指定的一组上游解析 IPv4（并发问，取第一个有 A 记录的应答）；这组为空时用系统解析。
/// `backup` 有值时照主解析器的 fallback 语义来（见 fallback_race）
async fn resolve_with(
    cfg: &Config,
    configured: &[String],
    backup: Backup,
    host: &str,
    net: &impl Network,
) -> io::Result<Vec<Ipv4Addr>> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(vec![ip]);
    }
    if let Some(ips) = cfg.hosts.ipv4(host).filter(|v| !v.is_empty()) {
        return Ok(ips);
    }
    let host = cfg.hosts.alias(host).unwrap_or(host);
    let servers = expand(configured);
    if servers.is_empty() {
        return net.resolve(host).await;
    }
    let backup = backup.filter(|(fallback, _)| !fallback.is_empty());
    let mut asked = servers.clone();
    if let Some((fallback, _)) = &backup {
        asked.push("fallback".into());
        asked.extend(fallback.iter().cloned());
    }
    let key = (*NETWORK_EPOCH.borrow(), asked, host.to_ascii_lowercase());
    if let Some((ips, until)) = RESOLVED.lock().unwrap().get(&key) {
        if *until > Instant::now() {
            return Ok(ips.clone());
        }
    }
    let q = build_query(host, 1).ok_or(invalid("invalid hostname"))?;
    let found = if let Some((fallback, forced)) = backup {
        let (_, end, _) = crate::mesh_dns::question(&q).ok_or(invalid("invalid hostname"))?;
        fallback_race(cfg, &servers, &fallback, forced, &q, end, net)
            .await
            .map(|answer| parse_ipv4(&answer.wire, &q))
            .unwrap_or_default()
    } else {
        use futures_util::stream::{self, StreamExt};
        let attempts = stream::iter(servers.clone())
            .map(|endpoint| {
                let q = &q;
                async move {
                    tokio::time::timeout(Duration::from_secs(4), exchange(&endpoint, q, net, cfg, None)).await
                }
            })
            .buffer_unordered(8);
        tokio::pin!(attempts);
        let mut found = Vec::new();
        while let Some(attempt) = attempts.next().await {
            if let Ok(Ok(reply)) = attempt {
                found = parse_ipv4(&reply, &q);
                if !found.is_empty() {
                    break;
                }
            }
        }
        found
    };
    if found.is_empty() {
        return Err(invalid("no IPv4 address"));
    }
    let ttl = found.iter().map(|v| v.1).min().unwrap_or(60).clamp(30, 600);
    let ips: Vec<_> = found.into_iter().map(|v| v.0).collect();
    let mut cache = RESOLVED.lock().unwrap();
    if cache.len() >= 1024 {
        cache.clear();
    }
    cache.insert(key, (ips.clone(), Instant::now() + Duration::from_secs(ttl.into())));
    Ok(ips)
}

/// 照主解析器解析这个域名时要不要套 fallback：没命中 nameserver-policy 且写了 fallback 才套（同 resolve_answer）
fn main_backup(cfg: &Config, host: &str) -> Backup {
    let policy = &cfg.dns_policy;
    let host = cfg.hosts.alias(host).unwrap_or(host);
    if policy.names.select(&policy.sets, host).is_some() {
        return None;
    }
    let (fallback, forced) = main_fallback(cfg, host);
    (!fallback.is_empty()).then_some((fallback, forced))
}

/// 直连解析的 fallback：只在照主解析器（没写 direct-nameserver）时套，写了 direct-nameserver 就只问它（同 mihomo）
fn direct_backup(cfg: &Config, host: &str) -> Backup {
    if !cfg.dns_servers.direct.is_empty() {
        return None;
    }
    main_backup(cfg, host)
}

/// 主解析器对这个域名用哪组上游：nameserver-policy 点名的那组（按 hosts 别名指向的名字），否则 nameserver
/// （与 resolve_answer 里的选法相同）
fn main_servers<'a>(cfg: &'a Config, host: &str) -> &'a [String] {
    let policy = &cfg.dns_policy;
    let host = cfg.hosts.alias(host).unwrap_or(host);
    policy
        .names
        .select(&policy.sets, host)
        .unwrap_or(&cfg.dns_servers.nameserver)
}

/// 直连要拨的域名用哪组上游（同 mihomo，2026-12 黑盒逐项对过）：没写 direct-nameserver 时照主解析器
/// （nameserver-policy → nameserver，没命中策略时套 fallback，见 direct_backup）；写了就只问它、不看策略，开了 `direct-nameserver-follow-policy` 才先看
/// nameserver-policy、命中就用它点名的那组。default-nameserver 只用来解析上游自己的域名，不在这条链上——
/// 以前没写 direct-nameserver 时退到它，订阅特意把 nameserver 配成某家 DNS 服务时直连域名就绕开了那家服务
fn direct_servers<'a>(cfg: &'a Config, host: &str) -> &'a [String] {
    let (servers, policy) = (&cfg.dns_servers, &cfg.dns_policy);
    if servers.direct.is_empty() {
        return main_servers(cfg, host);
    }
    if servers.direct_follow_policy {
        let host = cfg.hosts.alias(host).unwrap_or(host);
        if let Some(matched) = policy.names.select(&policy.sets, host) {
            return matched;
        }
    }
    &servers.direct
}

/// 直连要拨的域名：上游见 direct_servers，都没写用系统解析
pub(crate) async fn resolve_rule(cfg:&Config,host:&str,net:&impl Network)->io::Result<Vec<Ipv4Addr>>{
    crate::dns_trace::start("分流规则解析");
    resolve_with(cfg,direct_servers(cfg,host),direct_backup(cfg,host),host,net).await
}
pub async fn resolve_direct(
    cfg: &Config,
    host: &str,
    net: &impl Network,
) -> io::Result<Vec<Ipv4Addr>> {
    crate::dns_trace::start("直连解析");
    resolve_with(cfg, direct_servers(cfg, host), direct_backup(cfg, host), host, net).await
}

/// 节点服务器的域名用哪组上游：先看 proxy-server-nameserver-policy（按 hosts 别名指向的名字；域名 / geosite: / rule-set:
/// 的写法与分段顺序同 nameserver-policy，上游同样可带 `#出站`），命中就用它点名的那组；否则写了 proxy-server-nameserver
/// 就用它；两样都没有时照主解析器（nameserver-policy → nameserver，没命中策略时套 fallback，同 mihomo）。不再退到 direct-nameserver /
/// default-nameserver。普通查询与直连解析不看节点策略
fn proxy_server_upstreams<'a>(cfg: &'a Config, host: &str) -> &'a [String] {
    node_upstreams(cfg, host).unwrap_or_else(|| main_servers(cfg, host))
}

/// proxy-server-nameserver-policy 对这个域名点名的那组上游；没写、没命中、或那组里没有一个认得的上游时是 None
fn proxy_server_policy_match<'a>(cfg: &'a Config, host: &str) -> Option<&'a [String]> {
    let policy = &cfg.dns_policy;
    if policy.proxy_names.is_empty() {
        return None;
    }
    let host = cfg.hosts.alias(host).unwrap_or(host);
    policy
        .proxy_names
        .select(&policy.sets, host)
        .filter(|matched| matched.iter().any(|entry| supported(entry)))
}

/// 以前一直用系统解析的那几处节点地址——hysteria2、WireGuard、走 UDP 的节点（SS / SOCKS5 / Mieru 的 UDP）、XHTTP、
/// 前置节点带不了域名时的 dialer-proxy 出口节点，以及各处节点域名的 AAAA——用哪组上游：命中 proxy-server-nameserver-policy
/// 用它点名的那组，否则写了 proxy-server-nameserver 就用它；两样都没有是 None，调用处照旧系统解析。
/// 不像 proxy_server_upstreams 那样再照主解析器的 nameserver：这几处以前不看 dns 段，nameserver 又常写成经代理查
/// （#组名），退过去会让没写这两个键的配置换一种解析结果、甚至成环（节点靠自己解析自己）
fn node_upstreams<'a>(cfg: &'a Config, host: &str) -> Option<&'a [String]> {
    proxy_server_policy_match(cfg, host).or_else(|| {
        let written = &cfg.dns_servers.proxy_server;
        (!written.is_empty()).then_some(written.as_slice())
    })
}

/// 上面那几处解析节点服务器域名的 IPv4：上游见 node_upstreams，没有就是原来的系统解析（`net.resolve`，一个字节不变）。
/// 装箱是为了断开「解析 → 经出站查 DNS → 连节点 → 解析」的类型递归
pub(crate) fn resolve_node_server<'a>(
    cfg: &'a Config,
    host: &'a str,
    net: &'a impl Network,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<Vec<Ipv4Addr>>> + Send + 'a>> {
    Box::pin(async move {
        match node_upstreams(cfg, host) {
            Some(servers) => {
                crate::dns_trace::start("代理节点解析");
                resolve_with(cfg, servers, None, host, net).await
            }
            None => net.resolve(host).await,
        }
    })
}

/// 节点服务器域名的 IPv6（拨号处在 v4 不通或没有时才问）：同样只在 node_upstreams 有结果时走节点解析，否则原来的 `net.resolve6`
pub(crate) fn resolve_node_server6<'a>(
    cfg: &'a Config,
    host: &'a str,
    net: &'a impl Network,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<Vec<std::net::Ipv6Addr>>> + Send + 'a>> {
    Box::pin(async move {
        match node_upstreams(cfg, host) {
            Some(servers) => {
                crate::dns_trace::start("代理节点解析");
                resolve_with6(cfg, servers, host, net).await
            }
            None => net.resolve6(host).await,
        }
    })
}

type Resolved6 = HashMap<ResolvedKey, (Vec<std::net::Ipv6Addr>, Instant)>;
static RESOLVED6: LazyLock<std::sync::Mutex<Resolved6>> = LazyLock::new(Default::default);

/// resolve_with 的 AAAA 版：用指定的一组上游解析 IPv6（并发问，取第一个有 AAAA 记录的应答）；这组展开后为空时用系统解析
async fn resolve_with6(
    cfg: &Config,
    configured: &[String],
    host: &str,
    net: &impl Network,
) -> io::Result<Vec<std::net::Ipv6Addr>> {
    use std::net::Ipv6Addr;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<Ipv6Addr>() {
        return Ok(vec![ip]);
    }
    let v6 = |ips: &[IpAddr]| -> Vec<Ipv6Addr> {
        ips.iter().filter_map(|ip| if let IpAddr::V6(v) = ip { Some(*v) } else { None }).collect()
    };
    if let Some(ips) = cfg.hosts.get(host).map(v6).filter(|v| !v.is_empty()) {
        return Ok(ips);
    }
    let host = cfg.hosts.alias(host).unwrap_or(host);
    let servers = expand(configured);
    if servers.is_empty() {
        return net.resolve6(host).await;
    }
    let key = (*NETWORK_EPOCH.borrow(), servers.clone(), host.to_ascii_lowercase());
    if let Some((ips, until)) = RESOLVED6.lock().unwrap().get(&key) {
        if *until > Instant::now() {
            return Ok(ips.clone());
        }
    }
    let q = build_query(host, 28).ok_or(invalid("invalid hostname"))?;
    use futures_util::stream::{self, StreamExt};
    let attempts = stream::iter(servers)
        .map(|endpoint| {
            let q = &q;
            async move { tokio::time::timeout(Duration::from_secs(4), exchange(&endpoint, q, net, cfg, None)).await }
        })
        .buffer_unordered(8);
    tokio::pin!(attempts);
    while let Some(attempt) = attempts.next().await {
        let Ok(Ok(reply)) = attempt else { continue };
        if !matches_question(&reply, &q) || reply[3] & 15 != 0 {
            continue;
        }
        let found: Vec<_> = answer_records(&reply, q.len())
            .filter_map(|(ip, ttl)| if let IpAddr::V6(v) = ip { Some((v, ttl)) } else { None })
            .collect();
        if found.is_empty() {
            continue;
        }
        let ttl = found.iter().map(|v| v.1).min().unwrap_or(60).clamp(30, 600);
        let ips: Vec<_> = found.into_iter().map(|v| v.0).collect();
        let mut cache = RESOLVED6.lock().unwrap();
        if cache.len() >= 1024 {
            cache.clear();
        }
        cache.insert(key, (ips.clone(), Instant::now() + Duration::from_secs(ttl.into())));
        return Ok(ips);
    }
    Err(invalid("no IPv6 address"))
}

/// 节点服务器的域名：上游见 proxy_server_upstreams，都没写用系统解析。
/// 没有专用上游、照主解析器那组时跳过经代理查的上游（`#组名` / `#RULES`）：解析节点的域名不能反过来依赖节点
/// （mihomo 在这种配置下节点域名解析不出来，它的文档管这叫鸡蛋问题）；一台都不剩就用系统解析
pub async fn resolve_proxy_server(
    cfg: &Config,
    host: &str,
    net: &impl Network,
) -> io::Result<Vec<Ipv4Addr>> {
    crate::dns_trace::start("代理节点解析");
    if let Some(servers) = node_upstreams(cfg, host) {
        return resolve_with(cfg, servers, None, host, net).await;
    }
    let unproxied = |entries: &[String]| -> Vec<String> {
        entries
            .iter()
            .filter(|entry| split_outbound(entry).1.is_none_or(|via| via.eq_ignore_ascii_case("DIRECT")))
            .cloned()
            .collect()
    };
    let backup = main_backup(cfg, host).map(|(fallback, forced)| (unproxied(&fallback), forced));
    resolve_with(cfg, &unproxied(main_servers(cfg, host)), backup, host, net).await
}

/// mihomo 写法 `地址#出站&参数=值`：`#` 之后按 `&` 分段，不带 `=` 的那段是出站名，带 `=` 的是参数（ecs / h3 等，这里不认、忽略）。
/// 返回（不带 `#` 的地址，出站名）
pub(crate) fn split_outbound(endpoint: &str) -> (&str, Option<&str>) {
    let Some((address, fragment)) = endpoint.split_once('#') else {
        return (endpoint, None);
    };
    let name = fragment
        .split('&')
        .map(str::trim)
        .find(|part| !part.is_empty() && !part.contains('=') && !part.eq_ignore_ascii_case("h3"));
    (address.trim(), name)
}

/// `#出站` 对应的出站：None = 直连（没写、`DIRECT`、或组当前选的是直连）。`RULES` 按分流规则对这台 DNS 服务器选；
/// 其余按组 / 节点名找（`GLOBAL` 同 `Config::target`），找不到或是拒绝就报错——以前整个 `#…` 被忽略、一律直连，
/// 国内网络直连 8.8.8.8 之类被墙，经代理查的境外域名全部解析失败
fn dns_outbound(
    via: Option<&str>,
    host: &str,
    port: u16,
    udp: bool,
) -> io::Result<Option<(std::sync::Arc<Config>, crate::config::Target)>> {
    let Some(name) = via else { return Ok(None) };
    if name.eq_ignore_ascii_case("DIRECT") {
        return Ok(None);
    }
    let cfg = crate::control::config().ok_or(invalid("no active configuration"))?;
    Ok(outbound_target(&cfg, name, host, port, udp)?.map(|target| (cfg, target)))
}

fn outbound_target(
    cfg: &Config,
    name: &str,
    host: &str,
    port: u16,
    udp: bool,
) -> io::Result<Option<crate::config::Target>> {
    use crate::config::Target;
    let target = if name.eq_ignore_ascii_case("RULES") {
        cfg.dns_target(host, port, udp)
    } else {
        // `PROXY` 没有同名组时取主代理组（同 GLOBAL：它选的成员，否则第一个组）——订阅常写 `#PROXY` 却叫别的组名
        cfg.target(name)
            .or_else(|| {
                name.eq_ignore_ascii_case("PROXY")
                    .then(|| cfg.target("GLOBAL"))
                    .flatten()
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("DNS outbound not found: {name}"),
                )
            })?
    };
    match target {
        Target::Direct | Target::Pass => Ok(None),
        Target::Reject | Target::Drop => Err(invalid("DNS outbound rejected")),
        Target::Proxy(_) => Ok(Some(target)),
    }
}

enum DirectSocket {
    Datagram(Vec<u8>),
    Stream(crate::transport::BoxStream),
}

async fn direct_socket(
    ip: IpAddr,
    port: u16,
    udp: bool,
    q: &[u8],
    net: &impl Network,
) -> io::Result<DirectSocket> {
    let dest = std::net::SocketAddr::new(ip, port);
    if udp {
        let socket = udp_socket(ip, net)?;
        socket.connect(dest).await?;
        socket.send(q).await?;
        let mut bytes = vec![0; 65535];
        let n = socket.recv(&mut bytes).await?;
        bytes.truncate(n);
        if !matches_question(&bytes, q) {
            return Err(invalid("invalid UDP DNS response"));
        }
        if bytes[2] & 2 == 0 {
            return Ok(DirectSocket::Datagram(bytes));
        }
    }
    let socket = tcp_socket(ip, net)?.connect(dest).await?;
    socket.set_nodelay(true)?;
    Ok(DirectSocket::Stream(Box::new(socket)))
}

fn matches_question(reply: &[u8], query: &[u8]) -> bool {
    let Some((_, end, _)) = crate::mesh_dns::question(query) else {
        return false;
    };
    reply.len() >= end
        && reply[..2] == query[..2]
        && reply[2] & 128 != 0
        && reply[4..6] == [0, 1]
        && reply[12..end] == query[12..end]
}

async fn direct_upstream(
    host: &str,
    port: u16,
    udp: bool,
    q: &[u8],
    defaults: &[String],
    net: &impl Network,
) -> io::Result<DirectSocket> {
    if let Ok(ip) = host.parse() {
        return direct_socket(ip, port, udp, q, net).await;
    }
    let family = |v6| async move {
        let ips = bootstrap(host, defaults, net, v6).await?;
        let mut error = invalid("DNS endpoint unreachable");
        for ip in ips {
            match direct_socket(ip, port, udp, q, net).await {
                Ok(s) => return Ok(s),
                Err(e) => error = e,
            }
        }
        Err(error)
    };
    // Keep the usual IPv4 fast path; a missing or stalled A answer cannot block IPv6.
    let v4 = family(false);
    tokio::pin!(v4);
    tokio::select! {
        biased;
        r = &mut v4 => match r { Ok(s) => Ok(s), Err(_) => family(true).await },
        _ = tokio::time::sleep(Duration::from_millis(200)) => {
            let v6 = family(true);
            tokio::pin!(v6);
            tokio::select! {
                r = &mut v4 => match r { Ok(s) => Ok(s), Err(_) => v6.await },
                r = &mut v6 => match r { Ok(s) => Ok(s), Err(_) => v4.await },
            }
        }
    }
}

async fn exchange(
    endpoint: &str,
    q: &[u8],
    net: &impl Network,
    cfg: &Config,
    trace: Option<&std::sync::OnceLock<String>>,
) -> io::Result<Vec<u8>> {
    if let Some(rcode) = fixed_rcode(split_outbound(endpoint).0) {
        let end = crate::mesh_dns::question(q).map_or(12, |(_, end, _)| end);
        return Ok(header_reply(q, end, rcode));
    }
    let params=response::Params::parse(endpoint)?;
    if let Some(wire)=params.empty(q){return Ok(wire);}
    let rewritten=params.query(q)?;
    let q=rewritten.as_deref().unwrap_or(q);
    let prefer_h3 = cfg.dns_policy.prefer_h3 || endpoint.split_once('#').is_some_and(|(_,f)| f.split('&').any(|v| v.eq_ignore_ascii_case("h3") || v.eq_ignore_ascii_case("h3=true")));
    let (addr, via) = split_outbound(endpoint);
    if prefer_h3 {
        if let Some(rest) = addr.strip_prefix("https://") {
            let h3 = format!("h3://{rest}{}",via.map(|v| format!("#{v}")).unwrap_or_default());
            let attempt = exchange_transport(&h3,q,net,cfg,trace);
            if let Ok(Ok(bytes)) = tokio::time::timeout(Duration::from_millis(900),attempt).await { return params.reply(bytes); }
        }
    }
    params.reply(exchange_transport(endpoint,q,net,cfg,trace).await?)
}

async fn exchange_transport(
    endpoint: &str, q: &[u8], net: &impl Network, cfg: &Config, trace: Option<&std::sync::OnceLock<String>>,
) -> io::Result<Vec<u8>> {
    let (endpoint, via) = split_outbound(endpoint);
    let uri: http::Uri = if endpoint.contains("://") {
        endpoint.to_owned()
    } else {
        if endpoint.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("udp://[{endpoint}]")
        } else {
            format!("udp://{endpoint}")
        }
    }
    .parse()
    .map_err(|_| invalid("invalid DNS endpoint"))?;
    let host = uri
        .host()
        .ok_or(invalid("DNS endpoint needs a host"))?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let scheme = uri.scheme_str().unwrap_or("");
    let port = uri.port_u16().unwrap_or(match scheme {
        "https" | "h3" => 443,
        "tls" | "quic" => 853,
        _ => 53,
    });
    if !matches!(scheme, "udp" | "tcp" | "tls" | "https" | "quic" | "h3") {
        return Err(invalid("unknown DNS transport"));
    }
    let is_quic = matches!(scheme, "h3" | "quic");
    let route = dns_outbound(via, host, port, scheme == "udp" || is_quic)?;
    if let Some(trace) = trace {
        let _ = trace.set(match &route {
            Some((cfg, crate::config::Target::Proxy(i))) => cfg.proxies[*i].name.clone(),
            _ => "DIRECT".into(),
        });
    }
    let pool = &cfg.dns_cache.streams;
    let reusable = scheme != "udp" && route.as_ref().is_none_or(|(cfg,target)| {
        matches!(target, crate::config::Target::Proxy(i) if cfg.proxies[*i].dialer.is_none())
    });
    let pool_key = match &route {
        Some((active, crate::config::Target::Proxy(i))) => {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let id = active.dns_cache.identity.get_or_init(|| NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            format!("{endpoint}#{id}/{i}")
        },
        _ => endpoint.to_owned(),
    };
    let pool_key = pool_key.as_str();
    let generation = *NETWORK_EPOCH.borrow();
    let transact = |mut connection: stream::Connection| {
        let uri = &uri;
        async move {
            let reply = connection.query(uri, q).await?;
            if !matches_question(&reply, q) {
                return Err(invalid("invalid DNS stream response"));
            }
            if reusable && !matches!(connection, stream::Connection::H2(_) | stream::Connection::Quic(_)) {
                pool.put(pool_key, generation, connection);
            }
            Ok(reply)
        }
    };
    let warm = if reusable { pool.take(pool_key, generation) } else {None};
    let cold=warm.is_none();
    let fresh = async {
        let opening = (reusable && (scheme == "https" || is_quic)).then(|| pool.open_lock(pool_key,generation));
        let guard = if let Some(lock) = &opening {
            let guard = lock.lock().await;
            if let Some(conn) = cold.then(||pool.take(pool_key,generation)).flatten() {
                drop(guard);
                return transact(conn).await;
            }
            Some(guard)
        } else {None};
        if is_quic {
            let session = stream::Connection::Quic(std::sync::Arc::new(quic::Session::open(cfg,route.as_ref(),host,port,scheme=="h3",net).await?));
            if reusable { if let Some(copy) = session.shared() { pool.put(pool_key,generation,copy); } }
            drop(guard);
            return transact(session).await;
        }
        let raw: crate::transport::BoxStream = if let Some((cfg, target)) = route {
            let mut stream_peer = None;
            if let crate::config::Target::Proxy(index) = target {
                // Pin the inner source when the configured address is known.
                let peer = host.parse::<IpAddr>().ok().or_else(|| {
                    cfg.hosts
                        .get(host)?
                        .iter()
                        .copied()
                        .find(|ip| ip.is_ipv4() || cfg.ipv6)
                });
                if scheme == "udp" && crate::udp::supported(&cfg,&cfg.proxies[index])
                    && (peer.is_some() || crate::udp::can_name(&cfg,&cfg.proxies[index],port)) {
                    if peer.is_some_and(|ip| ip.is_ipv6()) && !cfg.ipv6 { return Err(invalid("IPv6 disabled")); }
                    // For a remote name the dedicated association accepts the proxy's resolved
                    // address at this port. The application question never reaches a local resolver.
                    let socket = crate::udp::packet_channel(&cfg,target,
                        (peer.unwrap_or(Ipv4Addr::LOCALHOST.into()),port).into(),
                        peer.is_none().then(|| host.to_owned()),net).await?;
                    socket.send(q).await?;
                    let mut buf = vec![0u8; 65535];
                    loop {
                        let n = socket.recv(&mut buf).await?;
                        if !matches_question(&buf[..n], q) {
                            continue;
                        }
                        if buf[2] & 2 != 0 {
                            stream_peer = peer;
                            break;
                        }
                        buf.truncate(n);
                        return Ok(buf);
                    }
                }
            }
            // TCP-only outbounds and truncated UDP answers use the same selected proxy.
            let pinned = stream_peer.map(|ip| ip.to_string());
            let host = pinned.as_deref().unwrap_or(host);
            let bracketed = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            let url = url::Url::parse(&format!("http://{bracketed}:{port}/"))
                .map_err(|_| invalid("invalid DNS endpoint"))?;
            crate::provider_http::socket(cfg, target, &url).await?
        } else {
            match direct_upstream(
                host,
                port,
                scheme == "udp",
                q,
                &cfg.dns_servers.default,
                net,
            )
            .await?
            {
                DirectSocket::Datagram(bytes) => return Ok(bytes),
                DirectSocket::Stream(stream) => stream,
            }
        };
        let connection = if matches!(scheme, "udp" | "tcp") {
            stream::Connection::Framed(raw)
        } else {
            let alpn = if scheme == "https" {
                vec!["h2".to_owned(), "http/1.1".to_owned()]
            } else {
                vec![]
            };
            let tls = crate::transport::Tls::new(host.to_owned(), &cfg.dns_roots, &alpn)?
                .handshake(raw)
                .await?;
            if scheme == "tls" {
                stream::Connection::Framed(Box::new(tls))
            } else {
                let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                stream::Connection::http(Box::new(tls), h2).await?
            }
        };
        if reusable {
            if let stream::Connection::H2(sender) = &connection {
                pool.put(pool_key,generation,stream::Connection::H2(sender.clone()));
            }
        }
        drop(guard);
        transact(connection).await
    };
    if reusable {
        if let Some(connection) = warm {
            let warm = transact(connection);
            tokio::pin!(warm);
            tokio::select! {
                biased;
                answer = &mut warm => {
                    if answer.is_ok() { return answer; }
                }
                _ = tokio::time::sleep(Duration::from_millis(1500)) => {
                    // A silent stale socket needs a fresh dial, but a healthy slow
                    // upstream can still finish within the original query deadline.
                    tokio::pin!(fresh);
                    return tokio::select! {
                        r = &mut warm => match r { Ok(r) => Ok(r), Err(_) => fresh.await },
                        r = &mut fresh => match r { Ok(r) => Ok(r), Err(_) => warm.await },
                    };
                }
            }
        }
    }
    fresh.await
}

/// Meter the application's query to the virtual DNS server, including cache hits.
pub async fn tun_lookup(
    flow: crate::nat::Flow,
    cfg: &Arc<Config>,
    query: &[u8],
    net: &impl Network,
) -> io::Result<Vec<u8>> {
    tun_datagram(flow.src.into(), flow.dst.into(), cfg, query, net).await
}
pub async fn tun_datagram(
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    cfg: &Arc<Config>,
    query: &[u8],
    net: &impl Network,
) -> io::Result<Vec<u8>> {
    crate::flow_context::Facts::new(src, dst, true, "Tun")
        .scope(async {
            let id=crate::dns_trace::start("应用 UDP");
            let (traffic, stop) = dns_record(src, dst, cfg, query);
            let start = Instant::now();
            let reply = tokio::select! {
                result = lookup_answer(cfg, Some(cfg), query, net) => result?,
                _ = stop => return Err(io::ErrorKind::Interrupted.into()),
            };
            traffic.note(
                "DNS",
                format!(
                    "{} · RCODE {} · {} ms",
                    reply.source,
                    reply.wire[3] & 15,
                    start.elapsed().as_millis()
                ),
            );
            if let Some((host,end,_))=crate::mesh_dns::question(query) {
                crate::dns_trace::record(&id,&host,answer_records(&reply.wire,end));
            }
            traffic.count(reply.wire.len(), false);
            Ok(reply.wire)
        })
        .await
}
fn dns_record(
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    cfg: &Config,
    query: &[u8],
) -> (crate::observe::Traffic, tokio::sync::oneshot::Receiver<()>) {
    let host = crate::mesh_dns::question(query)
        .map(|(name, _, _)| name)
        .unwrap_or_default();
    let (traffic, stop) = crate::observe::Traffic::addresses(
        src,
        dst,
        cfg,
        crate::config::Target::Direct,
        "Tun",
        &host,
        "udp",
    );
    traffic.count(query.len(), true);
    (traffic, stop)
}
pub fn busy(
    src: std::net::SocketAddr,
    dst: std::net::SocketAddr,
    cfg: &Config,
    query: &[u8],
) -> Option<Vec<u8>> {
    let (_, end, _) = crate::mesh_dns::question(query)?;
    Some(crate::flow_context::INBOUND.sync_scope(
        crate::flow_context::Facts::new(src, dst, true, "Tun"),
        || {
            let (record, _) = dns_record(src, dst, cfg, query);
            let wire = header_reply(query, end, 2);
            record.note("DNS", "DNS 等待队列已满 · RCODE 2".into());
            record.count(wire.len(), false);
            wire
        },
    ))
}

pub async fn lookup(cfg: &Config, query: &[u8], net: &impl Network) -> io::Result<Vec<u8>> {
    Ok(lookup_answer(cfg, None, query, net).await?.wire)
}
/// 缓存里的应答过期后在后台重查一次并写回缓存（装箱是为了断开 lookup_answer 与自身的类型递归）
fn refresh<N: Network>(cfg: Arc<Config>, query: Vec<u8>, net: N) {
    let job: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> = Box::pin(async move {
        let _ = tokio::time::timeout(Duration::from_secs(10), lookup_answer(&cfg, None, &query, &net)).await;
    });
    tokio::spawn(job);
}
/// `owner` 是持有这份配置的共享引用（隧道入口有）：有它时，过期不久的缓存应答先用旧值回给 App（TTL 写成 1），
/// 同时在后台刷新；以前过期即删、每次都同步等上游，弱网下一次解析要卡几秒甚至超时（同 concord 的做法）。
/// 没有它（内核自己的一次性查询）时过期按未命中处理。
async fn lookup_answer(cfg: &Config, owner: Option<&Arc<Config>>, query: &[u8], net: &impl Network) -> io::Result<Answer> {
    if !crate::observe::log_enabled("debug") {
        return resolve_answer(cfg, owner, query, net).await;
    }
    let start = Instant::now();
    let result = resolve_answer(cfg, owner, query, net).await;
    let (name, _, kind) = crate::mesh_dns::question(query).unwrap_or_default();
    let detail = match &result {
        Ok(answer) => format!("{} · RCODE {}", answer.source, answer.wire[3] & 15),
        Err(error) => format!("解析失败 · {}", error.kind()),
    };
    crate::observe::log("debug", &format!("[DNS] {name} {} · {detail} · {} ms",
        hickory_proto::rr::RecordType::from(kind), start.elapsed().as_millis()));
    result
}
async fn resolve_answer(cfg: &Config, owner: Option<&Arc<Config>>, query: &[u8], net: &impl Network) -> io::Result<Answer> {
    let local = |wire, source: &str| {
        Ok(Answer {
            wire,
            source: source.to_owned(),
        })
    };
    if let Some(reply) = crate::mesh_dns::answer(cfg, query) {
        return local(reply, "Mesh DNS");
    }
    // 问题段解析不了（多个问题、非 IN、怪字符）回 FORMERR，不再不回让 App 等到超时
    let Some((host, end, kind)) = crate::mesh_dns::question(query) else {
        if query.len() >= 12 && query[2] & 0x80 == 0 {
            return local(header_reply(query, 12, 1), "FORMERR");
        }
        return Err(invalid("bad DNS query"));
    };
    if let Some(r)=cfg.dns_policy.rules.iter().find(|r|r.matches(&host,kind,&cfg.dns_policy.sets)){
        use response::Action;
        let wire=match r.action {
            Action::Nodata=>Some(header_reply(query,end,0)),
            Action::Refused=>Some(header_reply(query,end,5)),
            Action::Address=>{
                if let Some(ip)=r.ip.filter(|ip|if ip.is_ipv4(){kind==1}else{kind==28}) {remember(ip,&host,r.ttl);}
                Some(response::address(query,end,kind,r.ip,r.ttl))
            }
            Action::FakeIp if matches!(kind,1|28)=>{
                let ip=if kind==1{crate::fake_ip::allocate_v4(&host,true).map(IpAddr::V4)}else if cfg.dns_ipv6{crate::fake_ip::allocate_v6(&host,true).map(IpAddr::V6)}else{None};
                Some(response::address(query,end,kind,ip,1))
            }
            Action::FakeIp|Action::Forward=>None,
        };
        if let Some(data)=wire{return local(data,"DNS 应答规则");}
    }
    // hosts 先于 IPv6 开关与 fake-ip（同 iOS）
    if let Some(reply) = cfg.hosts.answer(query, &host, end, kind) {
        return local(reply, "hosts");
    }
    if let Some(alias) = cfg.hosts.alias(&host) {
        use hickory_proto::{op::Message, rr::{Name, RData, Record, rdata::CNAME}};
        let mut request = Message::from_vec(query).map_err(io::Error::other)?;
        let question = request.queries.first_mut().ok_or(invalid("missing DNS question"))?;
        let name = Name::from_ascii(alias).map_err(io::Error::other)?;
        let original = std::mem::replace(&mut question.name, name.clone());
        let redirected = request.to_vec().map_err(io::Error::other)?;
        let mut upstream = Box::pin(lookup_answer(cfg, owner, &redirected, net)).await?;
        let mut response = Message::from_vec(&upstream.wire).map_err(io::Error::other)?;
        response.queries.first_mut().ok_or(invalid("alias reply missing DNS question"))?.name = original.clone();
        response.metadata.authentic_data = false;
        response.answers.insert(0, Record::from_rdata(original, 60, RData::CNAME(CNAME(name))));
        upstream.wire = response.to_vec().map_err(io::Error::other)?;
        upstream.source = format!("hosts 别名 · {}", upstream.source);
        return Ok(upstream);
    }
    // fake-ip（同 iOS / mihomo）：不在 fake-ip-filter 里的域名，A 直接给池里的假地址、TTL 1，不问上游——上游被墙、
    // 经代理查而节点挂了时照样能连，域名交给出站在远端解析；AAAA / HTTPS / SVCB 一律空应答（不看 dns.ipv6），
    // 免得真实 v6 或 ipv4hint / ipv6hint 绕过 fake-ip
    if crate::fake_ip::wants(&host) {
        if kind == 1 {
            if let Some(fake) = crate::fake_ip::allocate(&host) {
                let mut reply = header_reply(query, end, 0);
                reply[7] = 1;
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
                reply.extend_from_slice(&fake.octets());
                return local(reply, "fake-ip");
            }
        } else if kind == 28 && cfg.dns_ipv6 {
            let mut reply = header_reply(query, end, 0);
            if let Some(ip) = crate::fake_ip::allocate6(&host) {
                reply[7] = 1;
                reply.extend_from_slice(&[192, 12, 0, 28, 0, 1, 0, 0, 0, 1, 0, 16]);
                reply.extend(ip.octets());
                return local(reply, "IPv6 fake-ip");
            }
            return local(reply, "本地 DNS");
        } else if matches!(kind, 28 | 64 | 65) {
            return local(header_reply(query, end, 0), "本地 DNS");
        }
    }
    // dns.ipv6 关着：AAAA 与 HTTPS / SVCB 都回空（HTTPS / SVCB 的 ipv6hint 会把真实 v6 交给 App）
    if matches!(kind, 28 | 64 | 65) && !cfg.dns_ipv6 {
        return local(header_reply(query, end, 0), "本地 DNS");
    }
    let policy = &cfg.dns_policy;
    let matched = policy.names.select(&policy.sets, &host);
    let configured = matched.unwrap_or(&cfg.dns_servers.nameserver);
    let mut servers = expand(configured);
    if servers.is_empty() && configured.is_empty() {
        servers.extend(SERVERS.read().unwrap().effective().iter().map(ToString::to_string));
    }
    let mut epoch = NETWORK_EPOCH.subscribe();
    let generation = *epoch.borrow();
    let cacheable = kind!=0 && kind<249 && query.len()<=512;
    if cacheable {
        match (cfg.dns_cache.get(&servers,query), owner) {
            (Some(Hit::Fresh(mut wire,source)), _) => {
                answers(&mut wire,query,&host,end)?;
                return local(wire,&format!("缓存 · {source}"));
            }
            (Some(Hit::Stale(mut wire,source,due)), Some(owner)) => {
                if due {
                    refresh(owner.clone(), query.to_vec(), net.clone());
                }
                answers(&mut wire,query,&host,end)?;
                return local(wire,&format!("缓存（已过期，后台刷新）· {source}"));
            }
            _ => {}
        }
    }
    let key = query[2..].to_vec();
    let flight = {
        let mut flights = cfg.dns_cache.flights.lock().unwrap();
        if flights.len() >= 256 {
            flights.retain(|_, f| f.strong_count() != 0);
        }
        if let Some(active) = flights.get(&key).and_then(std::sync::Weak::upgrade) {
            active
        } else {
            let active = std::sync::Arc::new(tokio::sync::OnceCell::new());
            if flights.len() < 256 {
                flights.insert(key, std::sync::Arc::downgrade(&active));
            }
            active
        }
    };
    let fetch = || async {
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);
        let Ok(_slot) = SLOTS.try_acquire() else {
            return local(header_reply(query, end, 2), "DNS 并发已满");
        };
        let (fallback, forced) = if matched.is_some() || !matches!(kind, 1 | 28) {
            (Vec::new(), false)
        } else {
            main_fallback(cfg, &host)
        };
        let result = fallback_race(cfg, &servers, &fallback, forced, query, end, net).await;
        if let Some(answer) = result {
            if cacheable {
                let current = NETWORK_EPOCH.borrow();
                if *current == generation {
                    cfg.dns_cache
                        .put(&servers, query, &answer.wire, end, &answer.source);
                }
            }
            return Ok(answer);
        }
        system_answer(configured, query, end, kind, &host, net).await
    };
    let result = tokio::select! {
        biased;
        _ = epoch.changed() => return Err(io::ErrorKind::Interrupted.into()),
        result = flight.get_or_try_init(fetch) => result?,
    };
    let mut answer = result.clone();
    answer.wire[..2].copy_from_slice(&query[..2]);
    answers(&mut answer.wire, query, &host, end)?;
    Ok(answer)
}

/// fallback 那组上游，以及这个域名是不是只问 fallback（fallback-filter 的 domain / geosite 命中）；没写 fallback 时是空的。
/// 调用处自己判断该不该套（只管 A / AAAA、nameserver-policy 命中的不套）
fn main_fallback(cfg: &Config, host: &str) -> (Vec<String>, bool) {
    let policy = &cfg.dns_policy;
    let fallback = expand(&policy.fallback);
    let forced = !fallback.is_empty()
        && policy
            .domains
            .iter()
            .any(|d| crate::fake_ip::matches(host, d, &policy.sets));
    (fallback, forced)
}

/// 主解析器问上游的那一轮（mihomo 的 fallback 语义）：`fallback` 为空只问 `servers`；`forced` 只问 fallback；否则两边都问
/// （fallback-lazy-query 时先只问 servers），servers 的应答出错、没有地址、或有地址落在 fallback-filter 里时用 fallback 的
async fn fallback_race(
    cfg: &Config,
    servers: &[String],
    fallback: &[String],
    forced: bool,
    query: &[u8],
    end: usize,
    net: &impl Network,
) -> Option<Answer> {
    let policy = &cfg.dns_policy;
    let primary = race(cfg, servers, query, end, net);
    if fallback.is_empty() {
        return primary.await;
    }
    let backup = race(cfg, fallback, query, end, net);
    if forced {
        return backup.await;
    }
    tokio::pin!(primary, backup);
    // A fast backup must never outrank a valid primary. Dropping the losing
    // future also cancels its socket while a network change is in flight.
    let (main, early_backup) = if policy.lazy {
        (primary.await, None)
    } else {
        tokio::select! {
            biased;
            main = &mut primary => (main, None),
            other = &mut backup => (primary.await, Some(other)),
        }
    };
    let acceptable = main.as_ref().is_some_and(|a| {
        let mut ips = answer_ips(&a.wire, end).peekable();
        a.wire[3] & 15 == 0
            && ips.peek().is_some()
            && ips.all(|ip| !policy.rejects_address(ip))
    });
    if acceptable {
        main
    } else if let Some(other) = early_backup {
        other
    } else {
        backup.await
    }
}

fn answer_ips(wire: &[u8], pos: usize) -> impl Iterator<Item = IpAddr> + '_ {
    answer_records(wire, pos).map(|(ip, _)| ip)
}

fn answer_records(wire: &[u8], mut pos: usize) -> impl Iterator<Item = (IpAddr, u32)> + '_ {
    (0..u16::from_be_bytes([wire[6], wire[7]])).filter_map(move |_| {
        let i = skip_name(wire, pos)?;
        let head = wire.get(i..i + 10)?;
        let size = usize::from(u16::from_be_bytes([head[8], head[9]]));
        pos = i + 10 + size;
        let data = wire.get(i + 10..pos)?;
        let ip = match (&head[..4], size) {
            ([0, 1, 0, 1], 4) => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?))),
            ([0, 28, 0, 1], 16) => Some(IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(data).ok()?,
            ))),
            _ => None,
        }?;
        Some((ip, u32::from_be_bytes(head[4..8].try_into().ok()?)))
    })
}
async fn race(
    cfg: &Config,
    servers: &[String],
    query: &[u8],
    end: usize,
    net: &impl Network,
) -> Option<Answer> {
    use futures_util::stream::{self, StreamExt};
    let attempts = stream::iter(servers.to_vec())
        .map(|server| async move {
            let tagged;
            let explicit = if cfg.dns_policy.respect_rules
                && split_outbound(&server).1.is_none()
            {
                tagged = format!("{server}{}RULES", if server.contains('#') {"&"} else {"#"});
                &tagged
            } else {
                &server
            };
            let (address, via) = split_outbound(explicit);
            let endpoint = if address.contains("://") {
                address.to_owned()
            } else {
                format!("udp://{address}")
            };
            let mut source = url::Url::parse(&endpoint)
                .ok()
                .and_then(|u| {
                    Some(format!(
                        "{}://{}{}",
                        u.scheme(),
                        u.host_str()?,
                        u.port().map(|p| format!(":{p}")).unwrap_or_default()
                    ))
                })
                .unwrap_or_else(|| "DNS 上游".into());
            if let Some(via) = via {
                source.push_str(&format!(" 经 {via}"));
            }
            let trace = std::sync::OnceLock::new();
            let wire = match tokio::time::timeout(
                Duration::from_secs(4),
                exchange(
                    explicit,
                    query,
                    net,
                    cfg,
                    Some(&trace),
                ),
            )
            .await
            {
                Ok(Ok(wire))
                    if wire.len() >= end
                        && wire[..2] == query[..2]
                        && wire[2] & 128 != 0
                        && wire[4..6] == [0, 1]
                        && wire[12..end] == query[12..end] =>
                {
                    wire
                }
                failure => {
                    let why = match failure {
                        Err(_) => "上游超时".to_owned(),
                        Ok(Err(e)) => format!("连接失败 · {}", e.kind()),
                        _ => "应答格式或事务 ID 无效".to_owned(),
                    };
                    source.push_str(&format!(" · {why}"));
                    header_reply(query, end, 2)
                }
            };
            if let Some(egress) = trace.get() {
                source.push_str(&format!(" · {egress}"));
            }
            Some(Answer { wire, source })
        })
        .buffer_unordered(8);
    tokio::pin!(attempts);
    let mut failure = None;
    while let Some(answer) = attempts.next().await {
        if let Some(a) = answer {
            if matches!(a.wire[3] & 15, 0 | 3) {
                return Some(a);
            }
            failure = Some(a);
        }
    }
    failure
}
pub(crate) async fn direct6(
    cfg: &Config,
    host: &str,
    net: &impl Network,
) -> io::Result<std::net::Ipv6Addr> {
    let host = cfg.hosts.alias(host).unwrap_or(host);
    let query = build_query(host, 28).ok_or(invalid("invalid IPv6 query"))?;
    let configured = direct_servers(cfg, host);
    let mut servers = expand(configured);
    if servers.is_empty() && configured.is_empty() {
        servers = SERVERS
            .read()
            .unwrap()
            .effective()
            .iter()
            .map(ToString::to_string)
            .collect();
    }
    let (_, end, _) = crate::mesh_dns::question(&query).ok_or(invalid("invalid IPv6 query"))?;
    let wire = if let Some(answer) = cfg.hosts.answer(&query, host, end, 28) {
        answer
    } else if let Some(answer) = match direct_backup(cfg, host) {
        Some((fallback, forced)) => fallback_race(cfg, &servers, &fallback, forced, &query, end, net).await,
        None => race(cfg, &servers, &query, end, net).await,
    } {
        answer.wire
    } else {
        system_answer(configured, &query, end, 28, host, net)
            .await?
            .wire
    };
    let ip = answer_ips(&wire, end)
        .find_map(|ip| {
            if let IpAddr::V6(v) = ip {
                Some(v)
            } else {
                None
            }
        })
        .ok_or(invalid("destination has no IPv6 address"))?;
    Ok(ip)
}
async fn system_answer(
    configured: &[String],
    query: &[u8],
    end: usize,
    kind: u16,
    host: &str,
    net: &impl Network,
) -> io::Result<Answer> {
    let mut out = query[..end].to_vec();
    out[2] = 0x80 | (query[2] & 1);
    out[3] = 0x82;
    out[6..12].fill(0);
    if configured.iter().all(|s| is_system(s))
        && matches!(kind, 1 | 28)
    {
        if kind==28 {
            if let Ok(Ok(ips))=tokio::time::timeout(Duration::from_secs(4),net.resolve6(&host)).await {
                out[3]=0x80;
                for ip in ips.into_iter().take(8) {
                    remember(ip,&host,30);out[7]+=1;
                    out.extend_from_slice(&[0xc0,12,0,28,0,1,0,0,0,30,0,16]);out.extend(ip.octets());
                }
            }
        } else if let Ok(Ok(ips)) = tokio::time::timeout(Duration::from_secs(4), net.resolve(&host)).await
        {
            out[3] = 0x80;
            if kind == 1 {
                for ip in ips.into_iter().take(8) {
                    remember(ip, &host, 30);
                    out[7] += 1;
                    out.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                    out.extend_from_slice(
                        &ip.octets(),
                    );
                }
            }
        }
    }
    Ok(Answer {
        wire: out,
        source: if configured.is_empty() || configured.iter().all(|s| is_system(s)) {
            "系统 DNS"
        } else {
            "上游无有效应答"
        }
        .to_owned(),
    })
}
pub async fn tcp(
    mut client: crate::observe::Metered,
    cfg: &Arc<Config>,
    net: &impl Network,
) -> io::Result<()> {
    loop {
        let n = match client.read_u16().await {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut q = vec![0; n as usize];
        client.read_exact(&mut q).await?;
        let start = Instant::now();
        let id=crate::dns_trace::start("应用 TCP");
        let answer = lookup_answer(cfg, Some(cfg), &q, net).await?;
        if let Some((host,end,_))=crate::mesh_dns::question(&q) {
            crate::dns_trace::record(&id,&host,answer_records(&answer.wire,end));
        }
        client.note(
            "DNS",
            format!(
                "{} · RCODE {} · {} ms",
                answer.source,
                answer.wire[3] & 15,
                start.elapsed().as_millis()
            ),
        );
        let reply = answer.wire;
        client.write_u16(reply.len() as u16).await?;
        client.write_all(&reply).await?;
    }
}

#[cfg(test)]
mod outbound_tests {
    use super::{outbound_target, split_outbound};
    use crate::config::{Config, Target};

    #[test]
    fn nameserver_outbound_suffix() {
        assert_eq!(
            split_outbound("https://8.8.8.8/dns-query"),
            ("https://8.8.8.8/dns-query", None)
        );
        assert_eq!(
            split_outbound("https://8.8.8.8/dns-query#🚀 手动选择"),
            ("https://8.8.8.8/dns-query", Some("🚀 手动选择"))
        );
        assert_eq!(split_outbound("1.1.1.1#PROXY"), ("1.1.1.1", Some("PROXY")));
        assert_eq!(
            split_outbound("tls://dns.google#RULES&ecs=1.2.3.0/24"),
            ("tls://dns.google", Some("RULES"))
        );
        assert_eq!(
            split_outbound("https://dns.google/dns-query#h3=true&节点A"),
            ("https://dns.google/dns-query", Some("节点A"))
        );
        assert_eq!(
            split_outbound("https://dns.google/dns-query#h3=true"),
            ("https://dns.google/dns-query", None)
        );
        assert_eq!(split_outbound("8.8.8.8#"), ("8.8.8.8", None));
    }

    fn config(groups: serde_json::Value) -> Config {
        let raw = serde_json::json!({
            "proxies":[
                {"name":"节点A","type":"socks5","server":"127.0.0.1","port":1080},
                {"name":"节点B","type":"socks5","server":"127.0.0.1","port":1081}
            ],
            "proxy-groups": groups,
            "rules":["DOMAIN-SUFFIX,cn,DIRECT","MATCH,🚀 手动选择"]
        });
        Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap()
    }

    fn node(cfg: &Config, target: Option<Target>) -> Option<&str> {
        match target {
            Some(Target::Proxy(i)) => Some(cfg.proxies[i].name.as_str()),
            _ => None,
        }
    }

    #[test]
    fn nameserver_rules_match_ipv6_and_udp() {
        let cfg = Config::parse(b"ipv6: true\nrules: ['IP-CIDR6,2001:db8::/32,REJECT,no-resolve', 'NETWORK,udp,REJECT', 'MATCH,DIRECT']\n").unwrap();
        assert!(outbound_target(&cfg, "RULES", "2001:db8::53", 53, false).is_err());
        assert!(outbound_target(&cfg, "RULES", "1.1.1.1", 53, true).is_err());
        assert!(outbound_target(&cfg, "RULES", "1.1.1.1", 53, false)
            .unwrap()
            .is_none());
    }

    #[test]
    fn nameserver_outbound_resolves_groups_nodes_and_proxy() {
        let cfg = config(serde_json::json!([
            {"name":"🚀 手动选择","type":"select","proxies":["节点B","节点A"]},
            {"name":"直连组","type":"select","proxies":["DIRECT"]}
        ]));
        let t = |name| outbound_target(&cfg, name, "8.8.8.8", 53, true);
        assert_eq!(node(&cfg, t("🚀 手动选择").unwrap()), Some("节点B"));
        assert_eq!(node(&cfg, t("节点A").unwrap()), Some("节点A"));
        // 没有叫 PROXY 的组：回落主代理组
        assert_eq!(node(&cfg, t("PROXY").unwrap()), Some("节点B"));
        assert_eq!(node(&cfg, t("proxy").unwrap()), Some("节点B"));
        assert!(t("直连组").unwrap().is_none());
        assert!(t("RULES").unwrap().is_some());
        assert!(t("不存在").is_err());

        // 真有叫 PROXY 的组时用它
        let named = config(serde_json::json!([
            {"name":"🚀 手动选择","type":"select","proxies":["节点B"]},
            {"name":"PROXY","type":"select","proxies":["节点A"]}
        ]));
        assert_eq!(
            node(
                &named,
                outbound_target(&named, "PROXY", "8.8.8.8", 53, true).unwrap()
            ),
            Some("节点A")
        );
    }
}

/// 各处「节点服务器域名怎么解析」的测试共用的夹具：三种配置（命中节点策略 / 只写了 proxy-server-nameserver / 两样都没写）
/// 各配一组本机假上游与一个「系统解析」替身，该用的那个回调用方给的地址，其余回文档保留地址，事后核对谁被问过
#[cfg(test)]
pub(crate) mod node_fixture {
    use super::*;
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) const HOST: &str = "node.airport.example";
    const WRONG4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 66);
    const WRONG6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x66);

    /// 「系统解析」的替身：记下被问过什么，回给定的地址
    #[derive(Clone, Default)]
    pub(crate) struct System {
        asked: Arc<std::sync::Mutex<Vec<String>>>,
        v4: Vec<Ipv4Addr>,
        v6: Vec<Ipv6Addr>,
    }
    impl Network for System {
        fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
            Ok(())
        }
        async fn resolve(&self, host: &str) -> io::Result<Vec<Ipv4Addr>> {
            self.asked.lock().unwrap().push(format!("A {host}"));
            Ok(self.v4.clone())
        }
        async fn resolve6(&self, host: &str) -> io::Result<Vec<Ipv6Addr>> {
            self.asked.lock().unwrap().push(format!("AAAA {host}"));
            Ok(self.v6.clone())
        }
    }

    /// 只回固定 A / AAAA（没给就回空应答）的本机 UDP DNS，按查询类型计数
    struct Upstream {
        addr: std::net::SocketAddr,
        asked: [Arc<AtomicUsize>; 2],
    }
    async fn upstream(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> Upstream {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let asked = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        let counts = asked.clone();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let Some((_, end, kind)) = crate::mesh_dns::question(&buf[..n]) else { continue };
                let data = match kind {
                    1 => {
                        counts[0].fetch_add(1, Ordering::Relaxed);
                        v4.map(|ip| ip.octets().to_vec())
                    }
                    28 => {
                        counts[1].fetch_add(1, Ordering::Relaxed);
                        v6.map(|ip| ip.octets().to_vec())
                    }
                    _ => None,
                };
                let mut reply = header_reply(&buf[..n], end, 0);
                if let Some(data) = data {
                    reply[7] = 1;
                    reply.extend([0xc0, 12]);
                    reply.extend(kind.to_be_bytes());
                    reply.extend([0, 1, 0, 0, 0, 60]);
                    reply.extend((data.len() as u16).to_be_bytes());
                    reply.extend(data);
                }
                let _ = udp.send_to(&reply, from).await;
            }
        });
        Upstream { addr, asked }
    }

    pub(crate) struct Scenario {
        pub label: &'static str,
        /// 配置里的 dns 段（Null = 整段不写）
        pub dns: serde_json::Value,
        pub net: System,
        right: Option<Upstream>,
        wrong: Vec<Upstream>,
    }
    impl Scenario {
        /// 带上给定节点的完整配置
        pub(crate) fn config(&self, proxies: serde_json::Value) -> Arc<Config> {
            let mut raw = serde_json::json!({"proxies": proxies, "rules": ["MATCH,DIRECT"]});
            if !self.dns.is_null() {
                raw["dns"] = self.dns.clone();
            }
            Arc::new(Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap())
        }
        /// 核对这一种记录（A 或 AAAA）是谁答的：该问的上游问过，别的上游一个没问；
        /// 两样都没写时问的是系统解析，否则系统解析没被碰过
        pub(crate) fn check(&self, v6: bool) {
            let kind = usize::from(v6);
            let system = format!("{} {HOST}", if v6 { "AAAA" } else { "A" });
            let asked_system = self.net.asked.lock().unwrap().contains(&system);
            match &self.right {
                Some(right) => {
                    assert!(right.asked[kind].load(Ordering::Relaxed) >= 1, "{}：该用的上游没被问", self.label);
                    assert!(!asked_system, "{}：不该用系统解析", self.label);
                }
                None => assert!(asked_system, "{}：该用系统解析", self.label),
            }
            for wrong in &self.wrong {
                assert_eq!(wrong.asked[kind].load(Ordering::Relaxed), 0, "{}：问了不该问的上游", self.label);
            }
        }
    }

    /// 四种配置。`v4` / `v6` 是「该用的那个解析器」回的地址（None = 这一种记录回空），别的解析器在同一种记录上回文档保留地址
    pub(crate) async fn scenarios(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> Vec<Scenario> {
        let (wrong4, wrong6) = (v4.map(|_| WRONG4), v6.map(|_| WRONG6));
        let good_system = System { v4: v4.into_iter().collect(), v6: v6.into_iter().collect(), ..System::default() };
        let wrong_system = || System { v4: wrong4.into_iter().collect(), v6: wrong6.into_iter().collect(), ..System::default() };
        let url = |u: &Upstream| format!("udp://{}", u.addr);

        let (right, a, b) = (upstream(v4, v6).await, upstream(wrong4, wrong6).await, upstream(wrong4, wrong6).await);
        let policy = Scenario {
            label: "命中节点策略",
            dns: serde_json::json!({"nameserver":[url(&a)], "proxy-server-nameserver":[url(&b)],
                "proxy-server-nameserver-policy":{"+.airport.example": url(&right)}}),
            net: wrong_system(),
            right: Some(right),
            wrong: vec![a, b],
        };
        let (right, a, b) = (upstream(v4, v6).await, upstream(wrong4, wrong6).await, upstream(wrong4, wrong6).await);
        let proxy_server = Scenario {
            label: "只写了 proxy-server-nameserver",
            dns: serde_json::json!({"nameserver":[url(&a)], "proxy-server-nameserver":[url(&right)],
                "proxy-server-nameserver-policy":{"+.other.example": url(&b)}}),
            net: wrong_system(),
            right: Some(right),
            wrong: vec![a, b],
        };
        // 两样都没写：别的键写得再全（nameserver / direct-nameserver / default-nameserver / nameserver-policy），这几处也照旧用系统解析
        let a = upstream(wrong4, wrong6).await;
        let neither = Scenario {
            label: "策略与 proxy-server-nameserver 都没写",
            dns: serde_json::json!({"nameserver":[url(&a)], "direct-nameserver":[url(&a)], "default-nameserver":[url(&a)],
                "nameserver-policy":{"+.airport.example": url(&a)}}),
            net: good_system.clone(),
            right: None,
            wrong: vec![a],
        };
        let bare = Scenario { label: "没写 dns 段", dns: serde_json::Value::Null, net: good_system, right: None, wrong: vec![] };
        vec![policy, proxy_server, neither, bare]
    }
}

#[cfg(test)]
mod parity_tests {
    use super::*;
    use crate::config::Target;

    /// 不该被用到的系统解析：一用就失败
    #[derive(Clone, Copy)]
    pub(super) struct NoNet;
    impl Network for NoNet {
        fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
            Ok(())
        }
        async fn resolve(&self, _host: &str) -> io::Result<Vec<Ipv4Addr>> {
            Err(invalid("system resolver must not be used"))
        }
    }

    pub(super) fn query(host: &str, kind: u16) -> Vec<u8> {
        build_query(host, kind).unwrap()
    }
    fn rcode(reply: &[u8]) -> u8 {
        reply[3] & 15
    }
    fn answers_count(reply: &[u8]) -> u16 {
        u16::from_be_bytes([reply[6], reply[7]])
    }

    #[tokio::test]
    async fn detailed_log_respects_the_threshold_for_dns_and_connections() {
        use crate::observe;
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let host = "diagnostic-log.example";
        let cfg = Config::parse(b"hosts: {diagnostic-log.example: 127.0.0.1}\nrules: ['MATCH,DIRECT']").unwrap();
        let flow = crate::nat::Flow {
            src: "127.0.0.1:43210".parse().unwrap(),
            dst: "127.0.0.1:443".parse().unwrap(),
        };
        observe::logging(true);
        for (level, route, dns) in [("warning", false, false), ("info", true, false), ("debug", true, true)] {
            observe::set_log_level(level);
            drop(observe::Traffic::new(flow, &cfg, Target::Direct, "Tun", host, "tcp"));
            lookup(&cfg, &query(host, 1), &NoNet).await.unwrap();
            let events = observe::events();
            let messages: Vec<_> = events.as_array().unwrap().iter()
                .filter(|e| e["data"]["type"] == "log")
                .filter_map(|e| e["data"]["data"]["Payload"].as_str())
                .collect();
            assert_eq!(messages.iter().any(|m| m.contains("diagnostic-log.example:443 match default using DIRECT")), route);
            assert_eq!(messages.iter().any(|m| m.contains("[DNS] diagnostic-log.example A · hosts · RCODE 0")), dns);
        }
        observe::set_log_level("silent");
        assert!(!observe::log_enabled("error"));
        observe::set_log_level("warning");
        observe::logging(false);
    }

    #[tokio::test]
    async fn shared_queries_keep_ids_and_cache_until_network_change() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let cfg = Config::parse(
            format!("dns: {{nameserver: ['udp://{addr}']}}\nrules: ['MATCH,DIRECT']").as_bytes(),
        )
        .unwrap();
        let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = requests.clone();
        tokio::spawn(async move {
            let mut buf = [0; 1024];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(20)).await;
                let mut reply = header_reply(&buf, n, 0);
                reply[7] = 1;
                reply.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 5]);
                socket.send_to(&reply, peer).await.unwrap();
            }
        });
        let run = |id: u16| {
            let cfg = &cfg;
            let mut q = query("dedup.test", 1);
            q[..2].copy_from_slice(&id.to_be_bytes());
            async move {
                let a = lookup(cfg, &q, &NoNet).await.unwrap();
                assert_eq!(a[..2], q[..2]);
                assert_eq!(&a[a.len() - 4..], &[192, 0, 2, 5]);
            }
        };
        futures_util::future::join_all((1..=16).map(run)).await;
        run(17).await;
        assert_eq!(requests.load(std::sync::atomic::Ordering::Relaxed), 1);
        network_changed(&cfg);
        run(18).await;
        assert_eq!(requests.load(std::sync::atomic::Ordering::Relaxed), 2);
    }
    #[tokio::test]
    async fn rejected_primary_address_uses_fallback_but_policy_takes_precedence() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
        let primary = fake_dns("192.0.2.10".parse().unwrap()).await;
        let fallback = fake_dns("198.51.100.10".parse().unwrap()).await;
        let profile = serde_json::json!({"dns":{"nameserver":[primary],"fallback":[fallback],"fallback-filter":{"ipcidr":["192.0.2.0/24"],"geoip":false},"nameserver-policy":{"policy.test":primary}},"rules":["MATCH,DIRECT"]});
        let cfg = Config::parse(&serde_json::to_vec(&profile).unwrap()).unwrap();
        for (host, last) in [
            ("default.test", [198, 51, 100, 10]),
            ("policy.test", [192, 0, 2, 10]),
        ] {
            let a = lookup(&cfg, &query(host, 1), &NoNet).await.unwrap();
            assert_eq!(&a[a.len() - 4..], &last);
        }
    }
    /// 隧道入口的查询：缓存过期后立刻回旧值（TTL 1），后台刷新完成后缓存恢复新鲜
    #[tokio::test]
    async fn expired_cache_answers_stale_at_once_and_refreshes_in_background() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
        let primary = fake_dns("192.0.2.10".parse().unwrap()).await;
        let profile = serde_json::json!({"dns":{"nameserver":[primary]},"rules":["MATCH,DIRECT"]});
        let cfg = Arc::new(Config::parse(&serde_json::to_vec(&profile).unwrap()).unwrap());
        let (src, dst) = ("10.0.0.1:5000".parse().unwrap(), "10.0.0.2:53".parse().unwrap());
        let q = query("stale.test", 1);
        let ask = || tun_datagram(src, dst, &cfg, &q, &NoNet);
        let first = ask().await.unwrap();
        assert_eq!(&first[first.len() - 4..], &[192, 0, 2, 10]);
        let stored = |cfg: &Config| cfg.dns_cache.entries.lock().unwrap().values().next().map(|e| (e.stored, e.life));
        let (_, life) = stored(&cfg).expect("answer cached");
        // 把这条缓存拨到「过期 5 秒」
        cfg.dns_cache.entries.lock().unwrap().values_mut().next().unwrap().stored = Instant::now() - life - Duration::from_secs(5);
        let stale = ask().await.unwrap();
        assert_eq!(&stale[stale.len() - 4..], &[192, 0, 2, 10]);
        let end = crate::mesh_dns::question(&q).unwrap().1;
        assert_eq!(u32::from_be_bytes(stale[end + 6..end + 10].try_into().unwrap()), 1);
        // 后台刷新写回后，缓存条目是新的
        let mut refreshed = false;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if stored(&cfg).is_some_and(|(at, _)| at.elapsed() < Duration::from_secs(2)) {
                refreshed = true;
                break;
            }
        }
        assert!(refreshed, "background refresh did not replace the stale entry");
        // 没有共享引用的一次性查询（内核自己用的）过期按未命中处理，同步拿新值
        cfg.dns_cache.entries.lock().unwrap().values_mut().next().unwrap().stored = Instant::now() - life - Duration::from_secs(5);
        let fresh = lookup(&cfg, &q, &NoNet).await.unwrap();
        assert!(u32::from_be_bytes(fresh[end + 6..end + 10].try_into().unwrap()) > 1);
    }
    /// rcode:// 上游不发查询，直接回指定的应答码；策略没点名的域名照常问上游
    #[tokio::test]
    async fn rcode_upstream_answers_locally_with_the_given_code() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
        let primary = fake_dns("192.0.2.10".parse().unwrap()).await;
        let profile = serde_json::json!({"dns":{"nameserver":[primary],
            "nameserver-policy":{"blocked.test":"rcode://name_error","refused.test":["rcode://refused"],"empty.test":"rcode://success"}},
            "rules":["MATCH,DIRECT"]});
        let cfg = Config::parse(&serde_json::to_vec(&profile).unwrap()).unwrap();
        for (host, code) in [("blocked.test", 3), ("refused.test", 5), ("empty.test", 0)] {
            let reply = lookup(&cfg, &query(host, 1), &NoNet).await.unwrap();
            assert_eq!(rcode(&reply), code, "{host}");
            // 应答位已置，没有答案记录
            assert!(reply[2] & 0x80 != 0 && reply[6..8] == [0, 0], "{host}");
        }
        let normal = lookup(&cfg, &query("normal.test", 1), &NoNet).await.unwrap();
        assert_eq!(&normal[normal.len() - 4..], &[192, 0, 2, 10]);
    }
    #[tokio::test]
    async fn fake6_datagram_keeps_first_payload_and_replies_as_virtual_address() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let settings =
            serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range6":"fd23:4567::/64"});
        crate::fake_ip::configure(&settings).unwrap();
        let cfg = std::sync::Arc::new(
            Config::parse(br#"{"ipv6":true,"hosts":{"end.test":"::1"},"rules":["MATCH,DIRECT"]}"#)
                .unwrap(),
        );
        let answer = lookup(&cfg, &query("without-upstream.test", 28), &NoNet)
            .await
            .unwrap();
        let end = crate::mesh_dns::question(&query("without-upstream.test", 28))
            .unwrap()
            .1;
        assert!(answer_ips(&answer,end).any(|ip|matches!(ip,IpAddr::V6(v) if crate::fake_ip::resolve6(v).unwrap().unwrap().0=="without-upstream.test")));
        let fake = crate::fake_ip::allocate6("end.test").unwrap();
        let peer = UdpSocket::bind("[::1]:0").await.unwrap();
        let dst = std::net::SocketAddrV6::new(fake, peer.local_addr().unwrap().port(), 0, 0);
        let (mut hub, mut returned) = crate::udp::Hub::new(1500);
        hub.send_v6(
            "[fd00::20]:2041".parse().unwrap(),
            dst,
            b"first",
            &cfg,
            std::sync::Arc::new(NoNet),
            1500,
        );
        let mut buf = [0; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"first");
        peer.send_to(b"reply", from).await.unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(2), returned.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&packet[8..24], &fake.octets());
        assert_eq!(&packet[48..], b"reply");
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    }
    /// 本机起一个只回固定 A 记录的 UDP DNS
    async fn fake_dns(ip: Ipv4Addr) -> SocketAddrV4 {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = match sock.local_addr().unwrap() {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[7] = 1;
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
                reply.extend_from_slice(&ip.octets());
                let _ = sock.send_to(&reply, peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn fake_ip_answers_without_upstream_and_blanks_v6_records() {
        let _g = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::fake_ip::configure(
            &serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16"}),
        )
        .unwrap();
        // 上游写的是连不上的地址；fake-ip 照样立刻应答
        let cfg = Config::parse(b"dns: {enhanced-mode: fake-ip, nameserver: ['udp://127.0.0.1:9']}\nrules: ['MATCH,DIRECT']\n").unwrap();
        let q = query("www.example.com", 1);
        let reply = lookup(&cfg, &q, &NoNet).await.unwrap();
        assert_eq!(rcode(&reply), 0);
        assert_eq!(answers_count(&reply), 1);
        let ips = parse_ipv4(&reply, &q);
        assert_eq!(ips[0].1, 1, "fake-ip 的 TTL 给 1");
        assert!(ips[0].0.octets()[..2] == [198, 18]);
        for kind in [28u16, 64, 65] {
            let r = lookup(&cfg, &query("www.example.com", kind), &NoNet)
                .await
                .unwrap();
            assert_eq!(
                (rcode(&r), answers_count(&r)),
                (0, 0),
                "type {kind} 应为空应答"
            );
        }
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    }

    #[tokio::test]
    async fn ipv6_off_blanks_https_and_svcb_too() {
        let _g = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
        let cfg = Config::parse(
            b"ipv6: false\ndns: {nameserver: ['udp://127.0.0.1:9']}\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        for kind in [28u16, 64, 65] {
            let r = lookup(&cfg, &query("www.example.com", kind), &NoNet)
                .await
                .unwrap();
            assert_eq!((rcode(&r), answers_count(&r)), (0, 0));
        }
    }

    #[tokio::test]
    async fn malformed_query_gets_formerr() {
        let cfg = Config::parse(b"rules: ['MATCH,DIRECT']\n").unwrap();
        let mut q = query("www.example.com", 1);
        q[5] = 2; // 两个问题
        let r = lookup(&cfg, &q, &NoNet).await.unwrap();
        assert_eq!(rcode(&r), 1);
        assert_eq!(r[..2], q[..2]);
        assert!(r[2] & 0x80 != 0);
    }

    #[test]
    fn oversized_udp_reply_is_truncated_with_tc() {
        let q = query("big.example", 1);
        let mut reply = q.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply.resize(3000, 0);
        let fitted = fit_udp(reply.clone(), &q, 1472);
        assert!(fitted.len() <= 1472);
        assert!(fitted[2] & 0x02 != 0, "要带 TC");
        assert_eq!(fitted[12..], q[12..], "只留问题段");
        assert_eq!(fit_udp(reply[..100].to_vec(), &q, 1472).len(), 100);
    }

    #[test]
    fn ip_name_mapping_is_a_ring_without_ttl_expiry() {
        let _g = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear();
        let first = Ipv4Addr::new(10, 200, 0, 1);
        remember(first, "first.example", 0);
        assert_eq!(remembered(first.into()).as_deref(), Some("first.example"));
        for i in 0..NAMES_CAPACITY as u32 {
            remember(Ipv4Addr::from(0x0b00_0000 + i), "filler.example", 1);
        }
        assert_eq!(remembered(first.into()), None, "最旧的被覆盖");
        assert_eq!(
            remembered(Ipv4Addr::from(0x0b00_0000 + NAMES_CAPACITY as u32 - 1).into()).as_deref(),
            Some("filler.example")
        );
        clear();
    }

    #[test]
    fn unsupported_upstreams_are_skipped() {
        assert!(supported("quic://dns.adguard.com"));
        assert!(supported("dhcp://en0") && supported("system://"));
        assert!(supported("rcode://name_error") && supported("rcode://success"));
        assert!(!supported("rcode://bogus"));
        assert!(supported("https://8.8.8.8/dns-query#PROXY"));
        assert!(supported("223.5.5.5"));
        assert!(supported("system"));
        let list = vec![
            "unhandled://dns.adguard.com".to_owned(),
            "tls://1.1.1.1".to_owned(),
        ];
        assert_eq!(expand(&list), vec!["tls://1.1.1.1".to_owned()]);
        // dhcp:// 与 system 展开成同一份系统 DNS
        assert_eq!(expand(&["dhcp://en0".to_owned()]), expand(&["system".to_owned()]));
    }

    #[tokio::test]
    async fn domain_upstream_is_bootstrapped_with_default_nameserver() {
        let dns = fake_dns(Ipv4Addr::new(10, 9, 8, 7)).await;
        clear_bootstrap();
        let ip = bootstrap("dns.bootstrap.test", &[dns.to_string()], &NoNet, false)
            .await
            .unwrap();
        assert_eq!(ip, [IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7))]);
        assert_eq!(
            bootstrap("dns.bootstrap.test", &[dns.to_string()], &NoNet, false)
                .await
                .unwrap(),
            ip
        );
        assert!(bootstrap("dns.bootstrap.test", &[], &NoNet, false).await.is_err());
        clear_bootstrap();
    }

    #[tokio::test]
    async fn direct_and_proxy_server_names_use_their_own_nameservers() {
        let direct = fake_dns(Ipv4Addr::new(10, 0, 0, 1)).await;
        let proxy_server = fake_dns(Ipv4Addr::new(10, 0, 0, 2)).await;
        let yaml = format!(
            "dns: {{nameserver: ['udp://127.0.0.1:9'], direct-nameserver: ['udp://{direct}'], proxy-server-nameserver: ['udp://{proxy_server}']}}\nrules: ['MATCH,DIRECT']\n"
        );
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        assert_eq!(
            resolve_direct(&cfg, "cn.example", &NoNet).await.unwrap(),
            vec![Ipv4Addr::new(10, 0, 0, 1)]
        );
        assert_eq!(
            resolve_proxy_server(&cfg, "node.example", &NoNet)
                .await
                .unwrap(),
            vec![Ipv4Addr::new(10, 0, 0, 2)]
        );
    }

    /// direct-nameserver-follow-policy：写了 direct-nameserver 时缺省直连解析不看 nameserver-policy；打开后命中策略的域名
    /// 用策略点名的上游，没命中的仍用 direct-nameserver；没写 direct-nameserver 时直连解析就是主解析器那套
    #[tokio::test]
    async fn direct_resolution_follows_nameserver_policy_only_when_asked() {
        let direct = fake_dns(Ipv4Addr::new(10, 0, 1, 1)).await;
        let policy = fake_dns(Ipv4Addr::new(10, 0, 1, 2)).await;
        let main = fake_dns(Ipv4Addr::new(10, 0, 1, 3)).await;
        let config = |extra: &str| {
            let yaml = format!(
                "hosts: {{'alias.test': 'www.policy.example'}}\ndns: {{nameserver: ['udp://{main}'], nameserver-policy: {{'+.policy.example': 'udp://{policy}'}}{extra}}}\nrules: ['MATCH,DIRECT']\n"
            );
            Config::parse(yaml.as_bytes()).unwrap()
        };
        let with_direct = |follow: &str| config(&format!(", direct-nameserver: ['udp://{direct}']{follow}"));
        let v4 = |d: u8| vec![Ipv4Addr::new(10, 0, 1, d)];

        let off = with_direct("");
        assert!(!off.dns_servers.direct_follow_policy);
        assert_eq!(direct_servers(&off, "www.policy.example"), [format!("udp://{direct}")]);
        assert_eq!(resolve_direct(&off, "www.policy.example", &NoNet).await.unwrap(), v4(1));
        assert_eq!(resolve_rule(&off, "www.policy.example", &NoNet).await.unwrap(), v4(1));
        let explicit_off = with_direct(", direct-nameserver-follow-policy: false");
        assert_eq!(direct_servers(&explicit_off, "www.policy.example"), [format!("udp://{direct}")]);

        let on = with_direct(", direct-nameserver-follow-policy: true");
        assert!(on.dns_servers.direct_follow_policy);
        assert_eq!(direct_servers(&on, "www.policy.example"), [format!("udp://{policy}")]);
        assert_eq!(direct_servers(&on, "alias.test"), [format!("udp://{policy}")]);
        assert_eq!(direct_servers(&on, "www.other.example"), [format!("udp://{direct}")]);
        assert_eq!(resolve_direct(&on, "www.policy.example", &NoNet).await.unwrap(), v4(2));
        assert_eq!(resolve_rule(&on, "www.policy.example", &NoNet).await.unwrap(), v4(2));
        assert_eq!(resolve_direct(&on, "www.other.example", &NoNet).await.unwrap(), v4(1));

        // 没写 direct-nameserver：直连解析照主解析器（策略命中用策略的，否则 nameserver），开关写不写都一样
        for no_direct in [config(", direct-nameserver-follow-policy: true"), config("")] {
            assert_eq!(direct_servers(&no_direct, "www.policy.example"), [format!("udp://{policy}")]);
            assert_eq!(direct_servers(&no_direct, "alias.test"), [format!("udp://{policy}")]);
            assert_eq!(resolve_direct(&no_direct, "www.policy.example", &NoNet).await.unwrap(), v4(2));
            assert_eq!(resolve_rule(&no_direct, "www.other.example", &NoNet).await.unwrap(), v4(3));
        }
    }

    /// 照主解析器解析的直连 / 节点域名也套 fallback（同 mihomo）：nameserver 的地址落在 fallback-filter 里就用 fallback 的，
    /// fallback-filter 的 domain 命中只问 fallback，nameserver-policy 命中的不套；写了专用上游的只问专用那组
    #[tokio::test]
    async fn direct_and_node_names_use_fallback_when_following_the_main_resolver() {
        let clean = fake_dns(Ipv4Addr::new(192, 0, 2, 20)).await;      // 应答可用
        let polluted = fake_dns(Ipv4Addr::new(203, 0, 113, 7)).await;  // 应答落在 fallback-filter 的 ipcidr 里
        let fallback = fake_dns(Ipv4Addr::new(198, 51, 100, 20)).await;
        let direct = fake_dns(Ipv4Addr::new(203, 0, 113, 8)).await;
        let config = |nameserver: SocketAddrV4, extra: &str| {
            let yaml = format!(
                "dns: {{nameserver: ['udp://{nameserver}'], fallback: ['udp://{fallback}'], fallback-filter: {{geoip: false, ipcidr: ['203.0.113.0/24'], domain: ['+.forced.example']}}, nameserver-policy: {{'+.policy.example': 'udp://{polluted}'}}{extra}}}\nrules: ['MATCH,DIRECT']\n"
            );
            Config::parse(yaml.as_bytes()).unwrap()
        };
        let (bad, good, backup) = (Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(192, 0, 2, 20), Ipv4Addr::new(198, 51, 100, 20));

        let polluted_main = config(polluted, "");
        assert_eq!(resolve_direct(&polluted_main, "a.example", &NoNet).await.unwrap(), [backup]);
        assert_eq!(resolve_rule(&polluted_main, "b.example", &NoNet).await.unwrap(), [backup]);
        assert_eq!(resolve_proxy_server(&polluted_main, "node.example", &NoNet).await.unwrap(), [backup]);
        // nameserver-policy 命中：用策略的那组，不套 fallback
        assert_eq!(resolve_direct(&polluted_main, "www.policy.example", &NoNet).await.unwrap(), [bad]);
        assert_eq!(resolve_proxy_server(&polluted_main, "hk.policy.example", &NoNet).await.unwrap(), [bad]);

        let clean_main = config(clean, "");
        assert_eq!(resolve_direct(&clean_main, "c.example", &NoNet).await.unwrap(), [good]);
        assert_eq!(resolve_proxy_server(&clean_main, "node2.example", &NoNet).await.unwrap(), [good]);
        // fallback-filter 的 domain：只问 fallback
        assert_eq!(resolve_direct(&clean_main, "x.forced.example", &NoNet).await.unwrap(), [backup]);
        assert_eq!(resolve_proxy_server(&clean_main, "y.forced.example", &NoNet).await.unwrap(), [backup]);

        // 写了专用上游：只问它，落在 ipcidr 里也照用
        let dedicated = config(clean, &format!(", direct-nameserver: ['udp://{direct}'], proxy-server-nameserver: ['udp://{direct}']"));
        assert_eq!(resolve_direct(&dedicated, "d.example", &NoNet).await.unwrap(), [Ipv4Addr::new(203, 0, 113, 8)]);
        assert_eq!(resolve_proxy_server(&dedicated, "node3.example", &NoNet).await.unwrap(), [Ipv4Addr::new(203, 0, 113, 8)]);
    }

    /// 没写专用上游时直连 / 节点域名都照主解析器（同 mihomo）：default-nameserver 不在这条链上，direct-nameserver 也不管节点；
    /// nameserver-policy 对两者都生效；节点解析跳过经代理查的上游，一台都不剩时用系统解析
    #[tokio::test]
    async fn direct_and_node_names_follow_the_main_resolver_without_dedicated_servers() {
        let bootstrap = fake_dns(Ipv4Addr::new(10, 0, 6, 1)).await;
        let main = fake_dns(Ipv4Addr::new(10, 0, 6, 2)).await;
        let direct = fake_dns(Ipv4Addr::new(10, 0, 6, 3)).await;
        let policy = fake_dns(Ipv4Addr::new(10, 0, 6, 4)).await;
        let config = |nameserver: &str, extra: &str| {
            let yaml = format!(
                "dns: {{default-nameserver: ['udp://{bootstrap}'], nameserver: [{nameserver}], nameserver-policy: {{'+.policy.example': 'udp://{policy}'}}{extra}}}\nproxies: [{{name: node, type: socks5, server: 127.0.0.1, port: 9}}]\nproxy-groups: [{{name: PROXY, type: select, proxies: [node]}}]\nrules: ['MATCH,DIRECT']\n"
            );
            Config::parse(yaml.as_bytes()).unwrap()
        };
        let v4 = |d: u8| vec![Ipv4Addr::new(10, 0, 6, d)];

        let plain = config(&format!("'udp://{main}'"), "");
        assert_eq!(resolve_direct(&plain, "cn.example", &NoNet).await.unwrap(), v4(2));
        assert_eq!(resolve_proxy_server(&plain, "node.example", &NoNet).await.unwrap(), v4(2));
        assert_eq!(resolve_direct(&plain, "www.policy.example", &NoNet).await.unwrap(), v4(4));
        assert_eq!(resolve_proxy_server(&plain, "hk.policy.example", &NoNet).await.unwrap(), v4(4));

        // 写了 direct-nameserver：只管直连，节点域名仍照主解析器
        let with_direct = config(&format!("'udp://{main}'"), &format!(", direct-nameserver: ['udp://{direct}']"));
        assert_eq!(resolve_direct(&with_direct, "cn.example", &NoNet).await.unwrap(), v4(3));
        assert_eq!(resolve_proxy_server(&with_direct, "node.example", &NoNet).await.unwrap(), v4(2));

        // nameserver 里经代理查的那台对节点解析不算数：剩下直连的那台来答
        let mixed = config(&format!("'udp://127.0.0.1:9#PROXY', 'udp://{main}'"), "");
        assert_eq!(proxy_server_upstreams(&mixed, "node.example").len(), 2);
        assert_eq!(resolve_proxy_server(&mixed, "node.example", &NoNet).await.unwrap(), v4(2));
        // 全是经代理查的：不拿节点解析节点，落到系统解析（这里的假网络没有系统解析，所以是错误而不是卡住）
        let proxied = config("'udp://127.0.0.1:9#PROXY'", "");
        assert!(resolve_proxy_server(&proxied, "node.example", &NoNet).await.is_err());
    }

    /// proxy-server-nameserver-policy：节点服务器的域名命中策略就用策略点名的上游（值是一个或一组，按 hosts 别名指向的名字匹配），
    /// 没命中用 proxy-server-nameserver；普通查询与直连解析不看这份策略，节点解析也不看 nameserver-policy
    #[tokio::test]
    async fn proxy_server_names_follow_their_own_policy() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
        let main = fake_dns(Ipv4Addr::new(10, 0, 2, 1)).await;
        let node = fake_dns(Ipv4Addr::new(10, 0, 2, 2)).await;
        let airport = fake_dns(Ipv4Addr::new(10, 0, 2, 3)).await;
        let plain = fake_dns(Ipv4Addr::new(10, 0, 2, 4)).await;
        let yaml = format!(
            "hosts: {{'alias.test': 'hk.airport.example'}}\ndns: {{nameserver: ['udp://{main}'], nameserver-policy: {{'+.plain.example': 'udp://{plain}'}}, proxy-server-nameserver: ['udp://{node}'], proxy-server-nameserver-policy: {{'+.airport.example': 'udp://{airport}', 'pair.self.example': ['udp://{airport}', 'udp://{plain}'], 'tagged.self.example': 'udp://{airport}#DIRECT'}}}}\nrules: ['MATCH,DIRECT']\n"
        );
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        let v4 = |d: u8| vec![Ipv4Addr::new(10, 0, 2, d)];

        assert_eq!(proxy_server_upstreams(&cfg, "hk.airport.example"), [format!("udp://{airport}")]);
        assert_eq!(proxy_server_upstreams(&cfg, "HK.Airport.Example."), [format!("udp://{airport}")]);
        assert_eq!(proxy_server_upstreams(&cfg, "alias.test"), [format!("udp://{airport}")]);
        assert_eq!(
            proxy_server_upstreams(&cfg, "pair.self.example"),
            [format!("udp://{airport}"), format!("udp://{plain}")]
        );
        assert_eq!(proxy_server_upstreams(&cfg, "node.self.example"), [format!("udp://{node}")]);
        // nameserver-policy 里的域名：节点解析不看它
        assert_eq!(proxy_server_upstreams(&cfg, "www.plain.example"), [format!("udp://{node}")]);
        assert_eq!(resolve_proxy_server(&cfg, "hk.airport.example", &NoNet).await.unwrap(), v4(3));
        assert_eq!(resolve_proxy_server(&cfg, "node.self.example", &NoNet).await.unwrap(), v4(2));
        assert_eq!(resolve_proxy_server(&cfg, "www.plain.example", &NoNet).await.unwrap(), v4(2));
        // 上游带 `#出站` 的写法与别处一样认（经代理组查要有生效中的配置，这里只验 #DIRECT）
        assert_eq!(resolve_proxy_server(&cfg, "tagged.self.example", &NoNet).await.unwrap(), v4(3));

        // 同一个域名走直连解析 / 普通查询时：照旧 nameserver 与 nameserver-policy，不受节点策略影响
        assert_eq!(resolve_direct(&cfg, "hk.airport.example", &NoNet).await.unwrap(), v4(1));
        for (host, upstream) in [("hk.airport.example", main), ("www.plain.example", plain)] {
            let reply = lookup_answer(&cfg, None, &query(host, 1), &NoNet).await.unwrap();
            assert!(reply.source.contains(&upstream.to_string()), "{host}: {}", reply.source);
        }
    }

    /// 域名键逗号并列（从 YAML 一路进来）：节点策略与 nameserver-policy 都按逗号拆成多个模式
    #[test]
    fn comma_separated_policy_keys_reach_both_resolvers() {
        let cfg = Config::parse(
            b"dns: {nameserver: ['10.0.5.1'], direct-nameserver: ['10.0.5.2'], direct-nameserver-follow-policy: true, proxy-server-nameserver: ['10.0.5.3'], nameserver-policy: {'www.one.example, +.two.example': '10.0.5.4'}, proxy-server-nameserver-policy: {'hk.one.example,+.three.example': ['10.0.5.5']}}\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        for (host, upstream) in [
            ("hk.one.example", "10.0.5.5"),
            ("a.three.example", "10.0.5.5"),
            ("three.example", "10.0.5.5"),
            ("www.one.example", "10.0.5.3"),
            ("a.two.example", "10.0.5.3"),
        ] {
            assert_eq!(proxy_server_upstreams(&cfg, host), [upstream], "{host}");
        }
        for (host, upstream) in [
            ("www.one.example", "10.0.5.4"),
            ("a.two.example", "10.0.5.4"),
            ("hk.one.example", "10.0.5.2"),
            ("a.three.example", "10.0.5.2"),
        ] {
            assert_eq!(direct_servers(&cfg, host), [upstream], "{host}");
        }
    }

    /// 以前用系统解析的那几处共用的入口：命中节点策略用策略上游，写了 proxy-server-nameserver 用它，
    /// 两样都没写（哪怕 nameserver 等写得再全）照旧系统解析；A 与 AAAA 同一套
    #[tokio::test]
    async fn node_server_resolution_only_leaves_the_system_resolver_when_asked() {
        use super::node_fixture::{scenarios, HOST};
        let (v4, v6) = (Ipv4Addr::new(10, 0, 6, 1), "fd00::61".parse::<std::net::Ipv6Addr>().unwrap());
        for case in scenarios(Some(v4), Some(v6)).await {
            let cfg = case.config(serde_json::json!([]));
            assert_eq!(resolve_node_server(&cfg, HOST, &case.net).await.unwrap(), [v4], "{}", case.label);
            case.check(false);
            assert_eq!(resolve_node_server6(&cfg, HOST, &case.net).await.unwrap(), [v6], "{}", case.label);
            case.check(true);
        }
        // hosts 里写死的地址先于上游；IPv6 字面量不问任何人
        let cfg = Config::parse(b"hosts: {'node.airport.example': ['10.0.6.9', 'fd00::69']}\ndns: {proxy-server-nameserver: ['udp://127.0.0.1:9']}\nrules: ['MATCH,DIRECT']\n").unwrap();
        assert_eq!(resolve_node_server(&cfg, HOST, &NoNet).await.unwrap(), [Ipv4Addr::new(10, 0, 6, 9)]);
        assert_eq!(resolve_node_server6(&cfg, HOST, &NoNet).await.unwrap(), ["fd00::69".parse::<std::net::Ipv6Addr>().unwrap()]);
        assert_eq!(resolve_node_server6(&cfg, "[fd00::1]", &NoNet).await.unwrap(), ["fd00::1".parse::<std::net::Ipv6Addr>().unwrap()]);
    }

    /// relay::dial_host 的 AAAA（v4 解析不出地址时才问）：同样只在命中策略 / 写了 proxy-server-nameserver 时走节点解析
    #[tokio::test]
    async fn dialing_a_proxy_server_over_ipv6_uses_the_node_resolver() {
        use super::node_fixture::{scenarios, HOST};
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else { return };
        let addr = listener.local_addr().unwrap();
        for case in scenarios(None, Some(std::net::Ipv6Addr::LOCALHOST)).await {
            let cfg = case.config(serde_json::json!([]));
            let stream = crate::relay::dial_host(&cfg, &case.net, HOST, addr.port()).await;
            assert_eq!(stream.unwrap().peer_addr().unwrap(), addr, "{}", case.label);
            case.check(true);
        }
    }

    /// 真正拨节点的那条路径（relay::dial_host）解析节点域名时走这份策略：策略上游给的是本机地址，连得上；
    /// 没命中的域名用 proxy-server-nameserver 给的地址（文档保留段，连不上）
    #[tokio::test]
    async fn dialing_a_proxy_server_resolves_through_the_policy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let airport = fake_dns(Ipv4Addr::LOCALHOST).await;
        let node = fake_dns(Ipv4Addr::new(192, 0, 2, 1)).await;
        let yaml = format!(
            "dns: {{nameserver: ['udp://127.0.0.1:9'], proxy-server-nameserver: ['udp://{node}'], proxy-server-nameserver-policy: {{'+.airport.example': 'udp://{airport}'}}}}\nrules: ['MATCH,DIRECT']\n"
        );
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        let stream = crate::relay::dial_host(&cfg, &NoNet, "hk.airport.example", port).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
        assert_eq!(
            resolve_proxy_server(&cfg, "node.self.example", &NoNet).await.unwrap(),
            vec![Ipv4Addr::new(192, 0, 2, 1)]
        );
    }

    /// 写了 proxy-server-nameserver-policy 却没写 proxy-server-nameserver（mihomo 整份配置报错）：配置照常载入，策略照样生效，
    /// 没命中的照主解析器（nameserver-policy → nameserver）；策略点名的那组没有一个认得的上游时当作没命中
    #[tokio::test]
    async fn proxy_server_policy_works_without_proxy_server_nameserver() {
        let main = fake_dns(Ipv4Addr::new(10, 0, 3, 1)).await;
        let direct = fake_dns(Ipv4Addr::new(10, 0, 3, 2)).await;
        let airport = fake_dns(Ipv4Addr::new(10, 0, 3, 3)).await;
        let config = |extra: &str| {
            let yaml = format!(
                "dns: {{nameserver: ['udp://{main}']{extra}, proxy-server-nameserver-policy: {{'+.airport.example': 'udp://{airport}', 'dhcp.example': 'dhcp://en0', 'blocked.example': 'rcode://name_error'}}}}\nrules: ['MATCH,DIRECT']\n"
            );
            let doc: serde_json::Value = serde_yaml_ng::from_str(&yaml).unwrap();
            assert!(crate::provider_dns::proxy_server_policy_lacks_nameserver(&doc["dns"]));
            Config::parse(yaml.as_bytes()).unwrap()
        };
        let v4 = |d: u8| vec![Ipv4Addr::new(10, 0, 3, d)];

        let only_main = config("");
        assert_eq!(resolve_proxy_server(&only_main, "hk.airport.example", &NoNet).await.unwrap(), v4(3));
        assert_eq!(resolve_proxy_server(&only_main, "node.self.example", &NoNet).await.unwrap(), v4(1));
        // dhcp:// = 系统 DNS：是认得的上游，命中后用它
        assert_eq!(proxy_server_upstreams(&only_main, "dhcp.example"), ["dhcp://en0"]);
        // rcode:// 是认得的上游：命中后照它回的应答码，解析不出地址
        assert_eq!(proxy_server_upstreams(&only_main, "blocked.example"), ["rcode://name_error"]);
        assert!(resolve_proxy_server(&only_main, "blocked.example", &NoNet).await.is_err());

        let with_direct = config(&format!(", direct-nameserver: ['udp://{direct}']"));
        assert_eq!(resolve_proxy_server(&with_direct, "hk.airport.example", &NoNet).await.unwrap(), v4(3));
        // direct-nameserver 只管直连：没命中节点策略的节点域名照主解析器问 nameserver
        assert_eq!(resolve_proxy_server(&with_direct, "node.self.example", &NoNet).await.unwrap(), v4(1));

        // 没写这个字段：策略是空的，节点解析照主解析器；写了 proxy-server-nameserver 就不算「缺」
        let plain = Config::parse(format!("dns: {{nameserver: ['udp://{main}']}}\nrules: ['MATCH,DIRECT']\n").as_bytes()).unwrap();
        assert!(plain.dns_policy.proxy_names.is_empty());
        assert_eq!(proxy_server_upstreams(&plain, "hk.airport.example"), plain.dns_servers.nameserver);
        for dns in [
            serde_json::json!({"nameserver":["1.1.1.1"]}),
            serde_json::json!({"proxy-server-nameserver-policy":{}}),
            serde_json::json!({"proxy-server-nameserver":"1.1.1.1","proxy-server-nameserver-policy":{"+.a.example":"8.8.8.8"}}),
        ] {
            assert!(!crate::provider_dns::proxy_server_policy_lacks_nameserver(&dns));
        }
        // 参数写错与 nameserver-policy 一样报错（同 mihomo），不是悄悄忽略
        assert!(Config::parse(b"dns: {proxy-server-nameserver-policy: {'x.test': 'system#ecs=invalid'}}\nrules: ['MATCH,DIRECT']\n").is_err());
    }

    /// proxy-server-nameserver-policy 的 `geosite:` 条目（可逗号并列多个类别），与前后的域名条目按书写顺序分段
    #[test]
    fn proxy_server_policy_matches_geosite_categories() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let before = crate::geodata::home();
        crate::geodata::set_home(&crate::geodata::test_data_dir());
        let cfg = Config::parse(
            b"dns: {proxy-server-nameserver: ['10.0.4.1'], proxy-server-nameserver-policy: {'first.localhost': '10.0.4.2', 'geosite:no-such-category-xyz,private': ['10.0.4.3'], '+.localhost': '10.0.4.4'}}\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        let picked = [
            proxy_server_upstreams(&cfg, "first.localhost").to_vec(),
            proxy_server_upstreams(&cfg, "localhost").to_vec(),
            proxy_server_upstreams(&cfg, "node.example.com").to_vec(),
        ];
        crate::geodata::set_home(&before);
        assert_eq!(picked, [vec!["10.0.4.2".to_owned()], vec!["10.0.4.3".to_owned()], vec!["10.0.4.1".to_owned()]]);
    }

    #[tokio::test]
    async fn unresolved_fake_ip_routes_by_domain_and_resolves_only_for_direct() {
        let _g = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let direct = fake_dns(Ipv4Addr::new(10, 1, 2, 3)).await;
        crate::fake_ip::configure(
            &serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16"}),
        )
        .unwrap();
        let yaml = format!(
            "proxies: [{{name: node, type: socks5, server: 127.0.0.1, port: 1080}}]\ndns: {{enhanced-mode: fake-ip, direct-nameserver: ['udp://{direct}']}}\nrules: ['DOMAIN-SUFFIX,cn.example,DIRECT', 'MATCH,node']\n"
        );
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        // 走代理：不解析，目标地址置 0.0.0.0，域名交给出站
        let fake = crate::fake_ip::allocate("www.example.com").unwrap();
        let mut flow = crate::nat::Flow {
            src: "10.0.0.2:40000".parse().unwrap(),
            dst: SocketAddrV4::new(fake, 443),
        };
        let t = crate::relay::fake_ip_target(&mut flow, fake, "www.example.com", &cfg, &NoNet, &mut Vec::new())
            .await
            .unwrap();
        assert!(matches!(t.target, Target::Proxy(_)));
        assert!(flow.dst.ip().is_unspecified());
        assert_eq!(crate::fake_ip::resolve(fake).unwrap().unwrap().1, None);
        // 直连：用 direct-nameserver 解析，记回 fake_ip
        let fake = crate::fake_ip::allocate("www.cn.example").unwrap();
        let mut flow = crate::nat::Flow {
            src: "10.0.0.2:40001".parse().unwrap(),
            dst: SocketAddrV4::new(fake, 443),
        };
        let t = crate::relay::fake_ip_target(&mut flow, fake, "www.cn.example", &cfg, &NoNet, &mut Vec::new())
            .await
            .unwrap();
        assert!(matches!(t.target, Target::Direct));
        assert_eq!(*flow.dst.ip(), Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(
            crate::fake_ip::resolve(fake).unwrap().unwrap().1,
            Some(Ipv4Addr::new(10, 1, 2, 3))
        );
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    }

    #[test]
    fn port_53_is_hijacked_only_when_core_owns_dns() {
        let android = Config::parse(b"android-dns-port: 10053\nrules: ['MATCH,DIRECT']\n").unwrap();
        assert!(android.hijacks_dns(53));
        assert!(!android.hijacks_dns(443));
        let plain = Config::parse(b"rules: ['MATCH,DIRECT']\n").unwrap();
        assert!(!plain.hijacks_dns(53));
    }
}
