use crate::{
    config::{invalid, Config},
    relay::Network,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    sync::{LazyLock, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpSocket, UdpSocket},
};
#[derive(Default)]
pub struct Hosts(HashMap<String, Vec<IpAddr>>);
impl Hosts {
    pub fn new(raw: &serde_json::Value, dns: &serde_json::Value) -> Self {
        let mut hosts = HashMap::new();
        if dns["use-hosts"].as_bool() != Some(false) {
            for (host, value) in raw.as_object().into_iter().flatten() {
                let ips: Vec<_> = value
                    .as_str()
                    .into_iter()
                    .chain(
                        value
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|v| v.as_str()),
                    )
                    .filter_map(|s| s.parse::<IpAddr>().ok())
                    .collect();
                if !ips.is_empty() {
                    hosts.insert(host.trim_end_matches('.').to_ascii_lowercase(), ips);
                }
            }
        }
        Self(hosts)
    }
    pub fn get(&self, host: &str) -> Option<&[IpAddr]> {
        if self.0.is_empty() {
            return None;
        }
        self.0
            .get(&host.trim_end_matches('.').to_ascii_lowercase())
            .map(Vec::as_slice)
    }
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
pub struct Cache(std::sync::Mutex<HashMap<(Vec<String>, Vec<u8>), Cached>>);
struct Cached {
    wire: Vec<u8>,
    ttls: Vec<(usize, u32)>,
    stored: Instant,
    life: Duration,
}
impl Cache {
    fn get(&self, upstreams: &[String], q: &[u8]) -> Option<Vec<u8>> {
        let mut entries = self.0.lock().unwrap();
        let key = (upstreams.to_vec(), q[2..].to_vec());
        let entry = entries.get(&key)?;
        let age = entry.stored.elapsed();
        if age >= entry.life {
            entries.remove(&key);
            return None;
        }
        let mut wire = entry.wire.clone();
        wire[..2].copy_from_slice(&q[..2]);
        for &(offset, ttl) in &entry.ttls {
            wire[offset..offset + 4]
                .copy_from_slice(&ttl.saturating_sub(age.as_secs() as u32).to_be_bytes());
        }
        Some(wire)
    }
    fn put(&self, upstreams: &[String], q: &[u8], wire: &[u8], end: usize) {
        if wire.len() > 4096
            || q.len() > 512
            || wire[3] & 15 != 0
            || wire[2] & 2 != 0
            || wire[6..8] == [0, 0]
        {
            return;
        }
        let records = (6..12)
            .step_by(2)
            .map(|i| usize::from(u16::from_be_bytes([wire[i], wire[i + 1]])))
            .sum::<usize>();
        let mut ttls = Vec::new();
        let mut pos = end;
        for _ in 0..records {
            let Some(i) = skip_name(wire, pos) else {
                return;
            };
            let Some(h) = wire.get(i..i + 10) else {
                return;
            };
            pos = i + 10 + usize::from(u16::from_be_bytes([h[8], h[9]]));
            if pos > wire.len() {
                return;
            }
            // OPT uses this field for flags and the extended response code.
            if h[..2] != [0, 41] {
                ttls.push((i + 4, u32::from_be_bytes(h[4..8].try_into().unwrap())));
            }
        }
        let ttl = ttls.iter().map(|v| v.1).min().unwrap_or(0).min(3600);
        if ttl == 0 || pos != wire.len() {
            return;
        }
        let mut entries = self.0.lock().unwrap();
        if entries.len() >= 512 {
            entries.retain(|_, v| v.stored.elapsed() < v.life);
            if entries.len() >= 512 {
                if let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, v)| v.stored)
                    .map(|(k, _)| k.clone())
                {
                    entries.remove(&oldest);
                }
            }
        }
        entries.insert(
            (upstreams.to_vec(), q[2..].to_vec()),
            Cached {
                wire: wire.to_vec(),
                ttls,
                stored: Instant::now(),
                life: Duration::from_secs(ttl.into()),
            },
        );
    }
}

static NAMES: LazyLock<RwLock<HashMap<IpAddr, (String, Instant)>>> =
    LazyLock::new(Default::default);
static SERVERS: LazyLock<RwLock<Vec<SocketAddrV4>>> = LazyLock::new(Default::default);
pub fn clear() {
    NAMES.write().unwrap().clear();
}
pub fn name(ip: Ipv4Addr) -> Option<String> {
    if let Ok(Some((host, _))) = crate::fake_ip::resolve(ip) {
        return Some(host);
    }
    remembered(ip.into())
}
pub fn remembered(ip: IpAddr) -> Option<String> {
    NAMES
        .read()
        .unwrap()
        .get(&ip)
        .filter(|v| v.1 > Instant::now())
        .map(|v| v.0.clone())
}
pub fn set_servers(s: &str) {
    *SERVERS.write().unwrap() = s.split([',', ' ']).filter_map(address).collect();
}
fn address(s: &str) -> Option<SocketAddrV4> {
    let s = s.trim().strip_prefix("udp://").unwrap_or(s.trim());
    s.parse()
        .ok()
        .or_else(|| s.parse().ok().map(|ip| SocketAddrV4::new(ip, 53)))
}
fn remember(ip: impl Into<IpAddr>, host: &str, ttl: u32) {
    let ip = ip.into();
    if ttl == 0 {
        return;
    }
    let mut m = NAMES.write().unwrap();
    if m.len() >= 8192 {
        m.retain(|_, v| v.1 > Instant::now());
        if m.len() >= 8192 {
            m.clear();
        }
    }
    m.insert(
        ip,
        (
            host.to_owned(),
            Instant::now() + Duration::from_secs(ttl.min(3600).into()),
        ),
    );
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
async fn framed(mut stream: crate::transport::BoxStream, q: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_u16(q.len() as u16).await?;
    stream.write_all(q).await?;
    let mut body = vec![0; stream.read_u16().await? as usize];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn exchange(
    endpoint: &str,
    q: &[u8],
    net: &impl Network,
    roots: &[String],
) -> io::Result<Vec<u8>> {
    let uri: http::Uri = if endpoint.contains("://") {
        endpoint.to_owned()
    } else {
        format!("udp://{endpoint}")
    }
    .parse()
    .map_err(|_| invalid("invalid DNS endpoint"))?;
    let host = uri.host().ok_or(invalid("DNS endpoint needs a host"))?;
    let scheme = uri.scheme_str().unwrap_or("");
    let port = uri.port_u16().unwrap_or(match scheme {
        "https" => 443,
        "tls" => 853,
        _ => 53,
    });
    let ip = match host.parse() {
        Ok(ip) => ip,
        Err(_) => *net
            .resolve(host)
            .await?
            .first()
            .ok_or(invalid("DNS endpoint has no IPv4 address"))?,
    };
    let dest = SocketAddrV4::new(ip, port);
    if scheme == "udp" {
        let raw = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        raw.set_nonblocking(true)?;
        net.protect(crate::socket::handle(&raw))?;
        let udp = UdpSocket::from_std(raw)?;
        udp.connect(dest).await?;
        udp.send(q).await?;
        let mut b = vec![0; 65535];
        let n = udp.recv(&mut b).await?;
        b.truncate(n);
        if !b.get(2).is_some_and(|v| v & 2 != 0) {
            return Ok(b);
        }
    }
    if !matches!(scheme, "udp" | "tcp" | "tls" | "https") {
        return Err(invalid("unknown DNS transport"));
    }
    let socket = TcpSocket::new_v4()?;
    net.protect(crate::socket::handle(&socket))?;
    let raw: crate::transport::BoxStream = Box::new(socket.connect(dest.into()).await?);
    if matches!(scheme, "udp" | "tcp") {
        return framed(raw, q).await;
    }
    let alpn = if scheme == "https" {
        vec!["http/1.1".to_owned()]
    } else {
        vec![]
    };
    let mut tls = crate::transport::Tls::new(host.to_owned(), roots, &alpn)?
        .connect(raw)
        .await?;
    if scheme == "tls" {
        return framed(tls, q).await;
    }
    let path = uri
        .path_and_query()
        .map(|p| p.as_str())
        .filter(|p| !p.is_empty() && *p != "/")
        .unwrap_or("/dns-query");
    let authority = uri.authority().ok_or(invalid("missing DNS authority"))?;
    tls.write_all(format!("POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",q.len()).as_bytes()).await?;
    tls.write_all(q).await?;
    let mut r = BufReader::new(tls.take(96 * 1024));
    let mut line = String::new();
    r.read_line(&mut line).await?;
    if line.split_whitespace().nth(1) != Some("200") {
        return Err(invalid("DoH HTTP request failed"));
    }
    let mut len = None;
    let mut chunked = false;
    let mut header_bytes = line.len();
    loop {
        line.clear();
        let n = r.read_line(&mut line).await?;
        header_bytes += n;
        if n == 0 || header_bytes > 16384 {
            return Err(invalid("invalid DoH header"));
        }
        if line == "\r\n" {
            break;
        }
        if let Some((k, v)) = line.trim_end().split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = Some(
                    v.trim()
                        .parse::<usize>()
                        .map_err(|_| invalid("invalid DoH length"))?,
                );
            }
            if k.eq_ignore_ascii_case("transfer-encoding") {
                chunked = v.trim().eq_ignore_ascii_case("chunked");
            }
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            line.clear();
            r.read_line(&mut line).await?;
            let n = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| invalid("invalid DoH chunk"))?;
            if n == 0 {
                break;
            }
            let pos = body.len();
            if n > 65535 - pos {
                return Err(invalid("oversized DoH response"));
            }
            body.resize(pos + n, 0);
            r.read_exact(&mut body[pos..]).await?;
            if r.read_u16().await? != 0x0d0a {
                return Err(invalid("invalid DoH framing"));
            }
        }
    } else if let Some(n) = len {
        if n > 65535 {
            return Err(invalid("oversized DoH response"));
        }
        body.resize(n, 0);
        r.read_exact(&mut body).await?;
    } else {
        r.take(65536).read_to_end(&mut body).await?;
        if body.len() > 65535 {
            return Err(invalid("oversized DoH response"));
        }
    }
    Ok(body)
}

pub async fn lookup(cfg: &Config, query: &[u8], net: &impl Network) -> io::Result<Vec<u8>> {
    if let Some(reply) = crate::mesh_dns::answer(cfg, query) {
        return Ok(reply);
    }
    let (host, end, kind) = crate::mesh_dns::question(query).ok_or(invalid("bad DNS query"))?;
    if kind==28 && !cfg.dns_ipv6 {
        let mut reply=query[..end].to_vec();reply[2]=0x80|(query[2]&1);reply[3]=0x80;reply[6..12].fill(0);return Ok(reply);
    }
    if let Some(reply) = cfg.hosts.answer(query, &host, end, kind) {
        return Ok(reply);
    }
    let configured = crate::control::nameservers(&host);
    let mut servers = Vec::new();
    let system = || {
        SERVERS
            .read()
            .unwrap()
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
    };
    for entry in &configured {
        if matches!(entry.as_str(), "system" | "system://") {
            servers.extend(system());
        } else {
            servers.push(entry.clone());
        }
    }
    if configured.is_empty() {
        servers.extend(system());
    }
    let cacheable = matches!(kind, 1 | 28) && query.len() <= 512;
    if cacheable {
        if let Some(mut wire) = cfg.dns_cache.get(&servers, query) {
            answers(&mut wire, query, &host, end)?;
            return Ok(wire);
        }
    }
    let upstreams = &servers;
    use futures_util::stream::{self, StreamExt};
    let attempts = stream::iter(servers.clone())
        .map(|endpoint| async move {
            tokio::time::timeout(
                Duration::from_secs(4),
                exchange(&endpoint, query, net, &cfg.dns_roots),
            )
            .await
        })
        .buffer_unordered(8);
    tokio::pin!(attempts);
    let mut failure = None;
    while let Some(attempt) = attempts.next().await {
        if let Ok(Ok(mut reply)) = attempt {
            if reply.len() < end
                || reply[..2] != query[..2]
                || reply[2] & 0x80 == 0
                || reply[4..6] != [0, 1]
                || reply[12..end] != query[12..end]
            {
                continue;
            }
            if matches!(reply[3] & 15, 0 | 3) {
                if cacheable {
                    cfg.dns_cache.put(upstreams, query, &reply, end);
                }
                answers(&mut reply, query, &host, end)?;
                return Ok(reply);
            }
            failure.get_or_insert(reply);
        }
    }
    if let Some(reply) = failure {
        return Ok(reply);
    }
    let mut out = query[..end].to_vec();
    out[2] = 0x80 | (query[2] & 1);
    out[3] = 0x82;
    out[6..12].fill(0);
    if configured
        .iter()
        .all(|s| matches!(s.as_str(), "system" | "system://"))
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
                        &crate::fake_ip::map(&host, ip, 30)?.unwrap_or(ip).octets(),
                    );
                }
            }
        }
    }
    Ok(out)
}
pub async fn tcp(
    mut client: crate::observe::Metered,
    cfg: &Config,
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
        let reply = lookup(cfg, &q, net).await?;
        client.write_u16(reply.len() as u16).await?;
        client.write_all(&reply).await?;
    }
}
