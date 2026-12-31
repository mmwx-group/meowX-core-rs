use crate::{
    config::{invalid, Config, Decision, Target},
    nat::Flow,
    relay::{relay_selected, Network},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    time::timeout,
};
#[derive(Clone, Copy)]
pub struct SystemNet;
impl Network for SystemNet {
    #[cfg(target_os="android")]
    fn network_changes(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        crate::android::underlying().and_then(|p| p.network_changes())
    }
    #[cfg(any(target_os="linux", windows))] fn overlay_for(&self, flow:crate::nat::Flow)->Option<String>{ crate::desktop::forced(flow,false) }
    #[cfg(any(target_os="linux",windows))] fn overlay_udp_for(&self,flow:crate::nat::Flow)->Option<String>{crate::desktop::forced(flow,true)}
    fn protect(&self, fd: crate::socket::Handle) -> io::Result<()> {
        #[cfg(all(target_os = "linux", feature = "gateway"))]
        if crate::gateway::active() {
            return crate::gateway::mark(fd);
        }
        #[cfg(target_os = "android")]
        if let Some(p) = crate::android::underlying() {
            return p.protect(fd);
        }
        #[cfg(any(target_os="linux", windows))] { return crate::desktop::protect(fd); }
        #[cfg(not(any(target_os="linux",windows)))] {let _=fd; Ok(())}
    }
    async fn resolve6(&self,host:&str)->io::Result<Vec<std::net::Ipv6Addr>>{
        let config=crate::control::config();
        if let Some(ips)=config.as_ref().and_then(|cfg|cfg.hosts.get(host)) {return Ok(ips.iter().filter_map(|ip|if let std::net::IpAddr::V6(v)=ip {Some(*v)}else{None}).collect());}
        let host=config.as_ref().and_then(|cfg|cfg.hosts.alias(host)).unwrap_or(host);
        #[cfg(target_os="android")]
        if let Some(p)=crate::android::underlying(){return p.resolve6(host).await;}
        #[cfg(windows)] if crate::desktop::strict_dns() {return Ok(crate::dns::physical_lookup(host,true,self).await?.into_iter().filter_map(|ip|if let std::net::IpAddr::V6(v)=ip{Some(v)}else{None}).collect());}
        #[cfg(all(target_os = "linux", feature = "gateway"))]
        if crate::gateway::active() {
            return Ok(crate::dns::physical_lookup(host, true, self).await?.into_iter()
                .filter_map(|ip| if let IpAddr::V6(v) = ip { Some(v) } else { None }).collect());
        }
        let addresses=tokio::net::lookup_host((host,0)).await?;
        Ok(addresses.filter_map(|s|match s.ip(){std::net::IpAddr::V6(v)=>Some(v),_=>None}).collect())
    }
    async fn resolve(&self, host: &str) -> io::Result<Vec<Ipv4Addr>> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        let config=crate::control::config();
        let host=config.as_ref().and_then(|cfg|cfg.hosts.alias(host)).unwrap_or(host);
        if let Some(ips) = config.as_ref().and_then(|cfg| cfg.hosts.ipv4(host)) {
            return Ok(ips);
        }
        #[cfg(target_os = "android")]
        if let Some(p) = crate::android::underlying() {
            return p.resolve(host).await;
        }
        #[cfg(windows)] if crate::desktop::strict_dns() {return Ok(crate::dns::physical_lookup(host,false,self).await?.into_iter().filter_map(|ip|if let std::net::IpAddr::V4(v)=ip{Some(v)}else{None}).collect());}
        #[cfg(all(target_os = "linux", feature = "gateway"))]
        if crate::gateway::active() {
            return Ok(crate::dns::physical_lookup(host, false, self).await?.into_iter()
                .filter_map(|ip| if let IpAddr::V4(v) = ip { Some(v) } else { None }).collect());
        }
        let addresses = tokio::net::lookup_host((host, 0)).await?;
        Ok(addresses
            .filter_map(|s| match s {
                SocketAddr::V4(s) => Some(*s.ip()),
                _ => None,
            })
            .collect())
    }
}
pub async fn endpoint(host: &str, port: u16) -> io::Result<SocketAddrV4> {
    let ips = SystemNet.resolve(host).await?;
    Ok(SocketAddrV4::new(
        *ips.first().ok_or(invalid("no IPv4 address"))?,
        port,
    ))
}
pub async fn dial(addr: SocketAddrV4) -> io::Result<TcpStream> {
    let s = TcpSocket::new_v4()?;
    SystemNet.protect(crate::socket::handle(&s))?;
    s.connect(addr.into()).await
}
#[derive(Debug,PartialEq,Eq)]
pub struct Policy {
    auth: Vec<String>,
    allowed: Option<Vec<ipnet::IpNet>>,
    denied: Vec<ipnet::IpNet>,
    skip_auth: Vec<ipnet::IpNet>,
}
impl Policy {
    pub fn parse(raw:&serde_json::Value)->io::Result<Self>{
        let strings=|key:&str|->io::Result<Option<Vec<&str>>>{
            let Some(val)=raw.get(key).filter(|v|!v.is_null()) else{return Ok(None);};
            let list=val.as_array().ok_or_else(||io::Error::other(format!("{key} 应为列表")))?;
            Ok(Some(list.iter().map(|v|v.as_str().ok_or_else(||io::Error::other(format!("{key} 含无效条目")))).collect::<io::Result<_>>()?))
        };
        let nets=|key:&str|->io::Result<Option<Vec<ipnet::IpNet>>>{
            strings(key)?.map(|items|items.into_iter().map(|s|s.parse().or_else(|_|s.parse::<std::net::IpAddr>().map(Into::into)).map_err(|_|io::Error::other(format!("{key} 含无效网段")))).collect()).transpose()
        };
        let auth = strings("authentication")?.unwrap_or_default().into_iter().map(|v|{
            if v.contains(':') {Ok(v.to_owned())} else {Err(invalid("invalid proxy authentication"))}
        }).collect::<io::Result<_>>()?;
        Ok(Self {auth,allowed:nets("lan-allowed-ips")?,denied:nets("lan-disallowed-ips")?.unwrap_or_default(),skip_auth:nets("skip-auth-prefixes")?.unwrap_or_default()})
    }
    fn admitted(&self,ip:std::net::IpAddr)->bool {
        self.allowed.as_ref().is_none_or(|nets|nets.iter().any(|n|n.contains(&ip))) && !self.denied.iter().any(|n|n.contains(&ip))
    }
}
fn canonical(src:SocketAddr)->SocketAddr {
    if let SocketAddr::V6(v)=src {if let Some(ip)=v.ip().to_ipv4_mapped(){return SocketAddrV4::new(ip,v.port()).into();}}
    src
}
fn transport_v4(src:SocketAddr)->SocketAddrV4 {
    match src {SocketAddr::V4(v)=>v, SocketAddr::V6(v)=>SocketAddrV4::new(Ipv4Addr::UNSPECIFIED,v.port())}
}
fn transport_v6(src:SocketAddr)->std::net::SocketAddrV6 {
    match src {SocketAddr::V4(v)=>std::net::SocketAddrV6::new(v.ip().to_ipv6_mapped(),v.port(),0,0),SocketAddr::V6(v)=>v}
}
struct Request {
    user: String,
    host: String,
    port: u16,
    early: Vec<u8>,
    http: Option<(String, String)>,
    socks: bool,
    connect: bool,
}
async fn socks(s: &mut TcpStream, auth: &[String]) -> io::Result<Request> {
    let n = s.read_u8().await?;
    let mut methods = vec![0; n as usize];
    s.read_exact(&mut methods).await?;
    let method = if auth.is_empty() { 0 } else { 2 };
    if !methods.contains(&method) {
        s.write_all(&[5, 255]).await?;
        return Err(invalid("SOCKS authentication required"));
    }
    s.write_all(&[5, method]).await?;
    let mut user = String::new();
    if method == 2 {
        if s.read_u8().await? != 1 {
            return Err(invalid("bad SOCKS authentication"));
        }
        let n = s.read_u8().await?;
        let mut u = vec![0; n as usize];
        s.read_exact(&mut u).await?;
        let n = s.read_u8().await?;
        let mut p = vec![0; n as usize];
        s.read_exact(&mut p).await?;
        user = String::from_utf8_lossy(&u).into_owned();
        let mut credential = u;
        credential.push(b':');
        credential.extend(p);
        let ok = auth.iter().any(|a| a.as_bytes() == credential);
        s.write_all(&[1, if ok { 0 } else { 1 }]).await?;
        if !ok {
            return Err(invalid("SOCKS authentication failed"));
        }
    }
    let mut h = [0; 4];
    s.read_exact(&mut h).await?;
    if h[0] != 5 || !matches!(h[1], 1 | 3) || h[2] != 0 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(invalid("unsupported SOCKS command"));
    }
    let host = match h[3] {
        1 => Ipv4Addr::from(s.read_u32().await?).to_string(),
        3 => {
            let n = s.read_u8().await?;
            let mut b = vec![0; n as usize];
            s.read_exact(&mut b).await?;
            String::from_utf8(b).map_err(|_| invalid("invalid SOCKS hostname"))?
        }
        4 => std::net::Ipv6Addr::from(s.read_u128().await?).to_string(),
        _ => return Err(invalid("unsupported SOCKS address type")),
    };
    Ok(Request {
        host,
        port: s.read_u16().await?,
        early: vec![],
        socks: true,
        user,
        http: None,
        connect: h[1] == 1,
    })
}
async fn request(s: &mut TcpStream, auth: &[String]) -> io::Result<Request> {
    let first = s.read_u8().await?;
    if first == 5 {
        return socks(s, auth).await;
    }
    let mut header = vec![first];
    let mut block = [0; 2048];
    let end = loop {
        if let Some(i) = header.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if header.len() > 32768 {
            return Err(invalid("HTTP header too large"));
        }
        let n = s.read(&mut block).await?;
        if n == 0 {
            return Err(invalid("incomplete HTTP header"));
        }
        header.extend_from_slice(&block[..n]);
    };
    let text = std::str::from_utf8(&header[..end]).map_err(|_| invalid("invalid HTTP header"))?;
    let mut lines = text.trim_end_matches("\r\n").split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let dest = parts.next().ok_or(invalid("no HTTP destination"))?;
    let version = parts.next().unwrap_or("");
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(invalid("invalid HTTP version"));
    }
    let mut user = None;
    let mut forwarded = String::new();
    for h in lines {
        let (k, v) = h.split_once(':').ok_or(invalid("invalid HTTP header"))?;
        if k.eq_ignore_ascii_case("Proxy-Authorization") {
            if let Some((scheme, token)) = v.trim().split_once(' ') {
                if scheme.eq_ignore_ascii_case("basic") {
                    user = STANDARD.decode(token).ok()
                        .and_then(|bytes| auth.iter().find(|entry| entry.as_bytes() == bytes))
                        .and_then(|entry| entry.split_once(':')).map(|(name,_)| name.to_owned());
                }
            }
        } else if !k.eq_ignore_ascii_case("Proxy-Connection") {
            forwarded.push_str(h);
            forwarded.push_str("\r\n");
        }
    }
    if !auth.is_empty() && user.is_none() {
        s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"MeowX\"\r\nConnection: close\r\n\r\n").await?;
        return Err(invalid("HTTP proxy authentication required"));
    }
    let connect = method == "CONNECT";
    let uri = dest
        .parse::<http::Uri>()
        .map_err(|_| invalid("invalid proxy URI"))?;
    let a = uri.authority().ok_or(invalid(
        "proxy expects an absolute URI or CONNECT authority",
    ))?;
    if a.as_str().contains('@') || (!connect && uri.scheme_str() != Some("http")) {
        return Err(invalid("unsupported proxy URI"));
    }
    let host = a.host().trim_start_matches('[').trim_end_matches(']').to_owned();
    let port = a.port_u16().unwrap_or(if connect { 443 } else { 80 });
    let mut early = if connect {
        Vec::new()
    } else {
        format!(
            "{method} {} {version}\r\n{forwarded}Connection: close\r\n\r\n",
            uri.path_and_query().map_or("/", |v| v.as_str())
        )
        .into_bytes()
    };
    early.extend_from_slice(&header[end..]);
    Ok(Request {
        host,
        port,
        early,
        socks: false,
        user: user.unwrap_or_default(),
        http: (!connect).then(|| {
            (
                forwarded
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                    .map_or("", |(_, v)| v.trim())
                    .to_owned(),
                dest.to_owned(),
            )
        }),
        connect,
    })
}
async fn udp_associate(
    mut control: TcpStream,
    client: SocketAddr,
    req: &Request,
) -> io::Result<()> {
    use tokio::net::UdpSocket;
    let requested = req.host.parse::<std::net::IpAddr>().ok().map(|ip|ip.to_canonical());
    if requested.is_some_and(|ip| !ip.is_unspecified() && ip != client.ip()) || requested.is_none()
    {
        control.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(invalid("SOCKS UDP client address mismatch"));
    }
    let local=canonical(control.local_addr()?);
    let socket=UdpSocket::bind(SocketAddr::new(local.ip(),0)).await?;
    #[cfg(all(target_os = "linux", feature = "gateway"))]
    if crate::gateway::active() {crate::gateway::mark(crate::socket::handle(&socket))?;}
    // Preserve bursts that arrive while the SOCKS relay is waiting to run.
    let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(crate::udp_batch::RECEIVE_BUFFER);
    let mut ready=vec![5,0,0];
    match local.ip() {
        std::net::IpAddr::V4(ip)=>{ready.push(1);ready.extend(ip.octets());}
        std::net::IpAddr::V6(ip)=>{ready.push(4);ready.extend(ip.octets());}
    }
    ready.extend(socket.local_addr()?.port().to_be_bytes());
    control.write_all(&ready).await?;
    let (mut hub, mut returned) = crate::udp::Hub::socks();
    let mut buffer = vec![0; 65535];
    let mut byte = [0; 1];
    let mut peer = (req.port != 0).then_some(SocketAddr::new(client.ip(), req.port));
    let net = Arc::new(SystemNet);
    loop {
        tokio::select! {
            closed=control.read(&mut byte)=>{closed?;return Ok(())},
            packet=socket.recv_from(&mut buffer)=>{
                let(n,addr)=packet?;let addr=canonical(addr);
                if addr.ip()!=client.ip() || peer.is_some_and(|p|p!=addr){continue}
                if n<7 || buffer[..3]!=[0,0,0]{continue}
                let Some(cfg)=crate::control::config() else{continue};
                if buffer[3]==4 && n>=22 {
                    let ip=std::net::Ipv6Addr::from(<[u8;16]>::try_from(&buffer[4..20]).unwrap());
                    let port=u16::from_be_bytes([buffer[20],buffer[21]]);
                    if port==0 || ip.is_unspecified() || ip.is_multicast() || !cfg.ipv6{continue}
                    peer=Some(addr);
                    let src=transport_v6(addr);
                    hub.send_v6(src,std::net::SocketAddrV6::new(ip,port,0,0),&buffer[22..n],&cfg,net.clone(),65535);
                    continue;
                }
                let(host,ip,offset)=match buffer[3]{
                    1 if n>=10=>(None,Ipv4Addr::new(buffer[4],buffer[5],buffer[6],buffer[7]),8),
                    3=>{let end=5+usize::from(buffer[4]);if n<end+2{continue}
                        let Ok(host)=std::str::from_utf8(&buffer[5..end])else{continue};
                        if !crate::config::valid_server(host){continue}
                        let ip=match cfg.hosts.ipv4(host){
                            Some(ips)=>ips.first().copied(),
                            None=>timeout(Duration::from_secs(4),net.resolve(host)).await.ok().and_then(Result::ok).and_then(|ips|ips.first().copied()),
                        };let Some(ip)=ip else{continue};(Some(host),ip,end)
                    }
                    _=>continue
                };
                let port=u16::from_be_bytes([buffer[offset],buffer[offset+1]]);
                if port==0 || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast(){continue}
                peer=Some(addr);
                hub.send_named(Flow{src:transport_v4(addr),dst:SocketAddrV4::new(ip,port)},&buffer[offset+2..n],&cfg,net.clone(),host);
            },
            _=hub.resume_v4(&net)=>{},
            Some(frame)=returned.recv()=>{if let Some(addr)=peer{socket.send_to(&frame,addr).await?;}},
        }
    }
}
#[cfg(all(target_os = "linux", feature = "gateway"))]
pub(crate) async fn explicit_listener(listener: TcpListener, policy: tokio::sync::watch::Receiver<Arc<Policy>>, socks:bool) -> io::Result<()> {
    let limit=Arc::new(tokio::sync::Semaphore::new(crate::socket::flow_limit()));
    loop {
        let permit = limit.clone().acquire_owned().await.unwrap();
        let (stream,addr) = crate::gateway::accept(&listener).await?;
        let src = canonical(addr);
        let policy = policy.borrow().clone();
        if !policy.admitted(src.ip()) { continue }
        tokio::spawn(async move {
            let _permit=permit;
            let mut first=[0];
            if matches!(timeout(Duration::from_secs(10),stream.peek(&mut first)).await,Ok(Ok(1))) && (first[0]==5)==socks {
                let _ = serve(stream,src,policy).await;
            }
        });
    }
}

async fn serve(mut client: TcpStream, src: SocketAddr, policy: Arc<Policy>) -> io::Result<()> {
    let auth = if policy.skip_auth.iter().any(|n|n.contains(&src.ip())) {
        &[][..]
    } else {
        &policy.auth
    };
    let req = timeout(Duration::from_secs(10), request(&mut client, auth)).await??;
    let local = client.local_addr()?;
    let mut facts = crate::flow_context::Facts::new(
        src.into(),
        local,
        false,
        if req.socks { "Socks5" } else { "HTTP" },
    );
    facts.port = local.port();
    facts.user.clone_from(&req.user);
    let cfg = crate::control::config().ok_or(invalid("no active profile"))?;
    tokio::select! {
        biased;
        _ = cfg.retired.cancelled() => Ok(()),
        result = async {
            #[cfg(windows)]
            if cfg.record_process && (!req.socks || req.connect) {
                facts.prepare_tcp_owner().await;
            }
            facts.scope(serve_request(client, src, req, cfg.clone(), &SystemNet)).await
        } => result,
    }
}

// 两个地址族独立超时，一边没有记录、出错或超时都不丢掉另一边的结果。
async fn destination_addresses(
    network: &impl Network,
    req: &Request,
    ipv6: bool,
    pinned: Option<&[IpAddr]>,
) -> io::Result<Vec<SocketAddr>> {
    let endpoint = |ip| SocketAddr::new(ip, req.port);
    if let Some(ips) = pinned {
        let mut addresses: Vec<_> = ips
            .iter()
            .copied()
            .filter(|ip| ipv6 || ip.is_ipv4())
            .map(endpoint)
            .collect();
        if addresses.is_empty() {
            return Err(invalid("no usable hosts address"));
        }
        addresses.sort_by_key(SocketAddr::is_ipv6);
        return Ok(addresses);
    }
    let budget = Duration::from_secs(8);
    let (v4, v6) = tokio::join!(timeout(budget, network.resolve(&req.host)), async {
        if ipv6 {
            timeout(budget, network.resolve6(&req.host)).await
        } else {
            Ok(Ok(Vec::new()))
        }
    });
    let v4 = v4.map_err(io::Error::from).and_then(|result| result);
    let v6 = v6.map_err(io::Error::from).and_then(|result| result);
    let mut addresses: Vec<_> = v4.iter().flatten().map(|&ip| endpoint(ip.into())).collect();
    addresses.extend(v6.iter().flatten().map(|&ip| endpoint(ip.into())));
    if addresses.is_empty() {
        v4?;
        v6?;
        return Err(invalid("no destination address"));
    }
    Ok(addresses)
}

// 混合端口优先保留域名。只有 IP 规则、直连、mesh 或显式 hosts 地址需要本地取址。
async fn route_request(
    cfg: &Config,
    network: &impl Network,
    peer: SocketAddr,
    req: &Request,
    candidates: &mut Vec<SocketAddr>,
) -> io::Result<(SocketAddr, Decision)> {
    let src = transport_v4(peer);
    let host = req.host.as_str();
    let http = req
        .http
        .as_ref()
        .map(|(ua, url)| (ua.as_str(), url.as_str()));
    let literal = host.parse::<IpAddr>().ok();
    let select = |dst: SocketAddr, available| match dst {
        SocketAddr::V4(addr) => {
            cfg.decide_http(src, addr, false, host, http, literal.is_some(), available)
        }
        SocketAddr::V6(addr) if cfg.ipv6 => Some(cfg.decide_v6_http(
            transport_v6(peer),
            addr,
            false,
            host,
            http,
            literal.is_some(),
        )),
        SocketAddr::V6(_) => Some(Target::Reject.into()),
    };
    if let Some(ip) = literal {
        let dst = SocketAddr::new(ip, req.port);
        return Ok((
            dst,
            select(dst, true).ok_or(invalid("unresolved route target"))?,
        ));
    }

    let pending = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, req.port);
    let pinned = cfg.hosts.get(host);
    let without_ip = |decision: &Decision| match decision.target {
        Target::Proxy(i) => !cfg.proxies[i].kind.is_mesh() && pinned.is_none(),
        other => other.rejects(),
    };
    let decision = match select(pending.into(), false) {
        Some(d) if without_ip(&d) => return Ok((pending.into(), d)),
        other => other,
    };

    let started = std::time::Instant::now();
    let resolved = destination_addresses(network, req, cfg.ipv6, pinned).await;
    if crate::observe::log_enabled("debug") {
        let outcome = match &resolved {
            Ok(addresses) => format!("{addresses:?}"),
            Err(err) => err.kind().to_string(),
        };
        crate::observe::log(
            "debug",
            &format!(
                "[DNS] {host} · 混合端口 · {outcome} · {} ms",
                started.elapsed().as_millis()
            ),
        );
    }
    match resolved {
        Ok(mut addresses) => {
            let decision = decision
                .or_else(|| cfg.decide_resolved_http(peer, &mut addresses, host, http))
                .ok_or(invalid("unresolved route target"))?;
            let dst = addresses[0];
            if decision.target == Target::Direct && addresses.len() > 1 {
                // 顺序拨号时第二次就试 IPv6，避免多条不通的 A 耗尽连接时限。
                if let Some(i) = addresses
                    .iter()
                    .position(SocketAddr::is_ipv6)
                    .filter(|&i| i > 1)
                {
                    addresses[1..=i].rotate_right(1);
                }
                *candidates = addresses;
            }
            Ok((dst, decision))
        }
        // 查不到地址时仅跳过需要 IP 的规则，后面的域名规则仍可选择代理或拒绝。
        Err(err) => decision
            .or_else(|| cfg.decide_unresolved(src, pending, host, http))
            .filter(without_ip)
            .map(|d| (pending.into(), d))
            .ok_or(err),
    }
}

async fn serve_request(
    mut client: TcpStream,
    peer: SocketAddr,
    req: Request,
    cfg: Arc<Config>,
    network: &impl Network,
) -> io::Result<()> {
    if req.socks && !req.connect {
        return udp_associate(client, peer, &req).await;
    }
    if !crate::config::valid_server(&req.host) {
        return Err(invalid("invalid destination hostname"));
    }
    let src = transport_v4(peer);
    let inbound = if req.socks { "Socks5" } else { "HTTP" };
    let mut candidates = Vec::new();
    let (dst, decision) = match route_request(&cfg, network, peer, &req, &mut candidates).await {
        Ok(route) => route,
        Err(err) => {
            crate::observe::log(
                "warning",
                &format!("[DNS] {inbound} {}:{} · {err}", req.host, req.port),
            );
            if req.socks {
                client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            } else {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await?;
            }
            return Err(err);
        }
    };
    let target = decision.target;
    if target.rejects() {
        if req.socks {
            client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        } else {
            client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await?;
        }
        return Ok(());
    }
    if let Target::Proxy(index) = target {
        let proxy = &cfg.proxies[index];
        if req.connect && proxy.smux.is_none()
            && proxy.kind.is_mesh()
        {
            let (traffic, mut stop) = crate::observe::Traffic::addresses(
                peer, dst, &cfg, decision, inbound, &req.host, "tcp",
            );
            let mut client = crate::observe::Metered::tracked(client, traffic).prefixed(req.early);
            let (dst, v6) = crate::relay::hop_target(dst.ip(), dst.port());
            let flow = Flow { src, dst };
            let connect = crate::relay::connect_mesh(
                &cfg, index, network, flow, Some(v6.as_deref().unwrap_or(&req.host)),
            );
            let accepted = async {
                let (mut remote, _registration) = match timeout(Duration::from_secs(10), connect).await.map_err(io::Error::from).and_then(|r| r) {
                    Ok(connected) => connected,
                    Err(err) => {
                        crate::observe::log("warning", &format!("{inbound} {}:{} via {}: {err}", req.host, req.port, proxy.name));
                        let response: &[u8] = if req.socks { &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0] }
                            else { b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n" };
                        client.reply(response).await?;
                        return Err(err);
                    }
                };
                let response: &[u8] = if req.socks { &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0] }
                    else { b"HTTP/1.1 200 Connection established\r\n\r\n" };
                client.reply(response).await?;
                tokio::io::copy_bidirectional(&mut client, &mut remote).await.map(|_| ())
            };
            return tokio::select! { result = accepted => result, _ = &mut stop => Ok(()) };
        }
    }
    if req.socks {
        client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    } else if req.connect {
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
    }
    let relay = relay_selected(
        client,
        src,
        dst,
        &cfg,
        network,
        decision,
        inbound,
        &req.host,
        true,
        req.early,
    );
    if !candidates.is_empty() {
        crate::relay::CANDIDATES.scope(candidates, relay).await
    } else {
        relay.await
    }
}

pub async fn listen(listener: TcpListener, policy: tokio::sync::watch::Receiver<Arc<Policy>>) {
    let mut jobs = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            result=listener.accept()=>{
                let Ok((client,src))=result else {break};
                let src=canonical(src);
                if jobs.len()>=192 {continue;}
                let policy=policy.borrow().clone();
                if !policy.admitted(src.ip()) {continue;}
                jobs.spawn(serve(client,src,policy));
            }
            _=jobs.join_next(),if !jobs.is_empty()=>{}
        }
    }
}
#[derive(Clone, Copy, PartialEq)]
pub enum DelayMode {
    Tcp,
    Full,
    Unified,
}
impl DelayMode {
    pub fn parse(mode: &str, unified: bool) -> Self {
        match mode {
            "tcping" => Self::Tcp,
            "url" => Self::Unified,
            "url-full" => Self::Full,
            _ if unified => Self::Unified,
            _ => Self::Full,
        }
    }
}

pub async fn measure(cfg: Arc<Config>, target: Target, address: &str, mode: DelayMode,
                     expected: Option<&[(u16, u16)]>, budget: Duration) -> io::Result<u64> {
    measure_path(cfg,target,address,mode,expected,budget,None).await
}
pub(crate) async fn measure_path(cfg:Arc<Config>,target:Target,address:&str,mode:DelayMode,expected:Option<&[(u16,u16)]>,budget:Duration,probe:Option<crate::chain_health::Probe>)->io::Result<u64>{
    use crate::speed_http::{Client, Payload, Route};
    use tokio::time::{Instant, timeout_at};
    let url = url::Url::parse(address).map_err(|_| invalid("invalid test URL"))?;
    let start = Instant::now();
    let deadline = start + budget;
    let elapsed = |start: Instant| start.elapsed().as_millis().max(1) as u64;
    if mode == DelayMode::Tcp {
        let (host, port) = match target {
            Target::Proxy(i) => (cfg.proxies[i].server.as_str(), cfg.proxies[i].dial_port()?),
            Target::Direct => (url.host_str().ok_or(invalid("missing test host"))?,
                               url.port_or_known_default().ok_or(invalid("invalid test port"))?),
            _ => return Err(invalid("rejected")),
        };
        timeout_at(deadline,crate::relay::dial_host(&cfg,&SystemNet,host,port)).await??;
        return Ok(elapsed(start));
    }
    let mut client = timeout_at(deadline, Client::open_path(&Route { cfg, target }, &url,probe)).await??;
    let headers = http::HeaderMap::new();
    let first = timeout_at(deadline, client.send(&url, http::Method::HEAD, &headers, Payload::Data(bytes::Bytes::new()))).await??;
    let mut code = first.status().as_u16();
    let mut ms = elapsed(start);
    let closes = first.headers().get_all(http::header::CONNECTION).iter().filter_map(|v| v.to_str().ok())
        .any(|s| s.split(',').any(|v| v.trim().eq_ignore_ascii_case("close")));
    drop(first);
    if mode == DelayMode::Unified && !closes {
        let warm = Instant::now();
        if let Ok(Ok(reply)) = timeout_at(deadline, client.send(&url, http::Method::HEAD, &headers, Payload::Data(bytes::Bytes::new()))).await {
            code = reply.status().as_u16();
            ms = elapsed(warm);
        }
    }
    if expected.is_some_and(|ranges| !ranges.is_empty() && !ranges.iter().any(|&(a,b)| (a..=b).contains(&code))) {
        return Err(invalid("latency test HTTP status"));
    }
    Ok(ms)
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[derive(Clone, Copy)]
    enum Dns {
        Forbidden,
        OnlyV6,
        Dual,
        StalledV4,
        Missing,
    }
    impl Network for Dns {
        fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
            Ok(())
        }
        fn protect_to(&self, _: crate::socket::Handle, ip: IpAddr) -> io::Result<()> {
            if matches!(self, Self::Dual) && ip.is_ipv4() {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            Ok(())
        }
        async fn resolve(&self, _: &str) -> io::Result<Vec<Ipv4Addr>> {
            match self {
                Self::Forbidden => panic!("unexpected local A query"),
                Self::OnlyV6 => Ok(vec![]),
                Self::Dual => Ok(vec![Ipv4Addr::LOCALHOST]),
                Self::StalledV4 => std::future::pending().await,
                Self::Missing => Err(invalid("no A")),
            }
        }
        async fn resolve6(&self, _: &str) -> io::Result<Vec<std::net::Ipv6Addr>> {
            match self {
                Self::Forbidden => panic!("unexpected local AAAA query"),
                Self::OnlyV6 | Self::StalledV4 => Ok(vec!["2001:db8::1".parse().unwrap()]),
                Self::Dual => Ok(vec![std::net::Ipv6Addr::LOCALHOST]),
                Self::Missing => Err(invalid("no AAAA")),
            }
        }
    }

    fn profile(policy: &str, port: u16) -> Arc<Config> {
        let yaml = format!(
            "proxies:
  - {{name: node, type: vless, server: 127.0.0.1, port: {port}, uuid: '00112233-4455-6677-8899-aabbccddeeff'}}
proxy-groups: [{{name: GLOBAL, type: select, proxies: [node]}}]
{policy}"
        );
        Arc::new(Config::parse(yaml.as_bytes()).unwrap())
    }

    fn example() -> Request {
        Request {
            host: "only6.invalid".into(),
            port: 443,
            connect: true,
            socks: false,
            user: String::new(),
            http: None,
            early: vec![],
        }
    }

    async fn route(policy: &str, dns: Dns) -> io::Result<(SocketAddr, Decision)> {
        let cfg = profile(policy, 8443);
        route_request(
            &cfg,
            &dns,
            "127.0.0.1:12345".parse().unwrap(),
            &example(),
            &mut Vec::new(),
        )
        .await
    }

    #[tokio::test]
    async fn proxy_by_name_skips_local_dns() {
        for policy in [
            "mode: global",
            "rules: ['DOMAIN,only6.invalid,node','MATCH,REJECT']",
        ] {
            let (dst, decision) = route(policy, Dns::Forbidden).await.unwrap();
            assert!(matches!(decision.target, Target::Proxy(0)));
            assert!(dst.ip().is_unspecified());
        }
        let (_, denied) = route("rules: ['MATCH,REJECT']", Dns::Forbidden)
            .await
            .unwrap();
        assert!(denied.target.rejects());
    }

    #[tokio::test]
    async fn ipv6_only_domains_obey_ip_rules_without_becoming_literals() {
        let rules = "rules: ['IP-CIDR6,2001:db8::/32,REJECT,no-resolve',
                             'IP-CIDR6,2001:db8::/32,DIRECT','MATCH,REJECT']";
        let (dst, decision) = route(rules, Dns::OnlyV6).await.unwrap();
        assert!(matches!(decision.target, Target::Direct));
        assert_eq!(dst.to_string(), "[2001:db8::1]:443");
        assert!(route("ipv6: false\nmode: direct", Dns::OnlyV6)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn dual_stack_matches_rules_in_order_across_both_families() {
        let rules = "rules: ['IP-CIDR6,::1/128,node','IP-CIDR,127.0.0.0/8,REJECT','MATCH,DIRECT']";
        let (dst, decision) = route(rules, Dns::Dual).await.unwrap();
        assert!(matches!(decision.target, Target::Proxy(0)));
        assert_eq!(dst.to_string(), "[::1]:443");
        let (_, decision) = route(&format!("ipv6: false\n{rules}"), Dns::Dual)
            .await
            .unwrap();
        assert!(decision.target.rejects());
    }

    #[tokio::test]
    async fn direct_candidates_respect_sub_rules_and_try_both_families_early() {
        let hosts = "hosts: {only6.invalid: ['192.0.2.1', '192.0.2.2', '2001:db8::1']}";
        let sub = "sub-rules: {local: ['IP-CIDR6,::/0,REJECT','MATCH,DIRECT']}
rules: ['SUB-RULE,(IP-CIDR,192.0.2.0/24),local','MATCH,REJECT']";
        for (policy, expected) in [
            (
                "mode: direct",
                vec!["192.0.2.1:443", "[2001:db8::1]:443", "192.0.2.2:443"],
            ),
            (sub, vec!["192.0.2.1:443", "192.0.2.2:443"]),
        ] {
            let cfg = profile(&format!("{hosts}\n{policy}"), 8443);
            let mut candidates = Vec::new();
            let peer = "127.0.0.1:12345".parse().unwrap();
            let (_, decision) =
                route_request(&cfg, &Dns::Forbidden, peer, &example(), &mut candidates)
                    .await
                    .unwrap();
            assert!(matches!(decision.target, Target::Direct));
            assert_eq!(
                candidates
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }

    /// no-resolve 的 IP 规则排在触发解析那条之后时，和要解析的规则一样在全部已解析地址里挑命中的（双栈）；排在前面时不拿 IP 比
    #[tokio::test]
    async fn no_resolve_after_resolution_matches_across_both_families() {
        let hosts = "hosts: {only6.invalid: ['192.0.2.1', '2001:db8::1']}";
        for (rules, dst) in [
            (
                "rules: ['IP-CIDR,198.51.100.0/24,REJECT','IP-CIDR6,2001:db8::/32,DIRECT,no-resolve','MATCH,REJECT']",
                "[2001:db8::1]:443",
            ),
            (
                "rules: ['IP-CIDR6,2001:db8::/32,REJECT,no-resolve','IP-CIDR,198.51.100.0/24,REJECT','MATCH,DIRECT']",
                "192.0.2.1:443",
            ),
        ] {
            let cfg = profile(&format!("{hosts}\n{rules}"), 8443);
            let peer = "127.0.0.1:12345".parse().unwrap();
            let (got, decision) = route_request(&cfg, &Dns::Forbidden, peer, &example(), &mut Vec::new())
                .await
                .unwrap();
            assert!(matches!(decision.target, Target::Direct), "{rules}");
            assert_eq!(got.to_string(), dst, "{rules}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_a_query_does_not_discard_aaaa() {
        let (dst, _) = route("mode: direct", Dns::StalledV4).await.unwrap();
        assert_eq!(dst.to_string(), "[2001:db8::1]:443");
    }

    #[tokio::test]
    async fn failed_ip_lookup_keeps_domain_rules_and_pinned_hosts() {
        let rules = "rules: ['IP-CIDR,0.0.0.0/0,REJECT','DOMAIN,only6.invalid,node']";
        let (_, decision) = route(rules, Dns::Missing).await.unwrap();
        assert!(matches!(decision.target, Target::Proxy(0)));
        assert!(route("mode: direct", Dns::Missing).await.is_err());
        let (dst, _) = route(
            "mode: global\nhosts: {only6.invalid: '2001:db8::1'}",
            Dns::Forbidden,
        )
        .await
        .unwrap();
        assert_eq!(dst.to_string(), "[2001:db8::1]:443");
    }

    async fn exchange(cfg: Arc<Config>, dns: Dns, input: &str) -> (String, io::Result<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut client, peer) = listener.accept().await.unwrap();
        app.write_all(input.as_bytes()).await.unwrap();
        app.shutdown().await.unwrap();
        let req = request(&mut client, &[]).await.unwrap();
        let result = serve_request(client, peer, req, cfg, &dns).await;
        let mut reply = String::new();
        app.read_to_string(&mut reply).await.unwrap();
        (reply, result)
    }

    #[tokio::test]
    async fn connect_and_plain_http_send_the_domain_to_vless() -> io::Result<()> {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (policy, dns, request, port, payload) in [
            (
                "mode: global",
                Dns::Forbidden,
                "CONNECT only6.invalid:443 HTTP/1.1\r\n\r\nhello",
                443,
                "hello",
            ),
            (
                "rules: ['IP-CIDR6,2001:db8::/32,node','MATCH,REJECT']",
                Dns::OnlyV6,
                "GET http://only6.invalid/path?q=6 HTTP/1.1\r\nHost: only6.invalid\r\n\r\n",
                80,
                "GET /path?q=6 HTTP/1.1\r\nHost: only6.invalid\r\nConnection: close\r\n\r\n",
            ),
        ] {
            let node = TcpListener::bind("127.0.0.1:0").await?;
            let cfg = profile(policy, node.local_addr()?.port());
            let peer = async {
                let (mut wire, _) = node.accept().await?;
                let mut header = [0; 19];
                wire.read_exact(&mut header).await?;
                assert_eq!(&header[17..], &[0, 1]); // 无附加数据，TCP
                assert_eq!(wire.read_u16().await?, port);
                assert_eq!(wire.read_u8().await?, 2); // VLESS 域名地址
                let mut name = vec![0; wire.read_u8().await? as usize];
                wire.read_exact(&mut name).await?;
                assert_eq!(name, b"only6.invalid");
                let mut body = vec![0; payload.len()];
                wire.read_exact(&mut body).await?;
                assert_eq!(body, payload.as_bytes());
                wire.write_all(b"\0\0ok").await
            };
            let ((reply, result), accepted) = timeout(Duration::from_secs(5), async {
                tokio::join!(exchange(cfg, dns, request), peer)
            })
            .await?;
            accepted?;
            result?;
            assert_eq!(
                reply,
                if port == 443 {
                    "HTTP/1.1 200 Connection established\r\n\r\nok"
                } else {
                    "ok"
                }
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn direct_retries_ipv6_after_ipv4_refusal() -> io::Result<()> {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let origin = TcpListener::bind("[::1]:0").await?;
        let port = origin.local_addr()?.port();
        let request = format!("GET http://only6.invalid:{port}/ HTTP/1.1\r\n\r\n");
        let cfg = profile("mode: direct\ntcp-concurrent: false", 8443);
        let server = async {
            let (mut wire, _) = origin.accept().await?;
            let mut body = String::new();
            wire.read_to_string(&mut body).await?;
            assert!(body.starts_with("GET / HTTP/1.1\r\n"));
            wire.write_all(b"via IPv6").await
        };
        let ((reply, result), accepted) = timeout(Duration::from_secs(5), async {
            tokio::join!(exchange(cfg, Dns::Dual, &request), server)
        })
        .await?;
        accepted?;
        result?;
        assert_eq!(reply, "via IPv6");
        Ok(())
    }

    #[tokio::test]
    async fn failures_log_the_original_destination() {
        use crate::observe;
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let input = "CONNECT only6.invalid:443 HTTP/1.1\r\n\r\n";
        observe::logging(true);
        let (reply, lookup) = exchange(profile("mode: direct", 8443), Dns::Missing, input).await;
        let (_, dial) = exchange(profile("mode: global", 8443), Dns::Dual, input).await;
        observe::logging(false);
        assert!(lookup.is_err());
        assert!(reply.starts_with("HTTP/1.1 502"));
        assert_eq!(dial.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        let events = observe::events();
        let warnings: Vec<_> = events
            .as_array()
            .unwrap()
            .iter()
            .map(|e| &e["data"]["data"])
            .filter(|e| e["LogLevel"] == "warning")
            .filter_map(|e| e["Payload"].as_str())
            .collect();
        assert!(warnings
            .iter()
            .any(|m| m.contains("[DNS] HTTP only6.invalid:443")));
        assert!(warnings
            .iter()
            .any(|m| m.contains("only6.invalid:443 经 node")));
    }
}

#[cfg(test)]
mod delay_tests {
    use super::*;
    #[tokio::test]
    async fn unified_and_full_use_the_same_heads_and_different_clocks() {
        let origin=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).await.unwrap();
        let url=format!("http://{}/test",origin.local_addr().unwrap());
        let cfg=Arc::new(Config::parse(b"rules: ['MATCH,DIRECT']").unwrap());
        let server=tokio::spawn(async move{
            for count in [1,2] {
                let (mut socket,_)=origin.accept().await.unwrap();
                for i in 0..count {
                    let mut head=Vec::new();
                    while !head.ends_with(b"\r\n\r\n"){head.push(socket.read_u8().await.unwrap());}
                    assert!(head.starts_with(b"HEAD /test HTTP/1.1\r\n"));
                    tokio::time::sleep(Duration::from_millis(if i==0{210}else{70})).await;
                    socket.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
                }
            }
        });
        let cold=measure(cfg.clone(),Target::Direct,&url,DelayMode::Full,None,Duration::from_secs(3)).await.unwrap();
        let warm=measure(cfg,Target::Direct,&url,DelayMode::Unified,None,Duration::from_secs(3)).await.unwrap();
        server.await.unwrap();
        assert!(cold>=200 && warm>=65 && cold>warm+75,"cold={cold} warm={warm}");
    }
}
