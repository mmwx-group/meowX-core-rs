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
            Some(frame)=returned.recv()=>{if let Some(addr)=peer{socket.send_to(&frame,addr).await?;}},
        }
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
    facts.scope(serve_request(client, src, req)).await
}

// 混合端口优先保留域名。只有 IP 规则、直连、mesh 或显式 hosts 地址需要本地取址。
async fn route_request(
    cfg: &Config,
    network: &impl Network,
    peer: SocketAddr,
    req: &Request,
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
    let resolved = timeout(Duration::from_secs(8), async {
        if let Some(ips) = pinned {
            return ips
                .iter()
                .copied()
                .find(IpAddr::is_ipv4)
                .or_else(|| ips.first().copied().filter(|_| cfg.ipv6))
                .ok_or(invalid("no usable hosts address"));
        }
        let v4 = network.resolve(host).await;
        if let Ok(ips) = &v4 {
            if let Some(&ip) = ips.first() {
                return Ok(IpAddr::V4(ip));
            }
        }
        if cfg.ipv6 {
            if let Some(&ip) = network.resolve6(host).await?.first() {
                return Ok(IpAddr::V6(ip));
            }
        }
        v4?;
        Err(invalid("no destination address"))
    })
    .await
    .map_err(io::Error::from)
    .and_then(|r| r);
    if crate::observe::log_enabled("debug") {
        let outcome = match &resolved {
            Ok(ip) => ip.to_string(),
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
        Ok(ip) => {
            let dst = SocketAddr::new(ip, req.port);
            let decision = decision
                .or_else(|| select(dst, true))
                .ok_or(invalid("unresolved route target"))?;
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

async fn serve_request(mut client: TcpStream, peer: SocketAddr, req: Request) -> io::Result<()> {
    let cfg = crate::control::config().ok_or(invalid("no active profile"))?;
    if req.socks && !req.connect {
        return udp_associate(client, peer, &req).await;
    }
    if !crate::config::valid_server(&req.host) {
        return Err(invalid("invalid destination hostname"));
    }
    let src = transport_v4(peer);
    let inbound = if req.socks { "Socks5" } else { "HTTP" };
    let (dst, decision) = match route_request(&cfg, &SystemNet, peer, &req).await {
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
                &cfg, index, &SystemNet, flow, Some(v6.as_deref().unwrap_or(&req.host)),
            );
            let accepted = async {
                let (mut remote, _registration) = match timeout(Duration::from_secs(10), connect).await.map_err(io::Error::from).and_then(|r| r) {
                    Ok(connected) => connected,
                    Err(err) => {
                        crate::observe::log("warning", &format!("{inbound} via {}: {err}", proxy.name));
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
    relay_selected(
        client,
        src,
        dst,
        &cfg,
        &SystemNet,
        decision,
        inbound,
        &req.host,
        true,
        req.early,
    )
    .await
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
        Missing,
    }
    impl Network for Dns {
        fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
            unreachable!()
        }
        async fn resolve(&self, _: &str) -> io::Result<Vec<Ipv4Addr>> {
            match self {
                Self::Forbidden => panic!("unexpected local A query"),
                Self::OnlyV6 => Ok(vec![]),
                Self::Missing => Err(invalid("no A")),
            }
        }
        async fn resolve6(&self, _: &str) -> io::Result<Vec<std::net::Ipv6Addr>> {
            match self {
                Self::Forbidden => panic!("unexpected local AAAA query"),
                Self::OnlyV6 => Ok(vec!["2001:db8::1".parse().unwrap()]),
                Self::Missing => Err(invalid("no AAAA")),
            }
        }
    }

    async fn route(policy: &str, dns: Dns) -> io::Result<(SocketAddr, Decision)> {
        let yaml = format!(
            "proxies:
  - {{name: node, type: vless, server: 127.0.0.1, port: 8443, uuid: '00112233-4455-6677-8899-aabbccddeeff'}}
proxy-groups: [{{name: GLOBAL, type: select, proxies: [node]}}]
{policy}"
        );
        let cfg = Config::parse(yaml.as_bytes()).unwrap();
        let req = Request {
            host: "only6.invalid".into(),
            port: 443,
            connect: true,
            socks: false,
            user: String::new(),
            http: None,
            early: vec![],
        };
        route_request(&cfg, &dns, "127.0.0.1:12345".parse().unwrap(), &req).await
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
