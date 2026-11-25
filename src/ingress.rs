use crate::{
    config::{invalid, Config, Target},
    nat::Flow,
    relay::{relay_selected, Network},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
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
        #[cfg(target_os="android")]
        if let Some(p)=crate::android::underlying(){return p.resolve6(host).await;}
        Ok(tokio::net::lookup_host((host,0)).await?.filter_map(|s|match s.ip(){std::net::IpAddr::V6(v)=>Some(v),_=>None}).collect())
    }
    async fn resolve(&self, host: &str) -> io::Result<Vec<Ipv4Addr>> {
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        if let Some(ips) = crate::control::config().and_then(|cfg| cfg.hosts.ipv4(host)) {
            return Ok(ips);
        }
        #[cfg(target_os = "android")]
        if let Some(p) = crate::android::underlying() {
            return p.resolve(host).await;
        }
        Ok(tokio::net::lookup_host((host, 0))
            .await?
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
pub struct Policy {
    pub auth: Vec<String>,
    pub allow_local: bool,
}
struct Request {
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
    let mut creds = false;
    let mut forwarded = String::new();
    for h in lines {
        let (k, v) = h.split_once(':').ok_or(invalid("invalid HTTP header"))?;
        if k.eq_ignore_ascii_case("Proxy-Authorization") {
            if let Some((scheme, token)) = v.trim().split_once(' ') {
                creds = scheme.eq_ignore_ascii_case("basic")
                    && STANDARD
                        .decode(token)
                        .ok()
                        .is_some_and(|b| auth.iter().any(|a| a.as_bytes() == b));
            }
        } else if !k.eq_ignore_ascii_case("Proxy-Connection") {
            forwarded.push_str(h);
            forwarded.push_str("\r\n");
        }
    }
    if !auth.is_empty() && !creds {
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
    client: SocketAddrV4,
    req: &Request,
) -> io::Result<()> {
    use tokio::net::UdpSocket;
    let requested = req.host.parse::<Ipv4Addr>().ok();
    if requested.is_some_and(|ip| !ip.is_unspecified() && ip != *client.ip()) || requested.is_none()
    {
        control.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(invalid("SOCKS UDP client address mismatch"));
    }
    let std::net::SocketAddr::V4(local) = control.local_addr()? else {
        return Err(invalid("expected IPv4 mixed listener"));
    };
    let socket = UdpSocket::bind(SocketAddrV4::new(*local.ip(), 0)).await?;
    let mut ready = vec![5, 0, 0, 1];
    ready.extend(local.ip().octets());
    ready.extend(socket.local_addr()?.port().to_be_bytes());
    control.write_all(&ready).await?;
    let (mut hub, mut returned) = crate::udp::Hub::socks();
    let mut buffer = vec![0; 65535];
    let mut byte = [0; 1];
    let mut peer = (req.port != 0).then_some(SocketAddrV4::new(*client.ip(), req.port));
    let net = Arc::new(SystemNet);
    loop {
        tokio::select! {
            closed=control.read(&mut byte)=>{closed?;return Ok(())},
            packet=socket.recv_from(&mut buffer)=>{
                let(n,std::net::SocketAddr::V4(addr))=packet? else{continue};
                if addr.ip()!=client.ip() || peer.is_some_and(|p|p!=addr){continue}
                if n<7 || buffer[..3]!=[0,0,0]{continue}
                let Some(cfg)=crate::control::config() else{continue};
                if buffer[3]==4 && n>=22 {
                    let ip=std::net::Ipv6Addr::from(<[u8;16]>::try_from(&buffer[4..20]).unwrap());
                    let port=u16::from_be_bytes([buffer[20],buffer[21]]);
                    if port==0 || ip.is_unspecified() || ip.is_multicast() || !cfg.ipv6{continue}
                    peer=Some(addr);
                    let src=std::net::SocketAddrV6::new(addr.ip().to_ipv6_mapped(),addr.port(),0,0);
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
                hub.send_named(Flow{src:addr,dst:SocketAddrV4::new(ip,port)},&buffer[offset+2..n],&cfg,net.clone(),host);
            },
            Some(frame)=returned.recv()=>{if let Some(addr)=peer{socket.send_to(&frame,addr).await?;}},
        }
    }
}
async fn serve(mut client: TcpStream, src: SocketAddrV4, policy: Arc<Policy>) -> io::Result<()> {
    let auth = if src.ip().is_loopback() && policy.allow_local {
        &[][..]
    } else {
        &policy.auth
    };
    let req = timeout(Duration::from_secs(10), request(&mut client, auth)).await??;
    let cfg = crate::control::config().ok_or(invalid("no active profile"))?;
    if req.socks && !req.connect {
        return udp_associate(client, src, &req).await;
    }
    let v6=req.host.parse::<std::net::Ipv6Addr>().ok();
    let literal = req.host.parse::<Ipv4Addr>().ok();
    if literal.is_none() && !crate::config::valid_server(&req.host) {
        return Err(invalid("invalid destination hostname"));
    }
    let mut dst = SocketAddrV4::new(literal.unwrap_or(Ipv4Addr::UNSPECIFIED), req.port);
    let http = req
        .http
        .as_ref()
        .map(|(ua, url)| (ua.as_str(), url.as_str()));
    let select = |dst, available| {
        cfg.select_http(
            src,
            dst,
            false,
            &req.host,
            http,
            literal.is_some(),
            available,
        )
    };
    let mut target = select(dst, literal.is_some());
    let remote_name = |t| matches!(t, Some(Target::Proxy(i)) if matches!(cfg.proxies[i].kind, crate::config::Kind::Http | crate::config::Kind::Socks5 | crate::config::Kind::Ssh));
    if literal.is_none() && v6.is_none()
        && !matches!(target, Some(Target::Reject))
        && (!remote_name(target) || cfg.hosts.get(&req.host).is_some())
    {
        match timeout(Duration::from_secs(8), endpoint(&req.host, req.port)).await {
            Ok(Ok(real)) => {
                dst = real;
                target = select(dst, true);
            }
            _ => {
                // Failed DNS is not an address. Skip individual IP rules, preserving domain rules.
                target = cfg.select_unresolved(src, dst, &req.host, http);
                if (!remote_name(target) || cfg.hosts.get(&req.host).is_some())
                    && !matches!(target, Some(Target::Reject))
                {
                    if req.socks {
                        client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    } else {
                        client
                            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                            .await?;
                    }
                    return Err(invalid("proxy destination unavailable"));
                }
            }
        }
    }
    let target = if let Some(ip)=v6 {
        let local=std::net::SocketAddrV6::new(src.ip().to_ipv6_mapped(),src.port(),0,0);
        let remote=std::net::SocketAddrV6::new(ip,req.port,0,0);
        if cfg.ipv6 {cfg.select_v6(local,remote,false,&req.host)}else{Target::Reject}
    } else {target.ok_or(invalid("unresolved route target"))?};
    if matches!(target, Target::Reject) {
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
            && matches!(proxy.kind, crate::config::Kind::Wireguard | crate::config::Kind::Tailscale)
        {
            let flow = Flow { src, dst };
            let inbound = if req.socks { "Socks5" } else { "HTTP" };
            let (mut client, mut stop) = crate::observe::Metered::new(
                client, flow, &cfg, target, inbound, &req.host, req.early,
            );
            let connect = crate::relay::connect_mesh(&cfg, index, &SystemNet, flow, Some(&req.host));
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
        Flow { src, dst },
        &cfg,
        &SystemNet,
        target,
        if req.socks { "Socks5" } else { "HTTP" },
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
                let Ok((client,SocketAddr::V4(src)))=result else {break};
                if jobs.len()>=192 {continue;}
                let policy=policy.borrow().clone();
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
    let mut client = timeout_at(deadline, Client::open(&Route { cfg, target }, &url)).await??;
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
