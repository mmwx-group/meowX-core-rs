use crate::datagram::Codec;
use crate::{
    config::{invalid, Config, Kind, Proxy, Target},
    nat::Flow,
    transport::BoxStream,
};

/// 一个方向结束后，另一个方向连续这么久没有数据就结束整条连接（同 AnyTLS 那边和 Swift 内核的半关闭宽限）
pub(crate) const HALF_CLOSE_IDLE: Duration = Duration::from_secs(30);

/// 两个方向各自转发到结束，任一方向出错立即返回。一个方向正常结束（半关闭）后，另一个方向只要连续
/// HALF_CLOSE_IDLE 没有数据在走就结束；以前会无限期等下去——对端悄悄消失、Android 上又不开 keepalive 时，
/// 连接和它占的 fd 永远收不回。有数据就续期，所以「发完请求就关写端」的长下载不受影响。
/// 没有流量统计的内层连接（链式代理的前一跳）不加这个窗口，外层结束时它跟着结束。
pub(crate) async fn join_half_closed(
    session: Option<std::sync::Arc<crate::observe::Traffic>>,
    up: impl std::future::Future<Output = io::Result<()>>,
    down: impl std::future::Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let Some(session) = session else {
        tokio::try_join!(up, down)?;
        return Ok(());
    };
    tokio::pin!(up, down);
    let up_finished = tokio::select! {
        result = &mut up => { result?; true }
        result = &mut down => { result?; false }
    };
    let rest = async {
        if up_finished { down.await } else { up.await }
    };
    tokio::pin!(rest);
    let mut seen = session.transferred();
    loop {
        tokio::select! {
            result = &mut rest => return result,
            _ = tokio::time::sleep(HALF_CLOSE_IDLE) => {
                let now = session.transferred();
                if now == seen {
                    return Ok(());
                }
                seen = now;
            }
        }
    }
}

/// REJECT-DROP 把 TCP 连接挂多久再断。mihomo 是 12 × 默认 TCP 超时（5 秒）
const DROP_HOLD: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub(crate) enum Command<'a> {
    Tcp(Option<&'a str>),
    Udp(Codec, Option<&'a str>),
    MuxCarrier,
}

use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpSocket,
    time::timeout,
};

pub trait Network: Clone + Send + Sync + 'static {
    fn network_changes(&self) -> Option<tokio::sync::watch::Receiver<u64>> { None }
    fn overlay_for(&self, _flow: Flow) -> Option<String> {
        None
    }
    fn overlay_udp_for(&self, _flow:Flow)->Option<String>{None}
    fn protect(&self, fd: crate::socket::Handle) -> io::Result<()>;
    fn protect_to(&self,fd:crate::socket::Handle,ip:std::net::IpAddr)->io::Result<()>{
        #[cfg(all(target_os = "linux", feature = "gateway"))]
        if crate::gateway::active() {return self.protect(fd)}
        #[cfg(any(target_os="linux",windows))]
        if ip.is_loopback(){return Ok(())}
        let _=ip;self.protect(fd)
    }
    fn resolve6(&self, host:&str)->impl std::future::Future<Output=io::Result<Vec<std::net::Ipv6Addr>>>+Send {
        async move { Ok(tokio::net::lookup_host((host,0)).await?.filter_map(|s| match s.ip(){std::net::IpAddr::V6(v)=>Some(v),_=>None}).collect()) }
    }
    fn resolve(
        &self,
        host: &str,
    ) -> impl std::future::Future<Output = io::Result<Vec<Ipv4Addr>>> + Send;
}

pub(crate) async fn dial_address(net:&impl Network,addr:std::net::SocketAddr)->io::Result<tokio::net::TcpStream>{
    let sock=if addr.is_ipv4(){TcpSocket::new_v4()?}else{TcpSocket::new_v6()?};
    crate::socket::apply_keepalive(&sock);
    net.protect_to(crate::socket::handle(&sock),addr.ip())?;
    sock.connect(addr).await
}
/// 逐个尝试时，除最后一个外每个候选地址最多等这么久。以前没有单独的时限：第一个地址不通（黑洞）时
/// 会把外层 10 秒的握手预算耗光，后面的地址没机会试。
const ATTEMPT: Duration = Duration::from_secs(3);

tokio::task_local! {
    /// 混合端口和 Fake-IP 已按路由筛选的直连候选，保留端口以免其他拨号误用。
    pub(crate) static CANDIDATES: Vec<SocketAddr>;
}

/// 在一组候选地址里连上一个。`concurrent`（配置里的 tcp-concurrent）为真时同时连所有候选，先连上的那个
/// 胜出、其余放弃（同 mihomo 的 parallelDialContext）；否则按顺序逐个试。
pub(crate) async fn dial_any(
    net: &impl Network,
    addrs: &[std::net::SocketAddr],
    concurrent: bool,
) -> io::Result<tokio::net::TcpStream> {
    first_connected(addrs, concurrent, |addr| dial_address(net, addr)).await
}
/// dial_any 的选路逻辑，连接动作由调用方给出
pub(crate) async fn first_connected<T, F, Fut>(
    addrs: &[std::net::SocketAddr],
    concurrent: bool,
    dial: F,
) -> io::Result<T>
where
    F: Fn(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    use futures_util::{stream::FuturesUnordered, StreamExt};
    let mut last = invalid("no usable outbound endpoint");
    match addrs {
        [] => return Err(last),
        [only] => return dial(*only).await,
        _ => {}
    }
    if concurrent {
        let mut pending: FuturesUnordered<_> = addrs.iter().map(|addr| dial(*addr)).collect();
        while let Some(result) = pending.next().await {
            match result {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e,
            }
        }
        return Err(last);
    }
    for (index, addr) in addrs.iter().enumerate() {
        let attempt = dial(*addr);
        let result = if index + 1 < addrs.len() {
            timeout(ATTEMPT, attempt)
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")))
        } else {
            attempt.await
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}
/// 节点的地址（UDP、QUIC、WireGuard、链式第一跳、XHTTP 这些自己拨号的路径都从这里取）：主控指定的入口（本机固定）→
/// hosts → IP 字面量 → 节点解析（A；IPv6 开着时 A 解析不出再问 AAAA，同 [dial_host] 的 v4 优先）。IPv6 关着时只留 IPv4，
/// 字面量是 IPv6 时报错。顺序就是该先试的顺序，只取一个地址的路径取第一个。
pub(crate) async fn node_ips(
    cfg: &Config,
    server: &str,
    port: u16,
    net: &impl Network,
) -> io::Result<Vec<std::net::IpAddr>> {
    let host = server.trim_start_matches('[').trim_end_matches(']');
    if let Some(ips) = crate::panel::override_ips(host, port, cfg.ipv6) {
        return Ok(ips);
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if ip.is_ipv6() && !cfg.ipv6 {
            return Err(invalid("IPv6 disabled"));
        }
        return Ok(vec![ip]);
    }
    if let Some(ips) = cfg.hosts.get(host) {
        let ips: Vec<_> = ips.iter().copied().filter(|ip| ip.is_ipv4() || cfg.ipv6).collect();
        if !ips.is_empty() {
            return Ok(ips);
        }
    }
    let v4 = crate::dns::resolve_node_server(cfg, host, net).await;
    if let Ok(ips) = &v4 {
        if !ips.is_empty() {
            return Ok(ips.iter().copied().map(Into::into).collect());
        }
    }
    if cfg.ipv6 {
        let ips = crate::dns::resolve_node_server6(cfg, cfg.hosts.alias(host).unwrap_or(host), net).await?;
        if !ips.is_empty() {
            return Ok(ips.into_iter().map(Into::into).collect());
        }
    }
    v4?;
    Err(invalid("no proxy endpoint"))
}
pub(crate) async fn node_ip(cfg: &Config, server: &str, port: u16, net: &impl Network) -> io::Result<std::net::IpAddr> {
    node_ips(cfg, server, port, net).await?.into_iter().next().ok_or(invalid("no proxy endpoint"))
}
/// dialer-proxy 的出口节点按节点解析策略取址。仅 HTTP / SOCKS5 / SSH 前置可代查，
/// 且入口覆盖、hosts 和字面量优先。最终用户请求的域名不受此策略限制。
pub(crate) async fn chain_exit(
    config: &Config,
    exit: &Proxy,
    remote_exit_dns: bool,
    network: &impl Network,
) -> io::Result<(SocketAddrV4, Option<String>)> {
    let port = exit.dial_port()?;
    let server = exit.server.trim_start_matches('[').trim_end_matches(']');
    let named = remote_exit_dns
        && server.parse::<std::net::IpAddr>().is_err()
        && crate::panel::override_ips(server, port, config.ipv6).is_none()
        && config.hosts.get(server).is_none();
    if named {
        return Ok((SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port), Some(exit.server.clone())));
    }
    Ok(hop_target(node_ip(config, &exit.server, port, network).await?, port))
}
/// 链式代理（dialer-proxy / XHTTP / UDP 经节点）里把一个地址交给前一跳：IPv4 放在 Flow 的目标里；IPv6 照内核的老约定，
/// 目标是端口 + 未指定的 IPv4，IPv6 字面量当作目标名随连接交给线路边界（同 relay6）
pub(crate) fn hop_target(ip: std::net::IpAddr, port: u16) -> (SocketAddrV4, Option<String>) {
    match ip {
        std::net::IpAddr::V4(v4) => (SocketAddrV4::new(v4, port), None),
        std::net::IpAddr::V6(v6) => (SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port), Some(v6.to_string())),
    }
}
pub(crate) async fn dial_host(
    cfg: &Config,
    net: &impl Network,
    host: &str,
    port: u16,
) -> io::Result<tokio::net::TcpStream> {
    let host=host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip)=host.parse::<std::net::IpAddr>(){
        if ip.is_ipv6() && !cfg.ipv6{return Err(invalid("IPv6 disabled"))}
        return dial_address(net,(ip,port).into()).await;
    }
    let endpoints=|ips:&mut dyn Iterator<Item=std::net::IpAddr>|ips.map(|ip|(ip,port).into()).collect::<Vec<std::net::SocketAddr>>();
    let override_ips=crate::panel::override_ips(host,port,cfg.ipv6);
    let specified=override_ips.as_deref().or_else(||cfg.hosts.get(host));
    if let Some(ips)=specified{
        return dial_any(net,&endpoints(&mut ips.iter().copied().filter(|ip|ip.is_ipv4()||cfg.ipv6)),cfg.tcp_concurrent).await;
    }
    let mut last=invalid("no usable outbound endpoint");
    // 节点服务器的域名按 proxy-server-nameserver 解析，没写就照主解析器（nameserver-policy → nameserver），都没写才用系统解析（同 iOS / mihomo）
    match crate::dns::resolve_proxy_server(cfg,host,net).await {
        Ok(ips)=>match dial_any(net,&endpoints(&mut ips.into_iter().map(std::net::IpAddr::V4)),cfg.tcp_concurrent).await{Ok(s)=>return Ok(s),Err(e)=>last=e},
        Err(e)=>last=e,
    }
    // AAAA：命中节点策略 / 写了 proxy-server-nameserver 时也走节点解析，否则照旧系统解析（dns::resolve_node_server6）
    if cfg.ipv6 {if let Ok(ips)=crate::dns::resolve_node_server6(cfg,cfg.hosts.alias(host).unwrap_or(host),net).await{
        match dial_any(net,&endpoints(&mut ips.into_iter().map(std::net::IpAddr::V6)),cfg.tcp_concurrent).await{Ok(s)=>return Ok(s),Err(e)=>last=e}
    }}
    Err(last)
}

pub async fn relay(
    client: impl crate::transport::Stream + 'static,
    flow: Flow,
    config: &std::sync::Arc<Config>,
    network: &impl Network,
) -> io::Result<()> {
    crate::flow_context::Facts::new(flow.src.into(), flow.dst.into(), false, "Tun")
        .scope(relay_tun(client, flow, config, network, "Tun"))
        .await
}
/// IPv6 的 TCP 连接：53 端口就地按 DNS over TCP 应答，其余还原 Fake-IP、嗅探、分流后交给 forward。
/// 系统协议栈（Android 的 NAT6）和用户态栈两个入口共用这一个函数。
/// 协议编码沿用旧约定：端口放在一对未指定的 IPv4 地址上，IPv6 目标以字面量随连接传到线路边界。
pub async fn relay6(
    stream: impl crate::transport::Stream + 'static,
    s: std::net::SocketAddrV6,
    d: std::net::SocketAddrV6,
    cfg: &std::sync::Arc<Config>,
    net: &impl Network,
) -> io::Result<()> {
    let (src, dst): (std::net::SocketAddr, std::net::SocketAddr) = (s.into(), d.into());
    if cfg.hijacks_dns(d.port()) {
        // IPv6 的 TCP 53 也由内核 DNS 就地应答（DNS over TCP）
        let (meter, _stop) = crate::observe::Traffic::addresses(src, dst, cfg, Target::Direct, "Tun", "", "tcp");
        return crate::dns::tcp(crate::observe::Metered::tracked(stream, meter), cfg, net).await;
    }
    let fake = crate::fake_ip::resolve6(*d.ip())?;
    let host = fake
        .as_ref()
        .map(|(name, _)| name.clone())
        .or_else(|| crate::dns::remembered(dst.ip()))
        .unwrap_or_default();
    let mut stream = stream;
    let preface = cfg.sniffer.inspect(&mut stream, src.ip(), dst, &host).await?;
    let host = if preface.host.is_empty() { host } else { preface.host };
    let http = preface.http.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
    let (decision, remote) = if let Some((original, real)) = fake {
        let first = cfg.decide_named6(s, d, false, &original, false);
        if first.as_ref().is_some_and(|r| !matches!(r.target, Target::Direct)) {
            (first.unwrap(), original)
        } else {
            let real = match real {
                Some(v) => v,
                None => {
                    let epoch = crate::dns::network_epoch();
                    let addr = crate::dns::direct6(cfg, &original, net).await?;
                    crate::fake_ip::remember6(*d.ip(), &original, addr, epoch);
                    addr
                }
            };
            let endpoint = std::net::SocketAddrV6::new(real, d.port(), 0, 0);
            (
                first
                    .or_else(|| cfg.decide_named6(s, endpoint, false, &original, true))
                    .ok_or(invalid("unresolved IPv6 route"))?,
                real.to_string(),
            )
        }
    } else {
        (
            cfg.decide_v6_http(s, d, false, &host, http, true),
            if preface.replace { host.clone() } else { d.ip().to_string() },
        )
    };
    let target = decision.target;
    let (meter, stop) = crate::observe::Traffic::addresses(src, dst, cfg, decision, "Tun", &host, "tcp");
    let app = crate::observe::Metered::tracked(stream, meter).prefixed(preface.bytes);
    let session = app.session();
    tokio::select! {
        result = forward(app, crate::ip_stack::ports(s, d), cfg, net, target, Command::Tcp(Some(&remote)), vec![]) => {
            if let Some(s) = &session {
                s.finish(&result);
            }
            result
        },
        _ = stop => Ok(()),
    }
}
pub(crate) async fn relay_tun(
    mut client: impl crate::transport::Stream + 'static,
    flow: Flow,
    config: &std::sync::Arc<Config>,
    network: &impl Network,
    inbound: &'static str,
) -> io::Result<()> {
    let mut flow = flow;
    // 任意地址的 TCP 53：改成内核 DNS 的地址，forward 里就地按 DNS over TCP 应答（同 iOS DNSOverTCP）。只在隧道入口改，
    // 不放进 forward——经出站查 DNS（`udp://8.8.8.8#代理`）的连接也走 forward，改了会绕回自己
    if inbound == "Tun" && config.hijacks_dns(flow.dst.port()) {
        flow.dst = Config::DNS_ADDRESS;
    }
    let mapped = crate::fake_ip::resolve(*flow.dst.ip())?;
    if let Some((host, None)) = &mapped {
        let fake = *flow.dst.ip();
        let mut candidates = Vec::new();
        let target = fake_ip_target(&mut flow, fake, host, config, network, &mut candidates).await?;
        return CANDIDATES.scope(candidates, relay_selected(
            client,
            flow.src,
            flow.dst.into(),
            config,
            network,
            target,
            inbound,
            host,
            true,
            Vec::new(),
        ))
        .await;
    }
    let host = mapped
        .as_ref()
        .map(|(name, _)| name.clone())
        .or_else(|| crate::dns::name(*flow.dst.ip()))
        .unwrap_or_default();
    let original_ip = mapped.is_none();
    if let Some((_, Some(ip))) = mapped {
        flow.dst.set_ip(ip);
    }
    let preface = config
        .sniffer
        .inspect(&mut client, (*flow.src.ip()).into(), flow.dst.into(), &host)
        .await?;
    let host = if preface.host.is_empty() {
        host
    } else {
        preface.host
    };
    let http = preface
        .http
        .as_ref()
        .map(|(agent, url)| (agent.as_str(), url.as_str()));
    let target = config
        .decide_http(flow.src, flow.dst, false, &host, http, original_ip, true)
        .unwrap_or_else(|| Target::Reject.into());
    relay_selected(
        client,
        flow.src,
        flow.dst.into(),
        config,
        network,
        target,
        inbound,
        &host,
        !original_ip || preface.replace,
        preface.bytes,
    )
    .await
}

/// fake-ip 立即应答的假地址还没有真实地址：先只按域名分流（同 mihomo / iOS：规则走到要 IP 的那条才解析）；
/// 规则要 IP、或选中直连要拨号时，才用 direct-nameserver（→ default → nameserver）解析，解析到的记回 fake_ip 复用。
/// 走代理时目标地址置 0.0.0.0，域名交给出站在远端解析（relay_selected 的 remote_name）
pub(crate) async fn fake_ip_target(
    flow: &mut Flow,
    fake: Ipv4Addr,
    host: &str,
    config: &Config,
    network: &impl Network,
    candidates: &mut Vec<SocketAddr>,
) -> io::Result<crate::config::Decision> {
    let unresolved = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, flow.dst.port());
    let target = config.decide_http(flow.src, unresolved, false, host, None, false, false);
    if let Some(t) = target.filter(|t| !matches!(t.target, Target::Direct)) {
        flow.dst = unresolved;
        return Ok(t);
    }
    let epoch = crate::dns::network_epoch();
    match timeout(
        Duration::from_secs(8),
        crate::dns::resolve_rule(config, host, network),
    )
    .await
    {
        Ok(Ok(ips)) if !ips.is_empty() => {
            crate::fake_ip::set_real(fake, host, ips[0], epoch);
            flow.dst.set_ip(ips[0]);
            if config.tcp_concurrent && ips.len() > 1 {
                candidates.extend(ips.into_iter().map(|ip| SocketAddr::from((ip, flow.dst.port()))));
            }
            Ok(config
                .decide_http(flow.src, flow.dst, false, host, None, false, true)
                .unwrap_or_else(|| Target::Reject.into()))
        }
        _ => {
            // 解析失败：只看域名规则；还是直连（或选不出）就没法拨
            match config.decide_unresolved(flow.src, unresolved, host, None) {
                Some(t) if !matches!(t.target, Target::Direct) => {
                    flow.dst = unresolved;
                    Ok(t)
                }
                _ => Err(invalid("fake-ip destination unresolved")),
            }
        }
    }
}

pub async fn relay_selected(
    client: impl crate::transport::Stream + 'static,
    src: SocketAddrV4,
    dst: std::net::SocketAddr,
    config: &std::sync::Arc<Config>,
    network: &impl Network,
    decision: crate::config::Decision,
    inbound: &str,
    host: &str,
    destination_was_named: bool,
    early: Vec<u8>,
) -> io::Result<()> {
    let target = decision.target;
    let groups = decision.groups.clone();
    let (traffic, mut stop) =
        crate::observe::Traffic::addresses(src.into(), dst, config, decision, inbound, host, "tcp");
    if config.retired.is_cancelled() {
        return Ok(());
    }
    let client = crate::observe::Metered::tracked(client, traffic).prefixed(early);
    let (hop, v6) = hop_target(dst.ip(), dst.port());
    let flow = Flow { src, dst: hop };
    let session = client.session();
    let remote_name = (destination_was_named
        && host.parse::<Ipv4Addr>().is_err()
        && config.hosts.get(host).is_none()
        && crate::config::valid_server(host))
        .then_some(config.hosts.alias(host).unwrap_or(host));
    // 规则可能为了匹配 IP 查过 AAAA。代理仍收域名，直连、mesh 和 hosts 使用实际地址。
    let remote_name = match target {
        Target::Proxy(i) if !config.proxies[i].kind.is_mesh() => remote_name.or(v6.as_deref()),
        _ => v6.as_deref().or(remote_name),
    };
    tokio::select! {
        result = forward(client,flow,config,network,target,Command::Tcp(remote_name), Vec::new()) => {
            if let (Target::Proxy(i),Some(outcome))=(target,session.as_ref().and_then(|s|s.outcome(&result))) { config.groups.site_feedback(&groups,&config.proxies[i].name,Some(host),outcome); }
            if let Some(s)=&session{s.finish(&result);}
            note_outcome(config,target,dst,host,session.as_deref(),&result);
            result
        },
        _ = &mut stop => Ok(())
    }
}

/// App 自己这么快就放弃 / 关掉的连接不记进本机事件：常是 App 取消请求、竞速连接（实测隧道刚起来时
/// 就有 0.2 秒被 App 重置的），说明不了节点有问题；日志照写
const PATIENT: Duration = Duration::from_secs(3);

/// 转发结束后记一笔，排查「连不上 / 用着用着断」用：
/// - 出错的写进日志：经哪个节点、错在哪一头（节点那头 / App 那头）、收发了多少、连接开了多久
/// - 经节点的连接再记进本机事件（重启后还查得到）：节点一点没回应的记「连接节点失败」（分建立连接 / 已发出没回应 /
///   等了 3 秒以上 App 先断开 / 等了 3 秒以上没回应就结束），收到过数据后节点那头出错的记「连接中途断开」。
///   App 那头的中途断开（App 关连接时常直接重置）只写日志
fn note_outcome(
    config: &Config,
    target: Target,
    dst: SocketAddr,
    host: &str,
    session: Option<&crate::observe::Traffic>,
    result: &io::Result<()>,
) {
    let destination = || {
        if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
            dst.to_string()
        } else {
            format!("{host}:{}", dst.port())
        }
    };
    let proxy = match target {
        Target::Proxy(i) => Some(&config.proxies[i]),
        _ => None,
    };
    let Some(s) = session else {
        if let Err(err) = result {
            crate::observe::log("warning", &format!("{} {}", destination(), err));
        }
        return;
    };
    let (up, down) = s.bytes();
    let side = match (s.app_failed(), proxy) {
        (true, _) => "App 那头",
        (false, Some(_)) => "节点那头",
        (false, None) => "目标那头",
    };
    if let Err(err) = result {
        let via = proxy.map_or("直连".to_owned(), |p| format!("经 {}", p.name));
        crate::observe::log("warning", &format!("{} {via} · {side} · {err} · 收 {} / 发 {} · {}",
            destination(), bytes_text(down), bytes_text(up), age_text(s.age())));
    }
    let Some(p) = proxy else { return };
    let (name, protocol) = (&p.name, p.describe());
    let patient = s.age() >= PATIENT;
    match result {
        Err(err) if crate::socket::local_exhaustion(err) => {}
        Err(_) if down > 0 && s.app_failed() => {}
        Err(err) if down > 0 => crate::event_log::connection_broken(name, &protocol, err),
        Err(err) if s.app_failed() => {
            if patient {
                crate::event_log::connection_failed(name, &protocol, "等了 3 秒以上节点没回应、App 先断开", err)
            }
        }
        Err(err) => {
            let stage = if up > 0 { "已发出、没有应答" } else { "建立连接" };
            crate::event_log::connection_failed(name, &protocol, stage, err)
        }
        Ok(()) if up > 0 && down == 0 && patient => crate::event_log::connection_failed(
            name,
            &protocol,
            "已发出、等了 3 秒以上没回应就结束",
            &io::Error::other("没收到任何回应"),
        ),
        Ok(()) => {}
    }
}

fn bytes_text(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

fn age_text(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{}.{} 秒", s, d.subsec_millis() / 100),
        60..3600 => format!("{} 分 {} 秒", s / 60, s % 60),
        _ => format!("{} 时 {} 分", s / 3600, s % 3600 / 60),
    }
}

pub(crate) fn forward<'a, N: Network>(
    client: crate::observe::Metered,
    flow: Flow,
    config: &'a std::sync::Arc<Config>,
    network: &'a N,
    target: Target,
    command: Command<'a>,
    mut path: Vec<usize>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
    Box::pin(async move {
        if path.is_empty()
            && config.local_dns(flow.dst).is_some()
            && crate::control::config().is_some()
        {
            return crate::dns::tcp(client, config, network).await;
        }
        if path.is_empty() && !config.mesh_zones.is_empty() {
            if let Some(backend) = config.local_dns(flow.dst) {
                return crate::mesh_dns::serve_tcp(client, config, backend, network).await;
            }
        }
        let proxy = match target {
            Target::Reject => return Err(invalid("rejected")),
            Target::Drop => {
                // REJECT-DROP：什么都不回，读掉 App 发来的数据，到时限或 App 自己关了再断（同 mihomo 的 dropConn）
                let mut client = client;
                let _ = timeout(DROP_HOLD, tokio::io::copy(&mut client, &mut tokio::io::sink())).await;
                return Err(invalid("rejected"));
            }
            Target::Direct | Target::Pass => None,
            Target::Proxy(i) => Some(&config.proxies[i]),
        };
        if let Target::Proxy(i) = target {
            if path.contains(&i) || path.len() >= 16 {
                return Err(invalid("cyclic dialer-proxy"));
            }
            if !matches!(command, Command::MuxCarrier) {
                if let Some(mux) = &config.proxies[i].smux {
                    if !matches!(command, Command::Udp(..)) || !mux.only_tcp {
                        return mux
                            .relay(client, flow, config, network, target, command, &path)
                            .await;
                    }
                }
            }
            path.push(i);
        }
        let command = if matches!(command, Command::MuxCarrier) {
            Command::Tcp(Some(crate::smux::HOST))
        } else {
            command
        };
        if let Some((proxy, plan)) = proxy.and_then(|p| p.xhttp.as_ref().map(|plan| (p, plan))) {
            let (tx, mut rx) = tokio::sync::mpsc::channel(8);
            let work = stream_relay(
                client,
                flow,
                config,
                network,
                Some(proxy),
                command,
                WireSource::Opened(plan.stream(tx, proxy.dialer.is_none())),
            );
            let drives = async {
                use futures_util::{stream::FuturesUnordered, StreamExt};
                let mut active = FuturesUnordered::new();
                loop {
                    tokio::select! {
                        Some(_)=active.next(),if !active.is_empty()=>{},
                        req=rx.recv()=>match req {
                            None=>return std::future::pending::<io::Result<()>>().await,
                            Some(req)=>active.push(xhttp_dial(req,proxy,flow,config,network,path.clone())),
                        }
                    }
                }
            };
            return tokio::select! {v=work=>v,v=drives=>v};
        }
        if proxy.is_some_and(|p| p.kind.is_mesh()) {
            let Target::Proxy(index)=target else {unreachable!()};
            let Command::Tcp(host)=command else{return Err(invalid("unsupported mesh carrier"));};
            let (mut stream, _registration) = connect_mesh(config, index, network, flow, host).await?;
            let mut client=client;
            return tokio::io::copy_bidirectional(&mut client,&mut stream).await.map(|_|());
        }
        if let Some(node) = proxy.filter(|p| p.mieru_udp()) {
            return crate::mieru::packet::relay(client, node, config, network, flow, command).await;
        }
        if let Some(plan) = proxy.and_then(|p| p.naive.as_ref()) {
            let Target::Proxy(index) = target else { unreachable!() };
            let parent = match config.proxies[index].dialer.as_ref() {
                Some(name) => client.probe.as_ref().and_then(|p| p.parent(index)).or_else(|| config.dialer(name, index))
                    .ok_or(invalid("unavailable dialer-proxy"))?,
                None => Target::Direct,
            };
            if let (Target::Proxy(i), Some(trace)) = (parent, client.trace()) {
                trace.record(path.len() - 1, &config.proxies[i].name);
            }
            return plan.relay(client, config, index, parent, flow.dst, command, network).await;
        }
        if let Some(p) = proxy.filter(|p| p.kind == Kind::Hysteria2) {
            return p
                .quic
                .relay(
                    client,
                    config,
                    p,
                    flow.dst,
                    if let Command::Tcp(host) = command {
                        host
                    } else {
                        None
                    },
                    network,
                )
                .await;
        }
        if let Some(p) = proxy.filter(|p| p.kind == Kind::Xwan) {
            let host = if let Command::Tcp(host) = command {
                host
            } else {
                None
            };
            return p
                .xwan
                .relay(client, config, p, flow.dst, host, network)
                .await;
        }
        if let Some((p, parent)) = proxy.and_then(|p| p.dialer.as_ref().map(|name| (p, name))) {
            let exit=*path.last().ok_or(invalid("missing dialer exit"))?;
            let parent = client.probe.as_ref().and_then(|p|p.parent(exit)).or_else(||config.dialer(parent,exit))
                .ok_or(invalid("unavailable dialer-proxy"))?;
            match parent {
                Target::Reject | Target::Drop => return Err(invalid("dialer-proxy rejected")),
                Target::Direct | Target::Pass => {}
                Target::Proxy(i) => {
                    let first = &config.proxies[i];
                    let remote_exit_dns = first.kind.resolves_chain_exit();
                    let (dst, name) = chain_exit(config, p, remote_exit_dns, network).await?;
                    let trace = client.trace();
                    if let Some(t) = &trace { t.record(path.len()-1, &first.name); }
                    let hop = WireSource::Hop {
                        trace,
                        target: parent,
                        flow: Flow { src: flow.src, dst },
                        host: name,
                        path,
                    };
                    return stream_relay(client, flow, config, network, proxy, command, hop).await;
                }
            }
        }
        stream_relay(
            client,
            flow,
            config,
            network,
            proxy,
            command,
            WireSource::Direct,
        )
        .await
    })
}

async fn xhttp_dial(
    req: crate::xhttp::Open,
    proxy: &Proxy,
    flow: Flow,
    config: &std::sync::Arc<Config>,
    network: &impl Network,
    path: Vec<usize>,
) -> io::Result<()> {
    let parent = match proxy.dialer.as_ref() {
        Some(n) => config.target(n).unwrap_or(Target::Reject),
        None => Target::Direct,
    };
    let req = match req {
        crate::xhttp::Open::Tcp(req) => req,
        crate::xhttp::Open::Packet{server,port,ech,reply} => {
            let result = async {
                let ip = crate::panel::override_ips(server.trim_matches(['[',']']), port, config.ipv6).and_then(|v| v.first().copied())
                    .or_else(|| server.trim_matches(['[',']']).parse::<std::net::IpAddr>().ok())
                    .or_else(||config.hosts.get(&server)?.iter().copied().find(|ip| ip.is_ipv4() || config.ipv6));
                let mode = match ech {Some(e)=>Some(e.mode(config,network).await?),None=>None};
                if matches!(parent,Target::Direct) {
                    let ip = match ip {
                        Some(ip) => ip,
                        None => match crate::dns::resolve_node_server(config, &server, network).await.unwrap_or_default().first() {
                            Some(ip) => (*ip).into(),
                            None if config.ipv6 => crate::dns::resolve_node_server6(config, &server, network).await?.into_iter().next().ok_or(invalid("missing XHTTP/3 address"))?.into(),
                            None => return Err(invalid("missing XHTTP/3 address")),
                        }
                    };
                    if ip.is_ipv6() && !config.ipv6 {return Err(invalid("IPv6 disabled"))}
                    let s=std::net::UdpSocket::bind(if ip.is_ipv6() {"[::]:0"} else {"0.0.0.0:0"})?;
                    s.set_nonblocking(true)?;
                    network.protect_to(crate::socket::handle(&s),ip)?;
                    return Ok((s,(ip,port).into(),None,mode))
                }
                let dst=(ip.unwrap_or(Ipv4Addr::LOCALHOST.into()),port).into();
                let outer = crate::udp::packet_channel(config,parent,dst,ip.is_none().then_some(server),network).await?;
                let (s,peer,bridge)=crate::quic_path::bridge(outer).await?;
                Ok((s,peer,Some(bridge),mode))
            }.await;
            let _=reply.send(result);
            return Ok(())
        }
    };
    let ech = match req.ech.as_deref() {
        Some(plan) => match plan.mode(config, network).await {
            Ok(mode) => Some(mode),
            Err(error) => {
                let _ = req.reply.send(Err(error));
                return Ok(());
            }
        },
        None => None,
    };
    let result = async {
        if parent.rejects() {
            return Err(invalid("XHTTP dialer rejected"));
        }
        // 上行与 download-settings 的地址都从这里连，各按自己的域名走节点解析（入口覆盖、IPv6 同别的节点）
        let ips = node_ips(config, &req.server, req.port, network).await?;
        let (dst, literal) = hop_target(*ips.first().ok_or(invalid("no XHTTP endpoint"))?, req.port);
        if let Target::Proxy(i) = parent {
            if config.proxies[i].kind.is_mesh() {
                let (wire, guard) = connect_mesh(config, i, network, Flow { src: flow.src, dst }, literal.as_deref()).await?;
                let stream = crate::carrier::pipe(move |mut socket| async move {
                    let _guard = guard;
                    let mut wire = wire;
                    tokio::io::copy_bidirectional(&mut socket, &mut wire).await?;
                    Ok(())
                });
                return Ok((stream, None));
            }
            let (front, back) = tokio::io::duplex(65536);
            return Ok((Box::new(front) as BoxStream, Some((dst, back))));
        }
        let mut err = invalid("no XHTTP endpoint");
        for ip in ips {
            let socket = if ip.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
            network.protect_to(crate::socket::handle(&socket), ip)?;
            match socket.connect((ip, req.port).into()).await {
                Ok(s) => {
                    s.set_nodelay(true)?;
                    return Ok((Box::new(s) as BoxStream, None));
                }
                Err(e) => err = e,
            }
        }
        Err(err)
    }
    .await;
    match result {
        Err(e) => {
            let _ = req.reply.send(Err(e));
        }
        Ok((wire, next)) => {
            if req.reply.send(Ok((wire, ech))).is_ok() {
                if let Some((dst, back)) = next {
                    Box::pin(forward(
                        crate::observe::Metered::hop(back),
                        Flow { src: flow.src, dst },
                        config,
                        network,
                        parent,
                        Command::Tcp(Some(req.server.trim_start_matches('[').trim_end_matches(']'))),
                        path,
                    ))
                    .await?;
                }
            }
        }
    }
    Ok(())
}

pub(crate) async fn connect_mesh(
    config: &std::sync::Arc<Config>,
    index: usize,
    network: &impl Network,
    flow: Flow,
    host: Option<&str>,
) -> io::Result<(BoxStream, Box<dyn Send + Sync>)> {
    if let Some(ip) = host.and_then(|name| name.parse::<std::net::Ipv6Addr>().ok()) {
        return crate::mesh_socket::tcp6(config, index, std::net::SocketAddrV6::new(ip, flow.dst.port(), 0, 0)).await;
    }
    let mut dst = flow.dst;
    if dst.ip().is_unspecified() {
        let name = host.ok_or(invalid("missing overlay destination"))?;
        let ip = network.resolve(name).await?.into_iter().next()
            .ok_or(invalid("no overlay IPv4 destination"))?;
        dst.set_ip(ip);
    }
    overlay(config, index, dst).await
}

pub(crate) async fn overlay(cfg:&std::sync::Arc<Config>,index:usize,dst:SocketAddrV4)->io::Result<(BoxStream,Box<dyn Send+Sync>)>{
    #[cfg(target_os="android")]
    if crate::android::underlying().is_some(){return crate::android::overlay(&cfg.proxies[index].name,dst).await;}
    #[cfg(any(target_os="linux",windows))]
    if crate::desktop::active(){return crate::desktop::overlay(&cfg.proxies[index].name,dst).await;}
    crate::mesh_socket::tcp(cfg,index,dst.into()).await
}

/// 一条到节点服务器的原始线路（还没有 TLS）。naive 的会话由多条流量共用、按需拨号，线路不能挂在某一条流量上
pub(crate) enum NodeWire {
    Tcp(tokio::net::TcpStream),
    Hop(BoxStream),
}
pub(crate) async fn node_wire(
    config: &std::sync::Arc<Config>,
    network: &impl Network,
    index: usize,
    parent: Target,
) -> io::Result<NodeWire> {
    let node = &config.proxies[index];
    match parent {
        Target::Reject | Target::Drop => Err(invalid("dialer-proxy rejected")),
        Target::Direct | Target::Pass => {
            let tcp = dial_host(config, network, &node.server, node.dial_port()?).await?;
            tcp.set_nodelay(true)?;
            Ok(NodeWire::Tcp(tcp))
        }
        Target::Proxy(i) => {
            let remote_dns = config.proxies[i].kind.resolves_chain_exit();
            let (dst, host) = chain_exit(config, node, remote_dns, network).await?;
            let src = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
            let mut hop = WireSource::Hop { trace: None, target: parent, flow: Flow { src, dst }, host, path: vec![index] };
            hop.hop(config, network).await?.map(NodeWire::Hop).ok_or(invalid("unavailable dialer-proxy"))
        }
    }
}

enum WireSource {
    Direct,
    Opened(BoxStream),
    Hop {
        trace: Option<crate::observe::HopTrace>,
        target: Target,
        flow: Flow,
        host: Option<String>,
        path: Vec<usize>,
    },
}
impl WireSource {
    async fn hop(
        &mut self,
        config: &std::sync::Arc<Config>,
        network: &impl Network,
    ) -> io::Result<Option<BoxStream>> {
        let Self::Hop {
            target: Target::Proxy(i),
            trace,
            flow,
            host,
            path,
        } = self
        else {
            return Ok(None);
        };
        let p = &config.proxies[*i];
        if p.kind.is_mesh() {
            let (mut stream, owner) = connect_mesh(config, *i, network, *flow, host.as_deref()).await?;
            return Ok(Some(crate::carrier::pipe(move |mut inner| async move {
                let _keep = owner;
                tokio::io::copy_bidirectional(&mut stream, &mut inner).await?;
                Ok(())
            })));
        }
        let (config, network, host, path) =
            (config.clone(), network.clone(), host.clone(), path.clone());
        let (flow, target) = (*flow, Target::Proxy(*i));
        let trace = trace.clone();
        let via = *i;
        let exit = path.last().copied();
        Ok(Some(crate::carrier::pipe(move |inner| async move {
            let activity=std::sync::Arc::<[std::sync::atomic::AtomicBool;2]>::default();
            let result=forward(
                crate::observe::Metered::hop(inner).with_trace(trace,activity.clone()),
                flow,
                &config,
                &network,
                target,
                Command::Tcp(host.as_deref()),
                path,
            ).await;
            let exhausted=result.as_ref().is_err_and(crate::socket::local_exhaustion);
            if !exhausted && (result.is_err() || activity[0].load(std::sync::atomic::Ordering::Relaxed)) && !activity[1].load(std::sync::atomic::Ordering::Relaxed){if let Some(exit)=exit{config.groups.failed_path(via,exit);}}
            result
        })))
    }
}

async fn stream_relay(
    client: crate::observe::Metered,
    flow: Flow,
    config: &std::sync::Arc<Config>,
    network: &impl Network,
    proxy: Option<&Proxy>,
    command: Command<'_>,
    mut source: WireSource,
) -> io::Result<()> {
    let (hostname, udp) = match command {
        Command::MuxCarrier => (Some(crate::smux::HOST), None),
        Command::Tcp(host) => (host, None),
        Command::Udp(codec, host) => (host, Some(codec)),
    };
    let chained = !matches!(source, WireSource::Direct);
    let record_switch = proxy
        .filter(|p| p.flow.is_some() || p.kind == Kind::Miu)
        .map(|p| {
            let direct_miu = p.kind == Kind::Miu
                && matches!(p.carrier, crate::carrier::Carrier::Tcp)
                && p.shadow_tls.is_none()
                && p.obfs.is_none()
                && p.xhttp.is_none();
            std::sync::Arc::new(if direct_miu {
                crate::record_tls::Switch::for_miu()
            } else {
                crate::record_tls::Switch::default()
            })
        });
    let plain_tcp_trojan = udp.is_none() && proxy.is_some_and(|p| {
        p.kind == Kind::Trojan && matches!(p.carrier, crate::carrier::Carrier::Tcp) && p.transport.is_some()
    });
    let standard_trojan = plain_tcp_trojan && proxy.is_some_and(|p| {
        p.xhttp.is_none() && p.transport.as_ref().is_some_and(|tls| {
            tls.browser.is_none() && tls.ech.is_none() && tls.reality.is_none()
        })
    });
    let plain_aes128 = udp.is_none() && proxy.is_some_and(|p| {
        p.ss.as_ref().is_some_and(|ss| ss.classic_aes128())
            && matches!(p.carrier, crate::carrier::Carrier::Tcp)
            && p.transport.is_none() && p.obfs.is_none() && p.shadow_tls.is_none() && p.xhttp.is_none()
    });
    let session = client.session();
    let connect = async {
        if proxy.is_some_and(|p| p.xhttp.is_some()) {
            return match source {
                WireSource::Opened(stream) => Ok(stream),
                _ => Err(invalid("missing XHTTP stream")),
            };
        }

        if let Some(p) = proxy {
            if let Some(mut wire) = p.carrier.reuse().await {
                if !chained {
                    if let Some(s) = &session {
                        s.ready();
                    }
                }
                if let Some(shadow) = &p.shadow_tls {
                    wire = shadow.connect(wire).await?;
                }
                if let Some(obfs) = &p.obfs {
                    wire = obfs.open(wire);
                }
                return Ok(wire);
            }
        }
        let tls = proxy.and_then(|p| p.transport.as_ref());
        let ech = tls.and_then(|t| t.ech.as_ref());
        let mut mode = match ech {
            Some(p) => Some(p.mode(config, network).await?),
            None => None,
        };
        let mut retried = false;
        let mut wire = loop {
            let raw: BoxStream = if let Some(s) = source.hop(config, network).await? {
                s
            } else {
                let tcp=match proxy {
                    None=>{let dst=config.local_dns(flow.dst).unwrap_or(flow.dst);
                        let addr:std::net::SocketAddr=hostname.and_then(|s|s.parse::<std::net::Ipv6Addr>().ok())
                            .map_or_else(||dst.into(),|ip|(ip,dst.port()).into());
                        let siblings = CANDIDATES.try_with(Clone::clone).unwrap_or_default();
                        if siblings.len() > 1 && siblings.first() == Some(&addr) {
                            dial_any(network, &siblings, config.tcp_concurrent).await?
                        } else {
                            dial_address(network,addr).await?
                        }
                    },
                    Some(p)=>dial_host(config,network,&p.server,p.dial_port()?).await?,
                };
                tcp.set_nodelay(true)?;
                if udp.is_none() && proxy.is_some_and(|p| p.kind == Kind::Trojan) && tls.is_some() {
                    // TLS requests headers and bodies separately. Keep ciphertext
                    // reads bounded independently of the larger plaintext writes.
                    let capacity = if standard_trojan {
                        // One full unpadded TLS 1.3 AEAD record, including its TLS
                        // header, inner content type and tag. Other sizes still stream.
                        16 * 1024 + 5 + 1 + 16
                    } else if plain_tcp_trojan {
                        24_609
                    } else {
                        128 * 1024
                    };
                    Box::new(BufReader::with_capacity(capacity, tcp)) as BoxStream
                } else if plain_aes128 {
                    Box::new(crate::cooperative_read::CooperativeRead::new(tcp, 384 * 1024))
                } else {
                    Box::new(tcp)
                }
            };
            if !chained {
                if let Some(s) = &session {
                    s.ready();
                }
            }
            let Some(tls) = tls else {
                break raw;
            };
            let prepared = mode.clone().map(|m| tls.encrypted(m)).transpose()?;
            let active = prepared.as_ref().unwrap_or(tls);
            let result = if let Some(switch) = record_switch
                .as_ref()
                .filter(|_| proxy.is_none_or(|p| p.vless_encryption.is_none()))
            {
                crate::record_tls::connect(active, raw, switch.clone()).await
            } else {
                active.connect(raw).await
            };
            match result {
                Ok(wire) => break wire,
                Err(err) => {
                    let Some(retry) = ech.and_then(|_| crate::ech::retry(&err)) else {
                        return Err(err);
                    };
                    if retried {
                        return Err(err);
                    }
                    if let Some(ech) = ech {
                        ech.remember(&retry);
                    }
                    mode = Some(retry);
                    retried = true;
                }
            }
        };
        if let Some(p) = proxy {
            wire = p.carrier.open_pooled(wire).await?;
            if let Some(shadow) = &p.shadow_tls {
                wire = shadow.connect(wire).await?;
            }
            if let Some(obfs) = &p.obfs {
                wire = obfs.open(wire);
            }
        }
        Ok::<_, io::Error>(wire)
    };
    let Some(node) = proxy else {
        // 直连：没有协议握手
        let remote = timeout(Duration::from_secs(10), connect).await??;
        if chained {
            if let Some(s) = &session {
                s.ready();
            }
        }
        return if udp.is_none() {
            direct_copy(client, remote).await
        } else {
            growing_copy(client, remote).await
        };
    };
    let session = crate::outbound::Session {
        node,
        dst: flow.dst,
        host: hostname,
        udp,
        chained,
        switch: record_switch.as_ref(),
        plain_tcp_trojan,
        standard_trojan,
    };
    crate::outbound::relay(&session, client, connect).await
}

/// 两个方向都从 8 KiB 缓冲起步，某个方向累计传够 64 KiB 再换成 32 KiB（思路同 meow-rs 的 4→32 KiB；
/// 起步取 8 KiB 是为了不小于远端 BufReader 的默认容量，读时直接绕过它、不多拷一次）。
/// 大多数连接很短，以前一上来每个方向就占 32 KiB。读不到新数据时先 flush，同 copy_bidirectional。
pub(crate) async fn growing_copy(
    mut client: crate::observe::Metered,
    remote: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
) -> io::Result<()> {
    async fn one_way(
        mut from: impl tokio::io::AsyncRead + Unpin,
        mut to: impl tokio::io::AsyncWrite + Unpin,
    ) -> io::Result<()> {
        use futures_util::FutureExt;
        let mut buffer = vec![0; 8 * 1024];
        let mut transferred = 0;
        loop {
            let read = from.read(&mut buffer);
            tokio::pin!(read);
            let n = match read.as_mut().now_or_never() {
                Some(result) => result?,
                None => {
                    to.flush().await?;
                    read.await?
                }
            };
            if n == 0 {
                break;
            }
            to.write_all(&buffer[..n]).await?;
            if buffer.len() < 32 * 1024 {
                transferred += n;
                if transferred >= 64 * 1024 {
                    buffer.resize(32 * 1024, 0);
                }
            }
        }
        to.shutdown().await
    }
    let session = client.session();
    let (from_app, to_app) = client.split();
    let (from_peer, to_peer) = tokio::io::split(remote);
    join_half_closed(session, one_way(from_app, to_peer), one_way(from_peer, to_app)).await
}

// Most direct connections are short. Reserve a larger downstream buffer only
// after enough data has passed to amortize it across a sustained transfer.
async fn direct_copy(mut client: crate::observe::Metered, remote: BoxStream) -> io::Result<()> {
    let session = client.session();
    use futures_util::FutureExt;
    let (from_app, mut to_app) = client.split();
    let (mut from_peer, mut to_peer) = tokio::io::split(remote);
    let upload = async {
        let mut input = BufReader::with_capacity(32 * 1024, from_app);
        tokio::io::copy_buf(&mut input, &mut to_peer).await?;
        to_peer.shutdown().await
    };
    let download = async {
        const BULK_SIZE: usize = 512 * 1024;
        let mut buffer = vec![0; 32 * 1024];
        let mut transferred = 0;
        loop {
            let read = from_peer.read(&mut buffer);
            tokio::pin!(read);
            let mut used = match read.as_mut().now_or_never() {
                Some(result) => result?,
                None => {
                    to_app.flush().await?;
                    read.await?
                }
            };
            if used == 0 {
                break;
            }
            // Drain immediately available bytes without delaying a short reply.
            let mut terminal = None;
            while used < buffer.len() {
                match from_peer.read(&mut buffer[used..]).now_or_never() {
                    Some(Ok(0)) => {
                        terminal = Some(Ok(()));
                        break;
                    }
                    Some(Ok(n)) => used += n,
                    Some(Err(err)) => {
                        terminal = Some(Err(err));
                        break;
                    }
                    None => break,
                }
            }
            to_app.write_all(&buffer[..used]).await?;
            if let Some(result) = terminal {
                result?;
                break;
            }
            if buffer.len() < BULK_SIZE {
                transferred += used;
                if transferred >= 256 * 1024 {
                    buffer.resize(BULK_SIZE, 0);
                }
            }
        }
        to_app.shutdown().await
    };
    join_half_closed(session, upload, download).await
}

/// relay 里原来用系统解析的三处节点地址——XHTTP 的 TCP 连接、XHTTP/3 的 UDP、前置节点带不了域名时的 dialer-proxy 出口节点——
/// 用哪个解析器
#[cfg(test)]
mod node_dns_tests {
    use super::*;
    use crate::dns::node_fixture::{scenarios, HOST};

    fn flow() -> Flow {
        Flow { src: "10.0.0.2:40000".parse().unwrap(), dst: "198.51.100.1:443".parse().unwrap() }
    }
    fn plain_node() -> serde_json::Value {
        serde_json::json!([{"name":"node","type":"socks5","server":"127.0.0.1","port":1080}])
    }

    /// XHTTP 每条 TCP 连接（上行与 download-settings 的地址都发同一种请求）：连到节点解析给的地址
    #[tokio::test]
    async fn xhttp_tcp_endpoint_resolves_through_the_node_resolver() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for case in scenarios(Some(Ipv4Addr::LOCALHOST), None).await {
            let cfg = case.config(plain_node());
            let (reply, opened) = tokio::sync::oneshot::channel();
            let open = crate::xhttp::Open::Tcp(crate::xhttp::Dial { server: HOST.into(), port: addr.port(), ech: None, reply });
            // 解析错了会去连文档保留地址：限时，别让测试挂住
            let dialed = timeout(Duration::from_secs(5), async {
                xhttp_dial(open, &cfg.proxies[0], flow(), &cfg, &case.net, vec![0]).await.unwrap();
                assert!(opened.await.unwrap().is_ok(), "{}", case.label);
                listener.accept().await.unwrap().1
            })
            .await
            .unwrap_or_else(|_| panic!("{}：没连到节点解析给的地址", case.label));
            assert!(dialed.ip().is_loopback());
            case.check(false);
        }
    }

    /// XHTTP/3：UDP 的目的地址是节点解析给的；没有 A 记录时退到 AAAA，同一个解析器
    #[tokio::test]
    async fn xhttp3_endpoint_resolves_through_the_node_resolver() {
        let (v4, v6) = (Ipv4Addr::new(10, 0, 8, 1), "fd00::81".parse::<std::net::Ipv6Addr>().unwrap());
        for (good4, good6) in [(Some(v4), None), (None, Some(v6))] {
            if good6.is_some() && std::net::UdpSocket::bind("[::]:0").is_err() {
                continue;
            }
            for case in scenarios(good4, good6).await {
                let cfg = case.config(plain_node());
                let (reply, opened) = tokio::sync::oneshot::channel();
                let open = crate::xhttp::Open::Packet { server: HOST.into(), port: 8443, ech: None, reply };
                xhttp_dial(open, &cfg.proxies[0], flow(), &cfg, &case.net, vec![0]).await.unwrap();
                let (_socket, peer, _bridge, _ech) = opened.await.unwrap().unwrap();
                let expected: std::net::IpAddr = match good4 {
                    Some(ip) => ip.into(),
                    None => v6.into(),
                };
                assert_eq!(peer, std::net::SocketAddr::new(expected, 8443), "{}", case.label);
                case.check(false);
                if good6.is_some() {
                    case.check(true);
                }
            }
        }
    }

    /// dialer-proxy：SS 前置下出口节点的域名走本地的节点解析。
    /// 前置节点的端口没人听，解析完连不上就结束——只验解析这一步问的是谁
    #[tokio::test]
    async fn dialer_proxy_exit_resolves_through_the_node_resolver() {
        let closed = {
            let spare = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            spare.local_addr().unwrap().port()
        };
        for case in scenarios(Some(Ipv4Addr::new(10, 0, 8, 2)), None).await {
            let cfg = case.config(serde_json::json!([
                {"name":"front","type":"ss","server":"127.0.0.1","port":closed,"cipher":"aes-128-gcm","password":"p"},
                {"name":"exit","type":"socks5","server":HOST,"port":1080,"dialer-proxy":"front"}
            ]));
            let (_app, inner) = tokio::io::duplex(1024);
            let relayed = timeout(
                Duration::from_secs(5),
                forward(crate::observe::Metered::hop(inner), flow(), &cfg, &case.net, Target::Proxy(1), Command::Tcp(None), Vec::new()),
            )
            .await
            .expect("连不上前置节点应当立刻结束");
            assert!(relayed.is_err(), "{}", case.label);
            case.check(false);
        }
    }
}

#[cfg(test)]
mod direct_copy_tests {
    use super::*;

    #[tokio::test]
    async fn half_closed_upload_still_receives_short_and_bulk_replies() {
        let (mut app, input) = tokio::io::duplex(257);
        let (wire, mut peer) = tokio::io::duplex(1021);
        let relay = direct_copy(crate::observe::Metered::hop(input), Box::new(wire));
        let payload: Vec<u8> = (0..600_000).map(|i| (i % 251) as u8).collect();
        let client = async {
            app.write_all(b"hello").await.unwrap();
            let mut reply = [0; 2];
            app.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ok");
            app.shutdown().await.unwrap();
            let mut received = Vec::new();
            app.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
        };
        let server = async {
            let mut hello = [0; 5];
            peer.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"hello");
            peer.write_all(b"ok").await.unwrap();
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
            peer.write_all(&payload).await.unwrap();
            peer.shutdown().await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let (result, _, _) = tokio::join!(relay, client, server);
            result.unwrap();
        }).await.unwrap();
    }
}

pub(crate) async fn http(
    s: &mut BufReader<BoxStream>,
    p: &Proxy,
    dst: SocketAddrV4,
    hostname: Option<&str>,
) -> io::Result<()> {
    let dst = crate::datagram::authority(dst, hostname);
    let mut req = format!("CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\n");
    if let (Some(user), Some(password)) = (&p.username, &p.password) {
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode(format!("{user}:{password}"))
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let mut header = Vec::new();
    let mut limited = s.take(8192);
    loop {
        let start = header.len();
        if limited.read_until(b'\n', &mut header).await? == 0 {
            return Err(invalid("incomplete CONNECT response"));
        }
        if &header[start..] == b"\r\n" {
            break;
        }
    }
    let line = header.split(|&c| c == b'\n').next().unwrap_or(&[]);
    let mut fields = line.split(|&c| c == b' ');
    if !matches!(fields.next(), Some(b"HTTP/1.0" | b"HTTP/1.1"))
        || fields.next().map(|f| f.strip_suffix(b"\r").unwrap_or(f)) != Some(b"200")
    {
        return Err(invalid("CONNECT refused"));
    }
    Ok(())
}
pub(crate) async fn socks(
    s: &mut BufReader<BoxStream>,
    p: &Proxy,
    command: u8,
    dst: SocketAddrV4,
    hostname: Option<&str>,
) -> io::Result<(Option<Ipv4Addr>, u16)> {
    let auth = p.username.is_some();
    let method = if auth { 2 } else { 0 };
    s.write_all(&[5, 1, method]).await?;
    s.flush().await?;
    let mut response = [0; 2];
    s.read_exact(&mut response).await?;
    if response != [5, method] {
        return Err(invalid("SOCKS negotiation failed"));
    }
    if let (Some(u), Some(pw)) = (&p.username, &p.password) {
        let mut msg = vec![1, u.len() as u8];
        msg.extend_from_slice(u.as_bytes());
        msg.push(pw.len() as u8);
        msg.extend_from_slice(pw.as_bytes());
        s.write_all(&msg).await?;
        s.flush().await?;
        s.read_exact(&mut response).await?;
        if response != [1, 0] {
            return Err(invalid("SOCKS authentication failed"));
        }
    }
    let mut req = vec![5, command, 0];
    req.extend(crate::datagram::socks_address(dst, hostname)?);
    s.write_all(&req).await?;
    s.flush().await?;
    let mut reply = [0; 4];
    s.read_exact(&mut reply).await?;
    if reply[..3] != [5, 0, 0] {
        return Err(invalid("SOCKS request refused"));
    }
    let len = match reply[3] {
        1 => 4,
        4 => 16,
        3 => s.read_u8().await? as usize,
        _ => return Err(invalid("invalid SOCKS reply")),
    };
    let mut bound = [0; 257];
    s.read_exact(&mut bound[..len + 2]).await?;
    let ip = (reply[3] == 1).then(|| Ipv4Addr::new(bound[0], bound[1], bound[2], bound[3]));
    Ok((ip, u16::from_be_bytes([bound[len], bound[len + 1]])))
}

#[cfg(test)]
mod outcome_text_tests {
    use super::*;

    #[test]
    fn sizes_and_ages_read_naturally() {
        assert_eq!(bytes_text(0), "0 B");
        assert_eq!(bytes_text(1023), "1023 B");
        assert_eq!(bytes_text(1536), "1.5 KB");
        assert_eq!(bytes_text(3 * 1_048_576), "3.0 MB");
        assert_eq!(age_text(Duration::from_millis(1_250)), "1.2 秒");
        assert_eq!(age_text(Duration::from_secs(556)), "9 分 16 秒");
        assert_eq!(age_text(Duration::from_secs(3 * 3600 + 5 * 60)), "3 时 5 分");
    }
}
