use crate::datagram::Codec;
use crate::{
    config::{invalid, Config, Kind, Proxy, Target},
    nat::Flow,
    transport::BoxStream,
};

#[derive(Clone, Copy)]
pub(crate) enum Command<'a> {
    Tcp(Option<&'a str>),
    Udp(Codec, Option<&'a str>),
    MuxCarrier,
}

use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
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
    net.protect_to(crate::socket::handle(&sock),addr.ip())?;
    sock.connect(addr).await
}
pub(crate) async fn dial_host(cfg:&Config,net:&impl Network,host:&str,port:u16)->io::Result<tokio::net::TcpStream>{
    let host=host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip)=host.parse::<std::net::IpAddr>(){
        if ip.is_ipv6() && !cfg.ipv6{return Err(invalid("IPv6 disabled"))}
        return dial_address(net,(ip,port).into()).await;
    }
    let override_ips=crate::panel::override_ips(host,port).map(|v|v.into_iter().map(std::net::IpAddr::V4).collect::<Vec<_>>());
    let specified=override_ips.as_deref().or_else(||cfg.hosts.get(host));
    let mut last=invalid("no usable outbound endpoint");
    if let Some(ips)=specified{
        for ip in ips.iter().copied().filter(|ip|ip.is_ipv4()||cfg.ipv6){
            match dial_address(net,(ip,port).into()).await{Ok(s)=>return Ok(s),Err(e)=>last=e}
        }
        return Err(last);
    }
    match net.resolve(host).await {
        Ok(ips)=>for ip in ips {match dial_address(net,(ip,port).into()).await{Ok(s)=>return Ok(s),Err(e)=>last=e}},
        Err(e)=>last=e,
    }
    if cfg.ipv6 {if let Ok(ips)=net.resolve6(host).await{for ip in ips{match dial_address(net,(ip,port).into()).await{Ok(s)=>return Ok(s),Err(e)=>last=e}}}}
    Err(last)
}

pub async fn relay(
    client: impl crate::transport::Stream + 'static,
    flow: Flow,
    config: &std::sync::Arc<Config>,
    network: &impl Network,
) -> io::Result<()> {
    let mut flow = flow;
    let mapped = crate::fake_ip::resolve(*flow.dst.ip())?;
    let host = mapped
        .as_ref()
        .map(|(name, _)| name.clone())
        .or_else(|| crate::dns::name(*flow.dst.ip()))
        .unwrap_or_default();
    let original_ip = mapped.is_none();
    if let Some((_, ip)) = mapped {
        flow.dst.set_ip(ip);
    }
    let target = config.select_with_origin(flow.src, flow.dst, false, &host, original_ip);
    relay_selected(
        client,
        flow,
        config,
        network,
        target,
        "Tun",
        &host,
        !original_ip,
        Vec::new(),
    )
    .await
}

pub async fn relay_selected(
    client: impl crate::transport::Stream + 'static,
    flow: Flow,
    config: &std::sync::Arc<Config>,
    network: &impl Network,
    target: Target,
    inbound: &str,
    host: &str,
    destination_was_named: bool,
    early: Vec<u8>,
) -> io::Result<()> {
    let (client, mut stop) =
        crate::observe::Metered::new(client, flow, config, target, inbound, host, early);
    let remote_name = (destination_was_named
        && host.parse::<Ipv4Addr>().is_err()
        && config.hosts.get(host).is_none()
        && crate::config::valid_server(host))
        .then_some(host);
    tokio::select! {
        result = forward(client,flow,config,network,target,Command::Tcp(remote_name), Vec::new()) => {
            if let Err(err)=&result {crate::observe::log("warning",&format!("{} {}",flow.dst,err));}
            result
        },
        _ = &mut stop => Ok(())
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
            Target::Direct => None,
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
        if proxy.is_some_and(|p| matches!(p.kind, Kind::Wireguard | Kind::Tailscale)) {
            let Target::Proxy(index)=target else {unreachable!()};
            let Command::Tcp(host)=command else{return Err(invalid("unsupported mesh carrier"));};
            let (mut stream, _registration) = connect_mesh(config, index, network, flow, host).await?;
            let mut client=client;
            return tokio::io::copy_bidirectional(&mut client,&mut stream).await.map(|_|());
        }
        if let Some(node) = proxy.filter(|p| p.mieru_udp()) {
            if node
                .dialer
                .as_deref()
                .is_some_and(|name| !matches!(config.target(name), Some(Target::Direct)))
            {
                return Err(invalid("Mieru UDP needs a datagram-capable dialer"));
            }
            return crate::mieru::packet::relay(client, node, config, network, flow, command).await;
        }
        if let Some(p) = proxy.filter(|p| p.kind == Kind::Hysteria2) {
            return p
                .quic
                .relay(
                    client,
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
        if let Some((p, parent)) = proxy.and_then(|p| p.dialer.as_ref().map(|name| (p, name))) {
            let parent = config
                .target(parent)
                .ok_or(invalid("unavailable dialer-proxy"))?;
            match parent {
                Target::Reject => return Err(invalid("dialer-proxy rejected")),
                Target::Direct => {}
                Target::Proxy(i) => {
                    let first = &config.proxies[i];
                    let name_capable = matches!(first.kind, Kind::Http | Kind::Socks5 | Kind::Ssh);
                    let port = p.dial_port()?;
                    let ips = crate::panel::override_ips(&p.server, port)
                        .or_else(|| config.hosts.ipv4(&p.server));
                    let (dst, name) =
                        if let Some(ip) = ips.as_ref().and_then(|v| v.first()).copied() {
                            (SocketAddrV4::new(ip, port), None)
                        } else if let Ok(ip) = p.server.parse() {
                            (SocketAddrV4::new(ip, port), None)
                        } else if name_capable && ips.is_none() {
                            (
                                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port),
                                Some(p.server.as_str()),
                            )
                        } else {
                            let ips = match ips {
                                Some(v) => v,
                                None => network.resolve(&p.server).await?,
                            };
                            (
                                SocketAddrV4::new(
                                    *ips.first().ok_or(invalid("no IPv4 proxy endpoint"))?,
                                    port,
                                ),
                                None,
                            )
                        };
                    let hop = WireSource::Hop {
                        target: parent,
                        flow: Flow { src: flow.src, dst },
                        host: name.map(str::to_owned),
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
    req: crate::xhttp::Dial,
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
        if matches!(parent, Target::Reject) {
            return Err(invalid("XHTTP dialer rejected"));
        }
        let ips = if let Some(ips) = crate::panel::override_ips(&req.server, req.port) {
            ips
        } else if let Ok(ip) = req.server.parse() {
            vec![ip]
        } else if let Some(ips) = config.hosts.ipv4(&req.server) {
            ips
        } else {
            network.resolve(&req.server).await?
        };
        let dst = SocketAddrV4::new(*ips.first().ok_or(invalid("no XHTTP endpoint"))?, req.port);
        if let Target::Proxy(i) = parent {
            if matches!(config.proxies[i].kind, Kind::Wireguard | Kind::Tailscale) {
                let (wire, guard) = overlay(config,i,dst).await?;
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
            let socket = TcpSocket::new_v4()?;
            network.protect(crate::socket::handle(&socket))?;
            match socket.connect(SocketAddrV4::new(ip, req.port).into()).await {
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
                        Command::Tcp(Some(&req.server)),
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

enum WireSource {
    Direct,
    Opened(BoxStream),
    Hop {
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
            flow,
            host,
            path,
        } = self
        else {
            return Ok(None);
        };
        let p = &config.proxies[*i];
        if matches!(p.kind, Kind::Wireguard | Kind::Tailscale) {
            let (mut stream, owner) = overlay(config,*i, flow.dst).await?;
            return Ok(Some(crate::carrier::pipe(move |mut inner| async move {
                let _keep = owner;
                tokio::io::copy_bidirectional(&mut stream, &mut inner).await?;
                Ok(())
            })));
        }
        let (config, network, host, path) =
            (config.clone(), network.clone(), host.clone(), path.clone());
        let (flow, target) = (*flow, Target::Proxy(*i));
        Ok(Some(crate::carrier::pipe(move |inner| async move {
            forward(
                crate::observe::Metered::hop(inner),
                flow,
                &config,
                &network,
                target,
                Command::Tcp(host.as_deref()),
                path,
            )
            .await
        })))
    }
}

async fn stream_relay(
    mut client: crate::observe::Metered,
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
        .filter(|p| (p.flow.is_some() && udp.is_none()) || p.kind == Kind::Miu)
        .map(|_| std::sync::Arc::<crate::record_tls::Switch>::default());
    let connect = async {
        if proxy.is_some_and(|p| p.xhttp.is_some()) {
            return match source {
                WireSource::Opened(stream) => Ok(stream),
                _ => Err(invalid("missing XHTTP stream")),
            };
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
                        let addr=hostname.and_then(|s|s.parse::<std::net::Ipv6Addr>().ok())
                            .map_or_else(||dst.into(),|ip|(ip,dst.port()).into());
                        dial_address(network,addr).await?
                    },
                    Some(p)=>dial_host(config,network,&p.server,p.dial_port()?).await?,
                };
                tcp.set_nodelay(true)?;
                Box::new(tcp)
            };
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
            wire = p.carrier.open(wire).await?;
            if let Some(shadow) = &p.shadow_tls {
                wire = shadow.connect(wire).await?;
            }
            if let Some(obfs) = &p.obfs {
                wire = obfs.open(wire);
            }
        }
        Ok::<_, io::Error>(wire)
    };
    if let Some(p) = proxy.filter(|p| p.kind == Kind::Miu) {
        return crate::miu::relay(
            client,
            timeout(Duration::from_secs(10), connect).await??,
            crate::datagram::stream_address(flow.dst, hostname, udp)?,
            p.psk.as_deref().ok_or(invalid("missing Miu PSK"))?,
            record_switch
                .as_deref()
                .ok_or(invalid("missing Miu record transport"))?,
        )
        .await;
    }
    if let Some(p) = proxy.filter(|p| p.kind == Kind::Mieru) {
        return crate::mieru::relay(
            client,
            timeout(Duration::from_secs(10), connect).await??,
            flow.dst,
            udp.is_some(),
            hostname,
            p.username
                .as_deref()
                .ok_or(invalid("missing Mieru username"))?,
            p.password
                .as_deref()
                .ok_or(invalid("missing Mieru password"))?,
        )
        .await;
    }
    if let Some(p) = proxy.filter(|p| p.kind == Kind::Snell) {
        return crate::snell::relay(
            client,
            connect,
            flow.dst,
            hostname,
            p,
            udp.is_some(),
            chained,
        )
        .await;
    }
    if let Some(p) = proxy.filter(|p| p.kind == Kind::Ssh) {
        if udp.is_some() {
            return Err(invalid("SSH does not carry UDP"));
        }
        return crate::ssh::relay(
            client,
            p.ssh.as_ref().ok_or(invalid("missing SSH plan"))?,
            p.username.as_deref().ok_or(invalid("missing SSH username"))?,
            p.password.as_deref(),
            flow.dst,
            hostname,
            chained,
            connect,
        )
        .await;
    }
    if let Some(p) = proxy.filter(|p| p.kind == Kind::Vmess) {
        let wire = timeout(Duration::from_secs(10), connect).await??;
        let chacha = matches!(
            p.cipher.as_deref(),
            Some("chacha20-poly1305" | "chacha20-ietf-poly1305")
        );
        return crate::vmess::relay(
            client,
            wire,
            flow.dst,
            hostname,
            p.uuid.ok_or(invalid("missing VMess UUID"))?,
            chacha,
            udp,
        )
        .await;
    }
    if let Some(method) = proxy.and_then(|p| p.ss.as_ref()) {
        let wire = timeout(Duration::from_secs(10), connect).await??;
        return method.relay(client, wire, flow.dst, hostname).await;
    }
    if let Some(p) = proxy.filter(|p| p.kind == Kind::Anytls) {
        // A session carried by this flow's front hop ends when that hop is dropped.
        let isolated = crate::anytls::Pool::default();
        let pool = if chained { &isolated } else { &p.sessions };
        return pool
            .relay(
                client,
                crate::datagram::stream_address(flow.dst, hostname, udp)?,
                p.password.as_deref().ok_or(invalid("missing password"))?,
                connect,
            )
            .await;
    }
    let mut remote = timeout(Duration::from_secs(10), async {
        let wire = connect.await?;
        let wire = if let Some(enc) = proxy.and_then(|p| p.vless_encryption.as_ref()) {
            enc.connect(wire, record_switch.clone()).await?
        } else {
            wire
        };
        let mut s = BufReader::new(wire);
        if let Some(p) = proxy {
            match p.kind {
                Kind::Wireguard
                | Kind::Tailscale
                | Kind::Miu
                | Kind::Mieru
                | Kind::Anytls
                | Kind::Ss
                | Kind::Vmess
                | Kind::Snell
                | Kind::Ssh
                | Kind::Hysteria2 => return Err(invalid("unexpected stream relay path")),
                Kind::Http => http(&mut s, p, flow.dst, hostname).await?,
                Kind::Socks5 => {
                    socks(&mut s, p, 1, flow.dst, hostname).await?;
                }
                Kind::Trojan => {
                    use sha2::{Digest, Sha224};
                    let digest = Sha224::digest(
                        p.password
                            .as_deref()
                            .ok_or(invalid("missing password"))?
                            .as_bytes(),
                    );
                    let mut header = format!("{digest:x}\r\n").into_bytes();
                    header.push(if udp.is_some() { 3 } else { 1 });
                    header.extend(crate::datagram::socks_address(flow.dst, hostname)?);
                    header.extend_from_slice(b"\r\n");
                    s.write_all(&header).await?;
                }
                Kind::Vless => {
                    let mut header = vec![0];
                    header.extend_from_slice(p.uuid.ok_or(invalid("missing UUID"))?.as_bytes());
                    if let Some(flow) = p.flow.as_ref().filter(|_| udp.is_none()) {
                        header.extend_from_slice(&[(flow.len() + 2) as u8, 10, flow.len() as u8]);
                        header.extend_from_slice(flow.as_bytes());
                    } else {
                        header.push(0);
                    }
                    let command = udp.map_or(1, Codec::v_command);
                    header.push(command);
                    if command != 3 {
                        header.extend(crate::datagram::vmess_address(flow.dst, hostname)?);
                    }
                    s.write_all(&header).await?;
                }
            }
            s.flush().await?;
        }
        Ok::<_, io::Error>(s)
    })
    .await??;
    if proxy.is_some_and(|p| p.kind == Kind::Vless) {
        // The peer may wait for application data before sending its response header.
        let (mut from_app, mut to_app) = client.split();
        let (from_node, mut to_node) = tokio::io::split(remote);
        let upload = async {
            if let Some(switch) = &record_switch {
                return crate::vision::upload(
                    from_app,
                    to_node,
                    proxy.unwrap().uuid.unwrap().as_bytes(),
                    switch,
                )
                .await;
            }
            tokio::io::copy(&mut from_app, &mut to_node).await?;
            to_node.shutdown().await
        };
        let download = async {
            let mut from_node = BufReader::with_capacity(64 * 1024, from_node);
            let mut header = [0; 2];
            from_node.read_exact(&mut header).await?;
            if header[0] != 0 {
                return Err(invalid("invalid VLESS response version"));
            }
            let mut extra = [0; 255];
            from_node
                .read_exact(&mut extra[..header[1] as usize])
                .await?;
            if let Some(switch) = &record_switch {
                return crate::vision::download(
                    from_node,
                    to_app,
                    proxy.unwrap().uuid.unwrap().as_bytes(),
                    switch,
                )
                .await;
            }
            tokio::io::copy_buf(&mut from_node, &mut to_app).await?;
            to_app.shutdown().await
        };
        tokio::try_join!(upload, download)?;
    } else {
        tokio::io::copy_bidirectional_with_sizes(&mut client, &mut remote, 32768, 32768).await?;
    }
    Ok(())
}

async fn http(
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
