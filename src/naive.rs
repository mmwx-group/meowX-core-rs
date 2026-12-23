//! naive 出站（NaiveProxy）：TLS 之上的 HTTP/2 CONNECT，带 HTTP/1.1 CONNECT 回退；protocol 写 quic 时是 HTTP/3 CONNECT。
//!
//! 协议、TLS 和 QUIC 都在 `chromium-net`（Chromium 客户端网络栈与 BoringSSL 的移植）里，这里只做内核这一头：解析节点字段，给它拨到
//! 服务器的线路（按内核的节点解析、保护 socket、dialer-proxy），再把一条隧道接到应用的连接上。
//!
//! HTTP/2 会话由许多条流量共用，所以拨号不挂在某条流量上：每个节点一个 `Client`，会话断了由它自己重拨。它跑在 `chromium-net`
//! 自己的网络线程上；拨号和 DNS 回到内核的运行时去做，免得前置节点、DNS 的共享会话落在那个会随 naive 一起结束的线程里。
use crate::{
    config::{diagnostic, invalid, Config, Proxy, Target},
    datagram::Codec,
    observe::Metered,
    relay::{Command, Network, NodeWire},
    udp_batch::RECEIVE_BUFFER,
};
use meow_chromium_net as chromium;
use meow_chromium_net::{
    net_base::{self, *},
    net_http3, net_socket,
};
use serde_json::{Map, Value};
use std::{
    future::Future,
    io,
    net::{SocketAddr, SocketAddrV4},
    pin::Pin,
    rc::Rc,
    sync::{Arc, Mutex, Weak},
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    runtime::Handle,
    time::timeout,
};

/// 开隧道的时限，同其它协议的拨号加握手
const HANDSHAKE: Duration = Duration::from_secs(10);
/// dialer-proxy 换了前置节点就是另一条线路，各用各的会话；最多留这么多份
const MAX_CLIENTS: usize = 8;

/// UDP over TCP 的保留目标（sing 的 uot 包）
const UOT_V1: &str = "sp.udp-over-tcp.arpa";
const UOT_V2: &str = "sp.v2.udp-over-tcp.arpa";

/// naive 专有的节点字段，在通用解析之前取走
pub struct Options {
    protocol: chromium::Protocol,
    sni: Option<String>,
    ca: Option<String>,
    extra_headers: String,
    uot: bool,
    uot_version: i32,
    insecure_concurrency: i32,
    idle_timeout: i32,
    tunnel_timeout: i32,
}

fn text(map: &mut Map<String, Value>, key: &str) -> io::Result<Option<String>> {
    match map.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s).filter(|s| !s.trim().is_empty())),
        Some(_) => Err(diagnostic("naive 的 protocol、sni、ca、extra-headers 要写成字符串")),
    }
}
/// 同 mihomo：缺省与 0 都表示用默认值，不能为负
fn number(map: &mut Map<String, Value>, key: &str) -> io::Result<i32> {
    let value = match map.remove(key) {
        None | Some(Value::Null) => return Ok(0),
        Some(Value::String(s)) => s.trim().parse().ok(),
        Some(v) => v.as_i64(),
    };
    value
        .and_then(|n| i32::try_from(n).ok())
        .filter(|n| *n >= 0)
        .ok_or_else(|| diagnostic("naive 的 insecure-concurrency、idle-timeout、tunnel-timeout、udp-over-tcp-version 要写成不小于 0 的整数"))
}

impl Options {
    pub fn take(fields: &mut Value) -> io::Result<Option<Self>> {
        if fields["type"] != "naive" {
            return Ok(None);
        }
        let Some(map) = fields.as_object_mut() else { return Ok(None) };
        let protocol = match text(map, "protocol")?.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("https") => chromium::Protocol::Https,
            Some("http") => chromium::Protocol::Http,
            Some("quic") => chromium::Protocol::Quic,
            Some(_) => return Err(diagnostic("naive 的 protocol 只能是 https、http 或 quic")),
        };
        // sni 同时是代理的源站名（:authority 与证书名）；不走 TLS 时也用得上，但通用解析不许没有 TLS 的节点写 sni
        let sni = text(map, "sni")?;
        if let (true, Some(sni)) = (protocol != chromium::Protocol::Http, &sni) {
            map.insert("sni".into(), Value::from(sni.as_str()));
        }
        // 有没有 TLS 只看 protocol
        map.remove("tls");
        let uot = match map.remove("udp-over-tcp") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(on)) => on,
            Some(_) => return Err(diagnostic("naive 的 udp-over-tcp 要写成 true 或 false")),
        };
        Ok(Some(Self {
            protocol,
            sni,
            ca: text(map, "ca")?,
            extra_headers: text(map, "extra-headers")?.unwrap_or_default(),
            uot,
            uot_version: number(map, "udp-over-tcp-version")?,
            insecure_concurrency: number(map, "insecure-concurrency")?,
            idle_timeout: number(map, "idle-timeout")?,
            tunnel_timeout: number(map, "tunnel-timeout")?,
        }))
    }

    /// `roots` 是整份配置额外信任的根证书
    pub fn build(self, node: &Proxy, roots: &[String]) -> io::Result<Plan> {
        let codec = match self.uot_version {
            // mihomo 没写版本时用 v1
            0 | 1 => Codec::UotLegacy,
            2 => Codec::Uot,
            _ => return Err(diagnostic("naive 的 udp-over-tcp-version 只能是 1 或 2")),
        };
        // 证书指纹、跳过校验、ca（替换根证书库）依次优先，同别的节点
        let trust = match (node.pin.as_deref(), self.ca) {
            (Some(pin), _) => chromium::Trust::Pinned(crate::cert::parse(pin)?),
            _ if node.insecure => chromium::Trust::Unverified,
            (None, Some(ca)) => chromium::Trust::Roots(ca.into_bytes()),
            (None, None) => chromium::Trust::ChromeRoots(roots.iter().map(|pem| pem.clone().into_bytes()).collect()),
        };
        let server = self.sni.unwrap_or_else(|| node.server.clone());
        let config = chromium::Config {
            server_name: server.trim_matches(['[', ']']).to_owned(),
            port: node.port,
            username: node.username.clone().unwrap_or_default(),
            password: node.password.clone().unwrap_or_default(),
            protocol: self.protocol,
            insecure_concurrency: self.insecure_concurrency,
            extra_headers: self.extra_headers,
            idle_timeout: self.idle_timeout,
            tunnel_timeout: self.tunnel_timeout,
            trust,
            ech: node.ech_opts.as_ref().is_some_and(|ech| ech.enabled()),
        };
        config.check().map_err(invalid)?;
        Ok(Plan { config, udp: (node.udp && self.uot).then_some(codec), clients: Mutex::default() })
    }
}

pub struct Plan {
    config: chromium::Config,
    /// 节点开了 udp 与 udp-over-tcp 时的编码
    pub(crate) udp: Option<Codec>,
    /// 按前置节点分开（直连是 None）
    clients: Mutex<Vec<(Option<usize>, Arc<chromium::Client>)>>,
}

impl Plan {
    pub fn tls(&self) -> bool {
        self.config.protocol != chromium::Protocol::Http
    }

    fn client<N: Network>(
        &self,
        config: &Arc<Config>,
        index: usize,
        parent: Target,
        network: &N,
    ) -> io::Result<Arc<chromium::Client>> {
        let via = if let Target::Proxy(i) = parent { Some(i) } else { None };
        let mut clients = self.clients.lock().unwrap();
        if let Some((_, client)) = clients.iter().find(|(key, _)| *key == via) {
            return Ok(client.clone());
        }
        let node = Node {
            // 配置拥有节点，节点拥有这个 client：这里只能弱引用
            config: Arc::downgrade(config),
            index,
            parent,
            quic: self.config.protocol == chromium::Protocol::Quic,
            network: network.clone(),
            runtime: Handle::current(),
        };
        let client = Arc::new(chromium::Client::new(&self.config, move || node.host()).map_err(invalid)?);
        if clients.len() >= MAX_CLIENTS {
            clients.remove(0);
        }
        clients.push((via, client.clone()));
        Ok(client)
    }

    fn forget(&self, client: &Arc<chromium::Client>) {
        self.clients.lock().unwrap().retain(|(_, c)| !Arc::ptr_eq(c, client));
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn relay(
        &self,
        app: Metered,
        config: &Arc<Config>,
        index: usize,
        parent: Target,
        dst: SocketAddrV4,
        command: Command<'_>,
        network: &impl Network,
    ) -> io::Result<()> {
        if parent.rejects() {
            return Err(invalid("dialer-proxy rejected"));
        }
        // 拨号在别的线程上、只带得回错误码，前置节点不能用的原因在这里说清
        if self.config.protocol == chromium::Protocol::Quic {
            if let Target::Proxy(i) = config.packet_hop(Some(parent))? {
                if !crate::udp::supported(config, &config.proxies[i]) {
                    return Err(diagnostic("naive 用 quic 时，dialer-proxy 选中的节点要支持 UDP"));
                }
            }
        }
        let (host, port) = match command {
            Command::Udp(Codec::Uot, _) => (UOT_V2.to_owned(), 0),
            Command::Udp(Codec::UotLegacy, _) => (UOT_V1.to_owned(), 0),
            Command::Udp(..) | Command::MuxCarrier => return Err(invalid("unexpected naive command")),
            Command::Tcp(Some(host)) => (host.to_owned(), dst.port()),
            Command::Tcp(None) => (dst.ip().to_string(), dst.port()),
        };
        // 流量结束前握着 client：换网络或换前置节点时它会从表里拿掉，已有的隧道照常用完
        let client = self.client(config, index, parent, network)?;
        let tunnel = match timeout(HANDSHAKE, client.dial(&host, port)).await? {
            Ok(tunnel) => tunnel,
            Err(err) => {
                if err.error == ERR_ABORTED {
                    self.forget(&client);
                }
                return Err(refusal(err, &self.config));
            }
        };
        if let Some(session) = app.session() {
            session.ready();
        }
        let tunnel = Tunnel { io: tunnel, sealed: false, ended: false };
        match crate::relay::growing_copy(app, tunnel).await {
            Err(err) => match net_base::net_error_from_io_error(&err) {
                // 隧道已经正常关掉：服务端先关、应用又写了一点（TLS 的 close_notify），或空闲清理
                Some(ERR_ABORTED) => Ok(()),
                Some(code) => Err(describe(code)),
                None => Err(err),
            },
            done => done,
        }
    }
}

/// 换了网络：旧线路上的会话都不能用了，新流量重新建（Chromium 是 OnIPAddressChanged 时关掉所有会话）
pub fn network_changed(config: &Config) {
    for plan in config.proxies.iter().filter_map(|p| p.naive.as_ref()) {
        plan.clients.lock().unwrap().clear();
    }
}

/// 服务端先答完时，隧道还能把剩下的响应读出来，但已经不收上行了。这不算转发出错：丢掉写不出去的上行，以读到的结果为准
struct Tunnel {
    io: chromium::TunnelStream,
    sealed: bool,
    ended: bool,
}
impl AsyncRead for Tunnel {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let (room, before) = (buf.remaining(), buf.filled().len());
        let result = Pin::new(&mut self.io).poll_read(cx, buf);
        if let Poll::Ready(result) = &result {
            self.ended = result.is_err() || room > 0 && buf.filled().len() == before;
        }
        result
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.sealed && !self.ended {
            return Poll::Ready(Ok(data.len()));
        }
        match Pin::new(&mut self.io).poll_write(cx, data) {
            Poll::Ready(Err(_)) if !self.ended => {
                self.sealed = true;
                Poll::Ready(Ok(data.len()))
            }
            result => result,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.sealed {
            return Poll::Ready(Ok(()));
        }
        // 对方已经关了，半关闭没有意义，读那边会给出真正的结果
        Pin::new(&mut self.io).poll_shutdown(cx).map(|_| Ok(()))
    }
}

/// Chromium 的错误码换成内核别处用的说法
fn describe(code: NetError) -> io::Error {
    use io::ErrorKind::*;
    let kind = match code {
        ERR_CONNECTION_RESET => ConnectionReset,
        ERR_CONNECTION_REFUSED => ConnectionRefused,
        ERR_CONNECTION_ABORTED => ConnectionAborted,
        ERR_CONNECTION_CLOSED | ERR_EMPTY_RESPONSE => UnexpectedEof,
        ERR_TIMED_OUT | ERR_CONNECTION_TIMED_OUT => TimedOut,
        ERR_ADDRESS_UNREACHABLE => HostUnreachable,
        ERR_INTERNET_DISCONNECTED => NetworkUnreachable,
        ERR_PROXY_AUTH_UNSUPPORTED | ERR_PROXY_AUTH_REQUESTED | ERR_INVALID_AUTH_CREDENTIALS => {
            return diagnostic("naive 用户名或密码错误");
        }
        ERR_TUNNEL_CONNECTION_FAILED => return diagnostic("naive 服务端拒绝建立隧道"),
        ERR_CERT_COMMON_NAME_INVALID => return explain("naive 服务端证书的域名不符，请检查 sni", code),
        ERR_CERT_DATE_INVALID => return explain("naive 服务端证书过期或还没生效，也可能是本机时间不对", code),
        ERR_CERT_AUTHORITY_INVALID => return explain("naive 服务端证书不是受信任的机构签发的", code),
        code if net_base::is_certificate_error(code) => return explain("naive 服务端证书有问题", code),
        ERR_ECH_NOT_NEGOTIATED => return diagnostic("naive 服务端没有接受 ECH（ECH 配置过期，或服务端没有开）"),
        ERR_ECH_FALLBACK_CERTIFICATE_INVALID => {
            return diagnostic("naive 服务端没有接受 ECH，外层域名的证书也不对（ECH 配置过期，或服务端没有开）");
        }
        ERR_STRICT_ECH_REQUIRED => return diagnostic("naive 没有可用的 ECH 配置（DNS 里没有，或服务端不认又没给新的）"),
        ERR_QUIC_PROTOCOL_ERROR | ERR_QUIC_HANDSHAKE_FAILED => return explain("naive 的 QUIC 连接出错", code),
        ERR_SSL_PROTOCOL_ERROR | ERR_SSL_VERSION_OR_CIPHER_MISMATCH => {
            return explain("naive 服务端的 TLS 握手出错", code);
        }
        #[cfg(unix)]
        ERR_INSUFFICIENT_RESOURCES => return io::Error::from_raw_os_error(libc::EMFILE),
        code => return io::Error::other(format!("naive: {}", net_base::error_to_string(code))),
    };
    kind.into()
}

fn explain(text: &str, code: NetError) -> io::Error {
    io::Error::other(format!("{text}（{}）", net_base::error_to_string(code).trim_start_matches("net::")))
}

/// 开隧道失败的说明。Chromium 交出来的错误码很笼统（连不上服务器、证书不对、QUIC 出错各只有一个），
/// 连接服务器时 TLS 或 QUIC 那一层给了原因的，以那个为准
fn refusal(err: chromium::DialError, config: &chromium::Config) -> io::Error {
    let Some(failure) = err.failure else {
        return describe(err.error);
    };
    match failure.error {
        code if net_base::is_certificate_error(code) && matches!(config.trust, chromium::Trust::Pinned(_)) => {
            diagnostic("naive 服务端证书与填写的指纹不符")
        }
        // 普通的「超时」看不出是 UDP 的问题
        ERR_TIMED_OUT if config.protocol == chromium::Protocol::Quic => {
            diagnostic("naive 服务端的 QUIC 没有回应（UDP 不通，或服务端没有开 QUIC）")
        }
        ERR_QUIC_PROTOCOL_ERROR | ERR_QUIC_HANDSHAKE_FAILED if !failure.detail.is_empty() => {
            io::Error::other(format!("naive 的 QUIC 连接出错：{}", failure.detail.trim_start_matches("quic: ")))
        }
        code => describe(code),
    }
}

/// 内核的错误换成 Chromium 的错误码
fn code(err: &io::Error) -> NetError {
    if crate::socket::local_exhaustion(err) {
        return ERR_INSUFFICIENT_RESOURCES;
    }
    match err.kind() {
        io::ErrorKind::TimedOut => ERR_CONNECTION_TIMED_OUT,
        _ => net_base::map_system_error(err),
    }
}

/// 网络线程上的宿主：怎么连到这个节点的服务器
struct Node<N> {
    config: Weak<Config>,
    index: usize,
    parent: Target,
    quic: bool,
    network: N,
    runtime: Handle,
}

impl<N: Network> Node<N> {
    fn host(self) -> chromium::Host {
        let node = Rc::new(self);
        let datagram = node.quic.then(|| {
            let (resolver, dialer) = (node.clone(), node.clone());
            net_http3::Network {
                resolve: Rc::new(move || {
                    let node = resolver.clone();
                    Box::pin(async move { node.address().await.map_err(|err| code(&err)) })
                }),
                dial: Rc::new(move |addr| {
                    let node = dialer.clone();
                    Box::pin(async move { node.dial_udp(addr).await.map_err(|err| code(&err)) })
                }),
            }
        });
        let (resolver, dialer) = (node.clone(), node);
        chromium::Host {
            datagram,
            network: net_socket::Network {
                resolve: Rc::new(move || {
                    let node = resolver.clone();
                    Box::pin(async move { node.endpoint().await.map_err(|err| code(&err)) })
                }),
                dial: Rc::new(move |_, _| {
                    let node = dialer.clone();
                    Box::pin(async move { node.dial().await.map_err(|err| code(&err)) })
                }),
            },
        }
    }

    fn config(&self) -> io::Result<Arc<Config>> {
        self.config.upgrade().ok_or(invalid("configuration was replaced"))
    }

    /// 在内核的运行时上跑；调用方不等了就取消
    async fn run<T: Send + 'static>(&self, work: impl Future<Output = io::Result<T>> + Send + 'static) -> io::Result<T> {
        let mut task = tokio::task::JoinSet::new();
        task.spawn_on(work, &self.runtime);
        task.join_next().await.ok_or(invalid("missing dial task"))?.map_err(io::Error::other)?
    }

    async fn ech(&self) -> io::Result<Option<crate::ech::Selected>> {
        let (config, network, index) = (self.config()?, self.network.clone(), self.index);
        let Some(plan) = config.proxies[index].transport.as_ref().and_then(|t| t.ech.clone()) else {
            return Ok(None);
        };
        self.run(async move { plan.mode(&config, &network).await }).await.map(Some)
    }

    /// 地址留给 dial 自己解析（hosts、面板覆盖、多个地址轮流试，或交给前置节点解析），这里只占个位。
    /// 带上 ECH 配置，服务端拒绝时 SSLConnectJob 才会重连一次
    async fn endpoint(&self) -> io::Result<net_socket::ServiceEndpoint> {
        let ech_config_list = self.ech().await?.map(|ech| ech.bytes).unwrap_or_default();
        let addr = Some(([0, 0, 0, 0], self.config()?.proxies[self.index].port).into());
        Ok(net_socket::ServiceEndpoint { addr, ech_config_list })
    }

    async fn dial(&self) -> io::Result<chromium::HostConn> {
        let (config, network) = (self.config()?, self.network.clone());
        let (index, parent) = (self.index, self.parent);
        let wire = self.run(async move { crate::relay::node_wire(&config, &network, index, parent).await }).await?;
        Ok(match wire {
            // 换到本线程的事件循环上，读写不必跨线程唤醒
            NodeWire::Tcp(tcp) => {
                let (local, remote) = (tcp.local_addr().ok(), tcp.peer_addr().ok());
                let mut conn = chromium::HostConn::new(tokio::net::TcpStream::from_std(tcp.into_std()?)?);
                (conn.local_addr, conn.remote_addr) = (local, remote);
                conn
            }
            NodeWire::Hop(stream) => chromium::HostConn::new(stream),
        })
    }

    /// QUIC 的会话认地址（换端口时要拨回同一个），所以先解析好
    async fn address(&self) -> io::Result<net_socket::ServiceEndpoint> {
        let ech_config_list = self.ech().await?.map(|ech| ech.bytes).unwrap_or_default();
        let (config, network, index) = (self.config()?, self.network.clone(), self.index);
        let addr = self.run(async move { crate::udp::node_address(&config, &config.proxies[index], &network).await }).await?;
        Ok(net_socket::ServiceEndpoint { addr: Some(addr), ech_config_list })
    }

    async fn dial_udp(&self, addr: SocketAddr) -> io::Result<chromium::HostDatagramConn> {
        let (config, network, parent) = (self.config()?, self.network.clone(), self.parent);
        let (socket, bridge) = self
            .run(async move {
                let parent = config.packet_hop(Some(parent))?;
                if parent != Target::Direct {
                    let via = crate::udp::packet_socket(&config, parent, addr, &network).await?;
                    let (socket, _, bridge) = crate::quic_path::bridge(via).await?;
                    return Ok((socket, Some(bridge)));
                }
                let socket = crate::udp::protected_socket_to(&network, addr.ip())?;
                let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(RECEIVE_BUFFER);
                socket.connect(addr).await?;
                Ok((socket.into_std()?, None))
            })
            .await?;
        // 同 TCP：换到本线程的事件循环上
        let socket = UdpSocket::from_std(socket)?;
        Ok(chromium::HostDatagramConn {
            // 经前置节点时本端是回环地址，不能当成出口地址报上去；不报就不做端口迁移
            local_addr: if bridge.is_none() { socket.local_addr().ok() } else { None },
            remote_addr: Some(addr),
            io: Box::new(Datagrams { socket, _bridge: bridge }),
        })
    }
}

/// 一条到服务器的 UDP 线路。经前置节点时是一对回环套接字，另一头由前置节点收发
struct Datagrams {
    socket: UdpSocket,
    _bridge: Option<Arc<crate::quic_path::Bridge>>,
}
impl chromium::HostDatagram for Datagrams {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.socket.poll_send(cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(buf);
        ready!(self.socket.poll_recv(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ingress::SystemNet, nat::Flow};
    use serde_json::json;
    use tokio::net::TcpListener;

    fn node(extra: Value) -> io::Result<Proxy> {
        let mut node = json!({"name":"n","type":"naive","server":"example.com","port":443,"username":"u","password":"p"});
        for (key, value) in extra.as_object().unwrap() {
            node[key] = value.clone();
        }
        Proxy::decode(&node, &[])
    }
    fn message(extra: Value) -> String {
        node(extra).err().map(|e| e.to_string()).unwrap_or_default()
    }

    #[test]
    fn fields_follow_mihomo() {
        let p = node(json!({})).unwrap();
        let plan = p.naive.as_ref().unwrap();
        assert!(plan.tls() && plan.udp.is_none());
        assert_eq!(plan.config.server_name, "example.com");
        assert_eq!(p.transport.as_ref().unwrap().server_name(), "example.com");

        let p = node(json!({"sni":"front.example","extra-headers":"X-A: 1\r\nX-B: 2","insecure-concurrency":2,
            "idle-timeout":60,"tunnel-timeout":120,"udp":true,"udp-over-tcp":true})).unwrap();
        let plan = p.naive.as_ref().unwrap();
        assert_eq!(plan.config.server_name, "front.example");
        assert_eq!(p.transport.as_ref().unwrap().server_name(), "front.example");
        assert_eq!(plan.config.extra_headers, "X-A: 1\r\nX-B: 2");
        assert_eq!((plan.config.insecure_concurrency, plan.config.idle_timeout, plan.config.tunnel_timeout), (2, 60, 120));
        assert!(Codec::for_proxy(&p, 53) == Some(Codec::UotLegacy));
        let p = node(json!({"udp":true,"udp-over-tcp":true,"udp-over-tcp-version":2})).unwrap();
        assert!(Codec::for_proxy(&p, 53) == Some(Codec::Uot));
        // mihomo：udp 与 udp-over-tcp 都开才有 UDP
        assert!(node(json!({"udp":true})).unwrap().naive.unwrap().udp.is_none());
        assert!(node(json!({"udp-over-tcp":true})).unwrap().naive.unwrap().udp.is_none());

        let p = node(json!({"protocol":"http","sni":"front.example"})).unwrap();
        assert!(p.transport.is_none());
        assert_eq!(p.naive.unwrap().config.server_name, "front.example");
        let p = node(json!({"protocol":"quic","sni":"front.example"})).unwrap();
        assert_eq!(p.transport.as_ref().unwrap().server_name(), "front.example");
        assert!(p.naive.unwrap().config.protocol == chromium::Protocol::Quic);
        assert!(node(json!({"server":"2001:db8::1"})).is_ok());

        let trust = |extra: Value| node(extra).unwrap().naive.unwrap().config.trust;
        assert!(matches!(trust(json!({})), chromium::Trust::ChromeRoots(roots) if roots.is_empty()));
        assert!(matches!(trust(json!({"skip-cert-verify":true})), chromium::Trust::Unverified));
        assert!(matches!(trust(json!({"fingerprint":"ab".repeat(32)})), chromium::Trust::Pinned(pin) if pin == [0xab; 32]));
    }

    #[test]
    fn rejects_what_it_cannot_do() {
        assert!(message(json!({"protocol":"socks"})).contains("protocol"));
        assert!(!message(json!({"udp-over-tcp-version":3})).is_empty());
        assert!(!message(json!({"idle-timeout":-1})).is_empty());
        assert!(!message(json!({"ca":"not a certificate"})).is_empty());
        assert!(!message(json!({"uuid":"11111111-1111-1111-1111-111111111111"})).is_empty());
        // 这些字段只属于 naive，别的协议写了仍按原来的规矩拒绝
        let trojan = json!({"name":"t","type":"trojan","server":"example.com","port":443,"password":"p","ca":"x"});
        assert!(Proxy::decode(&trojan, &[]).is_err());
    }

    #[test]
    fn errors_keep_their_kind() {
        assert_eq!(describe(ERR_CONNECTION_REFUSED).kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(describe(code(&io::ErrorKind::TimedOut.into())).kind(), io::ErrorKind::TimedOut);
        #[cfg(unix)]
        assert!(crate::socket::local_exhaustion(&describe(code(&io::Error::from_raw_os_error(libc::EMFILE)))));
    }

    /// 现签的 CA 与它发给 naive.test 的证书
    struct Identity {
        tls: tokio_rustls::rustls::ServerConfig,
        ca: String,
        leaf: String,
    }
    fn identity(alpn: &[u8]) -> Identity {
        use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let ca = params.self_signed(&key).unwrap();
        let issuer = rcgen::Issuer::new(params, key);
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["naive.test".into()]).unwrap().signed_by(&key, &issuer).unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())
            .unwrap();
        tls.alpn_protocols = vec![alpn.to_vec()];
        let pin = ring::digest::digest(&ring::digest::SHA256, leaf.der()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        Identity { tls, ca: ca.pem(), leaf: pin }
    }

    struct Server {
        port: u16,
        ca: String,
        leaf: String,
        /// 每次握手成功记一次：是不是票据恢复
        resumed: Arc<Mutex<Vec<bool>>>,
        /// 叫一声就断开现有的连接
        hang_up: Arc<tokio::sync::Notify>,
    }

    /// 本机 HTTP/2 代理：TLS 1.3；CONNECT 一律答应，然后原样回显
    async fn server() -> Server {
        use tokio_rustls::rustls;
        let Identity { tls, ca, leaf } = identity(b"h2");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let resumed = Arc::new(Mutex::new(vec![]));
        let hang_up = Arc::new(tokio::sync::Notify::new());
        let (log, stop) = (resumed.clone(), hang_up.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, log, stop) = (acceptor.clone(), log.clone(), stop.clone());
                tokio::spawn(async move {
                    let tls = acceptor.accept(tcp).await?;
                    log.lock().unwrap().push(tls.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed));
                    let mut session = h2::server::handshake(tls).await.map_err(io::Error::other)?;
                    while let Some(Ok((request, mut respond))) = tokio::select! {
                        next = session.accept() => next,
                        _ = stop.notified() => None,
                    } {
                        let connect = request.method() == "CONNECT";
                        let Ok(mut send) = respond.send_response(Default::default(), !connect) else { continue };
                        let mut body = request.into_body();
                        tokio::spawn(async move {
                            while let Some(Ok(data)) = body.data().await {
                                let _ = body.flow_control().release_capacity(data.len());
                                let _ = send.send_data(data, false);
                            }
                            let _ = send.send_data(Default::default(), true);
                        });
                    }
                    io::Result::Ok(())
                });
            }
        });
        Server { port, ca, leaf, resumed, hang_up }
    }

    /// 同上，HTTP/3。返回的计数是接过的 QUIC 连接数
    fn server_h3() -> (quinn::Endpoint, String, Arc<std::sync::atomic::AtomicUsize>) {
        use bytes::Buf;
        let Identity { tls, ca, .. } = identity(b"h3");
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let accepted = Arc::<std::sync::atomic::AtomicUsize>::default();
        let (listener, count) = (endpoint.clone(), accepted.clone());
        tokio::spawn(async move {
            while let Some(incoming) = listener.accept().await {
                let count = count.clone();
                tokio::spawn(async move {
                    let quic = incoming.await.ok()?;
                    count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let mut session = h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(quic)).await.ok()?;
                    while let Ok(Some(request)) = session.accept().await {
                        tokio::spawn(async move {
                            let (request, mut stream) = request.resolve_request().await.ok()?;
                            stream.send_response(Default::default()).await.ok()?;
                            // 开隧道前先有一个普通的 GET（上游的 preamble）
                            if request.method() != "CONNECT" {
                                return stream.finish().await.ok();
                            }
                            let (mut send, mut recv) = stream.split();
                            while let Ok(Some(mut data)) = recv.recv_data().await {
                                send.send_data(data.copy_to_bytes(data.remaining())).await.ok()?;
                            }
                            send.finish().await.ok()
                        });
                    }
                    Some(())
                });
            }
        });
        (endpoint, ca, accepted)
    }

    /// 经一个节点开隧道，发一段数据等它回来
    async fn echo(config: &Arc<Config>) -> io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let plan = config.proxies[0].naive.as_ref().unwrap();
        let client = plan.client(config, 0, Target::Direct, &SystemNet)?;
        let mut tunnel = timeout(HANDSHAKE, client.dial("target.invalid", 443)).await?.map_err(|err| refusal(err, &plan.config))?;
        let data: Vec<u8> = (0..50_000u32).map(|i| (i * 7) as u8).collect();
        tunnel.write_all(&data).await?;
        let mut got = vec![0; data.len()];
        timeout(HANDSHAKE, tunnel.read_exact(&mut got)).await??;
        assert!(got == data);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tunnels_over_the_ported_tls() {
        let server = server().await;
        let config = |extra: Value, roots: &[&str]| {
            let mut node = json!({"name":"n","type":"naive","server":"127.0.0.1","port":server.port,"username":"u",
                "password":"p","sni":"naive.test"});
            node.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            let doc = json!({"proxies":[node],"rules":["MATCH,n"],"tls":{"custom-certificates":roots}});
            Arc::new(Config::parse(doc.to_string().as_bytes()).unwrap())
        };
        // 证书：替换根证书库、整份配置的附加根证书、固定指纹、跳过校验都能连
        let trusted = config(json!({"ca":server.ca}), &[]);
        echo(&trusted).await.unwrap();
        echo(&config(json!({}), &[&server.ca])).await.unwrap();
        echo(&config(json!({"fingerprint":server.leaf}), &[])).await.unwrap();
        echo(&config(json!({"skip-cert-verify":true,"sni":"other.test"}), &[])).await.unwrap();
        assert_eq!(*server.resumed.lock().unwrap(), [false; 4]);
        // 服务端断开后重连：用票据恢复，不再是完整握手（同 Chromium，已知支持 HTTP/2 时可能多开一条备用连接）
        server.hang_up.notify_waiters();
        tokio::time::sleep(Duration::from_millis(100)).await;
        echo(&trusted).await.unwrap();
        let after = server.resumed.lock().unwrap().len();
        assert!(after > 4 && server.resumed.lock().unwrap()[4..].iter().all(|resumed| *resumed));
        // 换网络后重新建会话，不复用旧连接
        network_changed(&trusted);
        echo(&trusted).await.unwrap();
        assert!(server.resumed.lock().unwrap().len() > after);
        for (extra, want) in untrusted(&server.ca) {
            let err = echo(&config(extra.clone(), &[])).await.unwrap_err();
            assert!(err.to_string().contains(want), "{extra}: {err}");
        }
    }

    /// 不受信任的签发者、名字不符、指纹不符都拒绝，且各有各的说法
    fn untrusted(ca: &str) -> [(Value, &'static str); 3] {
        [
            (json!({"ca":null}), "不是受信任的机构签发的（ERR_CERT_AUTHORITY_INVALID）"),
            (json!({"ca":ca,"sni":"other.test"}), "域名不符，请检查 sni（ERR_CERT_COMMON_NAME_INVALID）"),
            (json!({"fingerprint":"00".repeat(32)}), "与填写的指纹不符"),
        ]
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tunnels_over_the_ported_quic() {
        let (server, ca, accepted) = server_h3();
        let count = || accepted.load(std::sync::atomic::Ordering::Relaxed);
        let port = server.local_addr().unwrap().port();
        let config = |extra: Value| {
            let mut node = json!({"name":"n","type":"naive","protocol":"quic","server":"127.0.0.1","port":port,
                "username":"u","password":"p","sni":"naive.test","ca":ca});
            node.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            Arc::new(Config::parse(json!({"proxies":[node],"rules":["MATCH,n"]}).to_string().as_bytes()).unwrap())
        };
        // 两条隧道共用一个会话；换网络后重新建
        let trusted = config(json!({}));
        echo(&trusted).await.unwrap();
        echo(&trusted).await.unwrap();
        assert_eq!(count(), 1);
        network_changed(&trusted);
        echo(&trusted).await.unwrap();
        assert_eq!(count(), 2);
        for (extra, want) in untrusted(&ca) {
            let err = echo(&config(extra.clone())).await.unwrap_err();
            assert!(err.to_string().contains(want), "{extra}: {err}");
        }
    }

    /// QUIC 端口上没有服务、收了包不回、不是 HTTP/3 的服务，分得出来
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_failures_tell_the_reason() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let Identity { tls, ca, .. } = identity(b"other");
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let other = quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(crypto)), "127.0.0.1:0".parse().unwrap());
        let other = other.unwrap();
        let listener = other.clone();
        tokio::spawn(async move { while let Some(Ok(_)) = listener.accept().await.map(|incoming| incoming.accept()) {} });
        let fail = |port: u16| {
            let node = json!({"name":"n","type":"naive","protocol":"quic","server":"127.0.0.1","port":port,"sni":"naive.test","ca":ca});
            let config = Config::parse(json!({"proxies":[node],"rules":["MATCH,n"]}).to_string().as_bytes()).unwrap();
            async move { echo(&Arc::new(config)).await.unwrap_err() }
        };
        let (silent, closed, other) =
            tokio::join!(fail(silent.local_addr().unwrap().port()), fail(closed), fail(other.local_addr().unwrap().port()));
        println!("{silent} | {closed} | {other}");
        assert!(silent.to_string().contains("QUIC 没有回应"), "{silent}");
        #[cfg(unix)]
        assert_eq!(closed.kind(), io::ErrorKind::ConnectionRefused);
        assert!(other.to_string().contains("naive 的 QUIC 连接出错：peer transport error"), "{other}");
    }

    /// 手工互通用：按 MEOW_NAIVE_PROFILE（JSON 配置）的第一个节点，把 MEOW_NAIVE_MAP（「本地端口=目标主机:端口」，逗号分隔）
    /// 里的端口转发出去，跑 MEOW_NAIVE_SECONDS 秒（默认 60）
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires a local naive server"]
    async fn serve_local_profile() {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
        let config = Arc::new(Config::parse(&std::fs::read(var("MEOW_NAIVE_PROFILE")).unwrap()).unwrap());
        for entry in var("MEOW_NAIVE_MAP").split(',') {
            let (port, target) = entry.split_once('=').unwrap();
            let (host, to) = target.rsplit_once(':').unwrap();
            let listener = TcpListener::bind(("127.0.0.1", port.parse().unwrap())).await.unwrap();
            let (config, host, to) = (config.clone(), host.to_owned(), to.parse::<u16>().unwrap());
            tokio::spawn(async move {
                loop {
                    let (mut client, _) = listener.accept().await.unwrap();
                    let (config, host) = (config.clone(), host.clone());
                    tokio::spawn(async move {
                        let flow = Flow { src: "10.0.0.2:40000".parse().unwrap(), dst: SocketAddrV4::new([0, 0, 0, 0].into(), to) };
                        let command = Command::Tcp(Some(&host));
                        let (app, mut near) = tokio::io::duplex(65536);
                        let carry = async move {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut near).await;
                        };
                        let work = crate::relay::forward(Metered::hop(app), flow, &config, &SystemNet, Target::Proxy(0), command, vec![]);
                        let (result, _) = tokio::join!(work, carry);
                        if let Err(err) = result {
                            println!("{host}:{to} {}", crate::event_log::describe_error(&err));
                        }
                    });
                }
            });
        }
        let seconds = std::env::var("MEOW_NAIVE_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
        tokio::time::sleep(Duration::from_secs(seconds)).await;
    }
    /// 手工互通用：经 MEOW_NAIVE_PROFILE 的第一个节点往 MEOW_NAIVE_UDP（UDP 回显服务）发几个包
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires a local naive server"]
    async fn local_udp_echo() {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
        let config = Arc::new(Config::parse(&std::fs::read(var("MEOW_NAIVE_PROFILE")).unwrap()).unwrap());
        let flow = Flow { src: "10.0.0.2:2345".parse().unwrap(), dst: var("MEOW_NAIVE_UDP").parse().unwrap() };
        let (mut hub, mut replies) = crate::udp::Hub::new(1500);
        for size in [1, 300, 1200, 1400] {
            let data = vec![size as u8; size];
            hub.send(flow, &data, &config, Arc::new(SystemNet));
            let reply = timeout(Duration::from_secs(5), replies.recv()).await.unwrap().unwrap();
            let (source, payload) = crate::udp::parse(&reply, *flow.dst.ip()).unwrap();
            assert_eq!((source.src, source.dst), (flow.dst, flow.src));
            assert_eq!(payload, data);
        }
    }
}
