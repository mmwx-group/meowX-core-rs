#[path = "hysteria2_udp.rs"]
mod udp;
#[path = "hysteria2_io.rs"]
mod io_worker;
#[path = "hysteria2_probe.rs"]
mod probe;
#[cfg(target_os="macos")]
#[path="hysteria2_macos.rs"]
mod macos;
use crate::{
    config::{invalid, Proxy},
    relay::Network,
};
use quinn::{crypto::rustls::QuicClientConfig, Connection, Endpoint};
use std::{
    io,
    net::SocketAddrV4,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{watch, Mutex},
    time::timeout,
};
#[cfg(test)]
pub(crate) use udp::Head;
pub(crate) use udp::{exchange, relay as datagrams, Source};

#[path = "hysteria2_brutal.rs"]
pub(crate) mod brutal;
#[path = "hysteria2_path.rs"]
mod path;
pub(crate) use path::bandwidth;
pub(crate) use path::Options;

/// 请求发出后服务端这么久一个确认都没有，就不再把新连接交给这条会话。服务端重启了不会通知，
/// QUIC 自己要 30 秒才发现。目标连不上时服务端照样确认，不会误判
const UNANSWERED: Duration = Duration::from_secs(5);
/// 会话的保活间隔。没有的话，两边 30 秒没有数据连接就断了
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// 最后一个用它的结束后，会话再留这么久，然后关掉：没有人用时不再保活，手机才能休眠
const LINGER: Duration = Duration::from_secs(30);

/// 一条认证过的 HTTP/3 连接。xwan 也用它：一样的 QUIC、混淆、端口跳跃，只是认证请求和之后的内容不同
pub(crate) struct Link {
    io: Arc<io_worker::IoWorker>,
    hop: Option<tokio::task::JoinHandle<()>>,
    parent: Option<usize>,
    _endpoint: Endpoint,
    pub(crate) xwan_batch: std::sync::Weak<crate::xwan::batch::Batch>,
    _http3: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    pub(crate) quic: Connection,
    /// 最早一个还没有回音的请求：什么时候发的，当时收到过多少个确认
    asked: std::sync::Mutex<Option<(Instant, u64)>>,
    /// 有多少处在用
    users: watch::Sender<usize>,
    // Only authenticated Hysteria2 stream sessions have a probe worker.
    activity: Option<watch::Sender<bool>>,
}
impl Drop for Link {
    fn drop(&mut self) {
        if let Some(task) = self.hop.take() {
            task.abort();
        }
        self.quic.close(0u32.into(), b"session closed");
    }
}
/// 拿着它，会话就算有人用
pub(crate) struct InUse<S: AsRef<Link>>(Arc<S>);
impl<S: AsRef<Link>> InUse<S> {
    fn new(session: Arc<S>) -> Self {
        (*session).as_ref().users.send_modify(|n| *n += 1);
        Self(session)
    }
}
impl<S: AsRef<Link>> Drop for InUse<S> {
    fn drop(&mut self) {
        (*self.0).as_ref().users.send_modify(|n| *n -= 1);
    }
}
impl<S: AsRef<Link>> std::ops::Deref for InUse<S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.0
    }
}
/// 一直没有人用，满 `LINGER` 就 `close`。会话先没了则什么也不做
async fn retire(mut users: watch::Receiver<usize>, close: impl FnOnce()) {
    loop {
        let changed = if *users.borrow_and_update() > 0 {
            users.changed().await
        } else if let Ok(changed) = timeout(LINGER, users.changed()).await {
            changed
        } else {
            // 看着计数关：这时要用的，要么算在里面，要么看到会话已经关了
            let users = users.borrow();
            if *users == 0 {
                return close();
            }
            continue;
        };
        if changed.is_err() {
            return;
        }
    }
}
/// 一个节点的各条连接共用的会话，断了、换了网或者服务端没有回音就重拨；换下来的会话上还开着的连接不受影响。没有人用就关掉，经 dialer-proxy 的马上关
pub(crate) struct Cache<S> {
    /// 会话，和开始拨它时是第几个网络
    session: Mutex<Option<(u64, CachedSession<S>)>>,
    network: AtomicU64,
}
enum CachedSession<S> {
    Direct(Arc<S>),
    Routed(std::sync::Weak<S>),
}
impl<S> Default for Cache<S> {
    fn default() -> Self {
        Self {
            session: Mutex::new(None),
            network: AtomicU64::new(0),
        }
    }
}
impl<S: AsRef<Link>> Cache<S> {
    /// 换了网络：旧会话绑在原来的网络上，新的连接不再用它
    pub(crate) fn network_changed(&self) {
        self.network.fetch_add(1, Relaxed);
    }
    pub(crate) async fn get<F: std::future::Future<Output = io::Result<S>>>(
        &self,
        cfg: &crate::config::Config,
        node: &Proxy,
        dial: impl FnOnce(crate::config::Target) -> F,
    ) -> io::Result<InUse<S>> {
        let mut stored = self.session.lock().await;
        let network = self.network.load(Relaxed);
        let target = cfg.packet_parent(node)?;
        let parent = if let crate::config::Target::Proxy(i) = target {
            Some(i)
        } else {
            None
        };
        let live = match stored.as_ref() {
            Some((n, _)) if *n != network => None,
            Some((_, CachedSession::Direct(s))) => Some(s.clone()),
            Some((_, CachedSession::Routed(s))) => s.upgrade(),
            None => None,
        }
        .map(InUse::new);
        let usable = |s: &Link| {
            s.parent == parent && s.quic.close_reason().is_none() && !s.unanswered()
        };
        if let Some(s) = live.filter(|s| usable((*s).as_ref())) {
            (*s).as_ref().ask();
            return Ok(s);
        }
        let session = InUse::new(Arc::new(dial(target).await?));
        let link = (*session).as_ref();
        let quic = link.quic.clone();
        let close = move || quic.close(0u32.into(), b"session unused");
        tokio::spawn(retire(link.users.subscribe(), close));
        link.ask();
        let cached = if parent.is_some() {
            CachedSession::Routed(Arc::downgrade(&session.0))
        } else {
            CachedSession::Direct(session.0.clone())
        };
        *stored = Some((network, cached));
        Ok(session)
    }
}
impl Link {
    /// 要发请求了，记下来好知道服务端还在不在
    fn ask(&self) {
        let acks = self.quic.stats().frame_rx.acks;
        let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
        if asked.is_none_or(|(_, before)| before != acks) {
            *asked = Some((Instant::now(), acks));
        }
    }
    fn unanswered(&self) -> bool {
        let asked = *self.asked.lock().unwrap_or_else(|e| e.into_inner());
        asked.is_some_and(|(at, acks)| {
            at.elapsed() >= UNANSWERED && acks == self.quic.stats().frame_rx.acks
        })
    }
    /// 在收发这条连接的线程上跑
    pub(crate) fn spawn_io(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        self.io.handle.spawn(task);
    }
    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> std::net::SocketAddr {
        self._endpoint.local_addr().unwrap()
    }
    /// 拨号并发出认证请求。应答由调用方看；`rate` 是上行速率，协商之前不起作用
    pub(crate) async fn dial(
        cfg: &Arc<crate::config::Config>,
        parent: crate::config::Target,
        node: &Proxy,
        net: &impl Network,
        mut transport: quinn::TransportConfig,
        rate: &Arc<brutal::Rate>,
        request: http::Request<()>,
    ) -> io::Result<(Self, http::Response<()>)> {
        let tls = node
            .transport
            .as_ref()
            .ok_or(invalid("this proxy requires TLS"))?;
        let first = node.hy_options.choose(node.port)?;
        // 节点地址：入口覆盖 → hosts → 字面量 → 节点解析（命中节点策略 / 写了 proxy-server-nameserver 走节点解析，否则照旧系统解析），
        // IPv6 开着时 A 解析不出再用 AAAA（relay::node_ips）。端口跳跃沿用这里取到的地址，重连（会话断了重拨）会再走一遍
        let ip = crate::relay::node_ip(cfg, &node.server, if node.port == 0 { first } else { node.port }, net).await?;
        let logical = std::net::SocketAddr::new(ip, first);
        let io = io_worker::IoWorker::acquire()?;
        let socket = node.hy_options
            .socket(net, cfg, parent, logical, first, rate.clone(), &*io, false)
            .await?;
        let (socket, xwan_batch) = if matches!(node.kind, crate::config::Kind::Xwan) {
            crate::xwan::batch::wrap(socket)
        } else {
            (socket, std::sync::Weak::new())
        };
        let mut ep = Endpoint::new_with_abstract_socket(Default::default(), None, socket, io.clone())?;
        let mut config = tls.config().clone();
        config.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(config).map_err(io::Error::other)?,
        ));
        // Allow the sender to keep a high-bandwidth, high-RTT stream in flight.
        // Credits are ceilings; Quinn allocates only for bytes actually received.
        transport.stream_receive_window((8u32 << 20).into());
        transport.receive_window((20u32 << 20).into());
        client.transport_config(Arc::new(transport));
        ep.set_default_client_config(client);
        let quic = ep
            .connect(logical, &tls.server_name())
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic.clone()))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            driver.wait_idle().await;
        });
        let stream = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        let response = answer(stream).await.map_err(io::Error::other)?;
        let hop = node.hy_options.hop(
            net.clone(),
            Arc::downgrade(cfg),
            parent,
            ep.clone(),
            logical,
            rate.clone(),
            io.clone(),
        );
        let parent = if let crate::config::Target::Proxy(i) = parent {
            Some(i)
        } else {
            None
        };
        Ok((
            Self {
                io,
                hop,
                parent,
                _endpoint: ep,
                xwan_batch,
                _http3: sender,
                quic,
                asked: Default::default(),
                users: watch::Sender::new(0),
                activity: None,
            },
            response,
        ))
    }
}
type Request = h3::client::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>;

/// 读认证的应答。请求没有正文，服务端答复完就叫停这条流（RFC 9114 §4.1 允许），可能赶在我们收尾之前，
/// 所以收尾出错不算数，看有没有应答
async fn answer(mut stream: Request) -> Result<http::Response<()>, h3::error::StreamError> {
    let _ = stream.finish().await;
    stream.recv_response().await
}

impl AsRef<Link> for Link {
    fn as_ref(&self) -> &Link {
        self
    }
}

#[derive(Default)]
pub struct Pool(Cache<Link>);
impl Pool {
    pub fn network_changed(&self) {
        self.0.network_changed();
    }
    /// 第二个返回值：服务端让不让用 UDP
    async fn dial(
        cfg: &Arc<crate::config::Config>,
        parent: crate::config::Target,
        node: &Proxy,
        net: &impl Network,
        datagrams: bool,
    ) -> io::Result<(Link, bool)> {
        let rate = Arc::<brutal::Rate>::default();
        let mut transport = quinn::TransportConfig::default();
        if datagrams && cfg!(target_os = "android") {
            // Keep independent QUIC packets as separate UDP writes on Android. Some
            // virtual network paths accept UDP_SEGMENT but drop the batched payload.
            transport.enable_segmentation_offload(false);
        }
        if !datagrams {
            transport.keep_alive_interval(Some(KEEP_ALIVE));
        }
        if node.hy_options.up > 0 {
            transport.congestion_controller_factory(rate.clone());
        }
        let request = http::Request::post("https://hysteria/auth")
            .header(
                "hysteria-auth",
                node.password
                    .as_deref()
                    .ok_or(invalid("missing Hysteria2 password"))?,
            )
            .header("hysteria-cc-rx", node.hy_options.down.to_string())
            .header("hysteria-padding", "")
            .body(())
            .map_err(io::Error::other)?;
        let (mut link, response) =
            Link::dial(cfg, parent, node, net, transport, &rate, request).await?;
        if response.status().as_u16() != 233 {
            return Err(invalid("Hysteria2 authentication rejected"));
        }
        let udp = response
            .headers()
            .get("hysteria-udp")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"));
        rate.negotiate(
            node.hy_options.up,
            response
                .headers()
                .get("hysteria-cc-rx")
                .and_then(|v| v.to_str().ok())
                .or(Some("0")),
        );
        if !datagrams {
            let (activity, writes) = watch::channel(false);
            link.spawn_io(probe::monitor(link.quic.clone(), link.users.subscribe(), writes));
            link.activity = Some(activity);
        }
        Ok((link, udp))
    }
    pub async fn relay(
        &self,
        app: crate::observe::Metered,
        cfg: &Arc<crate::config::Config>,
        node: &Proxy,
        dst: SocketAddrV4,
        hostname: Option<&str>,
        net: &impl Network,
    ) -> io::Result<()> {
        let (link, wr, rr) = timeout(Duration::from_secs(10), async {
            let link = self
                .0
                .get(cfg, node, |parent| async move {
                    Ok(Self::dial(cfg, parent, node, net, false).await?.0)
                })
                .await?;
            let (mut wr, rr) = link.quic.open_bi().await.map_err(io::Error::other)?;
            let addr =
                crate::datagram::authority(dst, hostname);
            let mut request = vec![0x44, 0x01];
            if addr.len() < 64 {
                request.push(addr.len() as u8);
            } else {
                request.extend(((addr.len() as u16) | 0x4000).to_be_bytes());
            }
            request.extend_from_slice(addr.as_bytes());
            request.push(0);
            wr.write_all(&request).await.map_err(io::Error::other)?;
            Ok::<_, io::Error>((link, wr, rr))
        })
        .await??;
        // Dropping the caller must cancel the relay on its I/O worker as well.
        let mut jobs = tokio::task::JoinSet::new();
        jobs.spawn_on(relay_stream(app, wr, rr, link.activity.clone()), &link.io.handle);
        jobs.join_next().await.expect("one relay task").map_err(io::Error::other)?
    }
}

async fn relay_stream(
    mut app: crate::observe::Metered,
    mut wr: quinn::SendStream,
    mut rr: quinn::RecvStream,
    activity: Option<watch::Sender<bool>>,
) -> io::Result<()> {
    let half_close = app.session();
    let (mut ra, mut wa) = app.split();
    let upload = upload_watched(&mut ra, &mut wr, activity.as_ref());
    let download = async {
        timeout(Duration::from_secs(10), async {
            let status = rr.read_u8().await?;
            discard_field(&mut rr).await?;
            discard_field(&mut rr).await?;
            if status != 0 {
                return Err(invalid("Hysteria2 CONNECT rejected"));
            }
            Ok(())
        })
        .await??;
        let mut chunks: [bytes::Bytes; 32] = Default::default();
        while let Some(n) = rr
            .read_chunks(&mut chunks)
            .await
            .map_err(io::Error::other)?
        {
            write_chunks(&mut wa, &mut chunks[..n]).await?;
        }
        wa.shutdown().await
    };
    crate::relay::join_half_closed(half_close, upload, download).await
}

/// 把 App 发来的搬到 QUIC 流上，直到 App 不再发
pub(crate) async fn upload(
    ra: &mut (impl AsyncRead + Unpin),
    wr: &mut quinn::SendStream,
) -> io::Result<()> {
    upload_watched(ra, wr, None).await
}

async fn upload_watched(
    ra: &mut (impl AsyncRead + Unpin),
    wr: &mut quinn::SendStream,
    activity: Option<&watch::Sender<bool>>,
) -> io::Result<()> {
    // Transfer ownership to Quinn; the stream send window bounds queued bytes.
    let mut buffer = bytes::BytesMut::new();
    loop {
        if buffer.capacity() < 4096 {
            buffer.reserve(32 * 1024);
        }
        if ra.read_buf(&mut buffer).await? == 0 {
            break;
        }
        if let Some(activity) = activity {
            // Only sparse writes need help. A bulk write cancels a pending
            // probe, leaving congestion recovery to the transport.
            let small = buffer.len() <= 4096;
            if small || *activity.borrow() {
                activity.send_replace(small);
            }
        }
        wr.write_chunk(buffer.split().freeze())
            .await
            .map_err(io::Error::other)?;
    }
    wr.finish().map_err(io::Error::other)
}

/// 把收到的几段（最多 32 段）写给 App，不另外拷贝；写完就放掉
pub(crate) async fn write_chunks(
    wa: &mut (impl AsyncWrite + Unpin),
    chunks: &mut [bytes::Bytes],
) -> io::Result<()> {
    if let [chunk] = chunks {
        wa.write_all(chunk).await?;
    } else {
        let mut slices = [io::IoSlice::new(&[]); 32];
        for (slice, chunk) in slices.iter_mut().zip(&*chunks) {
            *slice = io::IoSlice::new(chunk);
        }
        let mut remaining = &mut slices[..chunks.len()];
        while !remaining.is_empty() {
            let written = wa.write_vectored(remaining).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            io::IoSlice::advance_slices(&mut remaining, written);
        }
    }
    chunks.fill(bytes::Bytes::new());
    Ok(())
}

async fn discard_field(r: &mut quinn::RecvStream) -> io::Result<()> {
    let first = r.read_u8().await?;
    let width = 1u32 << (first >> 6);
    let mut n = u64::from(first & 63);
    for _ in 1..width {
        n = (n << 8) | u64::from(r.read_u8().await?);
    }
    if n > 65535 {
        return Err(invalid("oversized Hysteria2 response"));
    }
    let mut sink = tokio::io::sink();
    let copied = tokio::io::copy(&mut r.take(n), &mut sink).await?;
    if copied != n {
        return Err(invalid("truncated Hysteria2 response"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "hysteria2_session_tests.rs"]
pub(crate) mod session_tests;

/// Hysteria2 节点域名用哪个解析器。不做真握手：解析出的地址上收到 QUIC 首包就说明拨的是它
/// （会话断了重拨、UDP 会话另开连接都从 Pool::dial 走；端口跳跃沿用这次解析出的地址）
#[cfg(test)]
mod endpoint_dns_tests {
    use super::*;
    use std::net::Ipv4Addr;
    use crate::dns::node_fixture::{scenarios, HOST};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hysteria2_endpoint_resolves_through_the_node_resolver() {
        for case in scenarios(Some(Ipv4Addr::LOCALHOST), None).await {
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = server.local_addr().unwrap().port();
            let cfg = case.config(serde_json::json!([
                {"name":"hy2","type":"hysteria2","server":HOST,"port":port,"password":"p","sni":HOST,"skip-cert-verify":true}
            ]));
            let dial = Pool::dial(&cfg, crate::config::Target::Direct, &cfg.proxies[0], &case.net, false);
            let first = async {
                let mut buf = [0; 2048];
                server.recv_from(&mut buf).await.map(|(n, _)| n)
            };
            tokio::select! {
                got = timeout(Duration::from_secs(5), first) => {
                    assert!(got.expect("解析出的地址上没收到 QUIC 首包").unwrap() >= 1200, "{}", case.label);
                }
                done = dial => panic!("{}：没人应答的握手不该先结束（{:?}）", case.label, done.err()),
            }
            case.check(false);
        }
    }
}
