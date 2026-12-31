//! xwan 出站：面向高延迟、丢包线路的自有协议，外观是 HTTP/3。
//!
//! 下载走 QUIC DATAGRAM，由滑动窗口纠错保护，服务端按本端的报告决定发多快、补什么；上传和控制走 QUIC 流。
//! QUIC、认证请求、端口跳跃、Brutal 都用 hysteria2 的，混淆比它多几种。每个节点一条连接，TCP 与 UDP 共用。
//!
//! 收包的线程只收包、记下到达时间，解码在另一个任务里：解码再忙也不丢包，排队的时间也不会被当成线路的延迟。
pub(crate) mod batch;
mod fec;
pub(crate) mod fragments;
mod gf;
mod inbox;
pub(crate) mod obfs;
mod rx;
#[cfg(test)]
mod tests;
mod tracker;
mod uplink;
mod wire;
use crate::{
    config::{invalid, Config, Proxy, Target},
    hysteria2::{brutal::Rate, exchange, upload, write_chunks, Cache, InUse, Link, Source},
    relay::Network,
    udp::{Association, Datagram},
};
use bytes::Bytes;
use futures_util::{stream::FuturesUnordered, StreamExt};
use inbox::Inbox;
use quinn::Connection;
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::HashMap,
    convert::Infallible,
    future::Future,
    io,
    net::SocketAddrV4,
    sync::{
        atomic::{AtomicU32, Ordering::Relaxed},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::mpsc,
    time::{sleep, timeout},
};

const VERSION: &str = "1";
/// 收到了、App 还没读的最多这么多：所有连接合计，单条连接
const WINDOW: u64 = 48 << 20;
const STREAM_WINDOW: u64 = 24 << 20;
/// 建连、等服务端应答的时限
const HANDSHAKE: Duration = Duration::from_secs(10);
/// 会话的保活间隔。手机上每次保活都要叫醒射频，越少越好；服务端 30 秒没收到东西就断，留 10 秒给重发和休眠时
/// 晚到的定时器
const KEEP_ALIVE: Duration = Duration::from_secs(20);
/// 这么久没连上就再开一条一起试，合计最多 `RACERS` 条
const RACE_AFTER: Duration = Duration::from_millis(500);
const RACERS: usize = 4;
/// HTTP/3 的 H3_NO_ERROR
const NO_ERROR: u32 = 0x100;
/// 收到的包等了这么久还没解码，就是解码赶不上了
const TOO_LATE: Duration = Duration::from_millis(100);

struct Session {
    link: Link,
    inbox: Arc<Inbox>,
    udp: Arc<UdpSessions>,
}
impl AsRef<Link> for Session {
    fn as_ref(&self) -> &Link {
        &self.link
    }
}

/// 收到的 UDP 包按会话分给各自的转发任务
#[derive(Default)]
struct UdpSessions {
    open: Mutex<HashMap<u32, mpsc::Sender<Bytes>>>,
    last: AtomicU32,
    fragments: std::sync::OnceLock<Arc<fragments::Budget>>,
}
impl UdpSessions {
    fn open(&self) -> MutexGuard<'_, HashMap<u32, mpsc::Sender<Bytes>>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// 没人来取就丢，和 UDP socket 一样
    fn take(&self, mut packet: Bytes) {
        let packet = packet.split_off(1);
        let Some(id) = packet.first_chunk() else {
            return;
        };
        if let Some(session) = self.open().get(&u32::from_be_bytes(*id)) {
            let _ = session.try_send(packet);
        }
    }
}
struct UdpSession<'a>(&'a UdpSessions, u32);
impl Drop for UdpSession<'_> {
    fn drop(&mut self) {
        self.0.open().remove(&self.1);
    }
}

#[derive(Default)]
pub struct Pool(Cache<Session>);
impl Pool {
    pub fn network_changed(&self) {
        self.0.network_changed();
    }

    async fn session(
        &self,
        cfg: &Arc<Config>,
        node: &Proxy,
        net: &impl Network,
    ) -> io::Result<InUse<Session>> {
        self.0
            .get(cfg, node, |parent| async move {
                race(|| Session::dial(cfg, parent, node, net)).await?
            })
            .await
    }

    pub async fn relay(
        &self,
        mut app: crate::observe::Metered,
        cfg: &Arc<Config>,
        node: &Proxy,
        dst: SocketAddrV4,
        hostname: Option<&str>,
        net: &impl Network,
    ) -> io::Result<()> {
        let address = crate::datagram::authority(dst, hostname);
        // `_rr` 丢掉时叫服务端停下；它自己不带数据
        let (session, mut wr, _rr, incoming) = timeout(HANDSHAKE, async {
            let session = self.session(cfg, node, net).await?;
            let (mut wr, rr) = session
                .link
                .quic
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            let incoming = session.inbox.open(wr.id().index());
            wr.write_all(&wire::connect(&address, &padding()?))
                .await
                .map_err(io::Error::other)?;
            Ok::<_, io::Error>((session, wr, rr, incoming))
        })
        .await??;
        let half_close = app.session();
        let (mut ra, mut wa) = app.split();
        let stopped = wr.stopped();
        let upload = async {
            tokio::select! {
                biased;
                _ = stopped => Ok(()), // 目标不再收了，下载还可以继续
                result = upload(&mut ra, &mut wr) => match result {
                    Err(e) if is_stopped(&e) => Ok(()),
                    result => result,
                },
            }
        };
        let request = Bytes::from(wire::request(incoming.id(), &address));
        let download = async {
            let mut chunks: [Bytes; 32] = Default::default();
            // 带请求的包丢了，QUIC 要过几个往返才重发；多发几份，这种情况就很少
            let copies = async {
                for wait in [5, 10, 20] {
                    sleep(Duration::from_millis(wait)).await;
                    if incoming.silent() {
                        let _ = session.link.quic.send_datagram(request.clone());
                    }
                }
                std::future::pending::<Infallible>().await
            };
            let mut n = tokio::select! {
                n = timeout(HANDSHAKE, incoming.read(&mut chunks)) => n??,
                never = copies => match never {},
            };
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            // 第一个字节是服务端的应答
            if chunks[0].split_to(1)[0] != 0 {
                let mut reason = Vec::new();
                while n > 0 && reason.len() < 200 {
                    chunks[..n].iter().for_each(|c| reason.extend_from_slice(c));
                    n = incoming.read(&mut chunks).await?;
                }
                let reason = String::from_utf8_lossy(&reason).into_owned();
                return Err(io::Error::other(format!(
                    "xwan: the server could not connect: {reason:?}"
                )));
            }
            while n > 0 {
                write_chunks(&mut wa, &mut chunks[..n]).await?;
                n = incoming.read(&mut chunks).await?;
            }
            tokio::io::AsyncWriteExt::shutdown(&mut wa).await
        };
        crate::relay::join_half_closed(half_close, upload, download).await
    }
}

/// 还不知道线路有多长时，QUIC 丢了包要等很久才重发，一次比一次久；丢包多的时候，再开一条往往先成。
/// 返回最先成的，其余的丢掉，它们的连接随之关闭
async fn race<T, F: Future<Output = io::Result<T>>>(dial: impl Fn() -> F) -> io::Result<T> {
    let mut running = FuturesUnordered::from_iter([dial()]);
    let mut more = RACERS - 1;
    loop {
        tokio::select! {
            Some(result) = running.next() => match result {
                Err(_) if !running.is_empty() => more = 0,
                result => return result,
            },
            _ = sleep(RACE_AFTER), if more > 0 => {
                more -= 1;
                running.push(dial());
            }
        }
    }
}

fn is_stopped(e: &io::Error) -> bool {
    e.get_ref()
        .and_then(|e| e.downcast_ref())
        .is_some_and(|e| matches!(e, quinn::WriteError::Stopped(_)))
}

pub(crate) async fn datagrams(
    cfg: &Arc<Config>,
    node: &Proxy,
    net: &impl Network,
    assoc: &Association,
    queue: mpsc::Receiver<Datagram>,
) -> io::Result<()> {
    let session = timeout(HANDSHAKE, node.xwan.session(cfg, node, net)).await??;
    let (tx, rx) = mpsc::channel(512);
    let id = session.udp.last.fetch_add(1, Relaxed);
    session.udp.open().insert(id, tx);
    let _session = UdpSession(&session.udp, id);
    exchange(
        &session.link.quic,
        &[wire::UDP],
        id.to_be_bytes(),
        Source::Queue(rx, session.udp.fragments.get_or_init(Arc::default).clone()),
        assoc,
        queue,
    )
    .await
}

/// 随机字母，64 到 319 个
fn padding() -> io::Result<String> {
    let mut random = [0; 320];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| invalid("missing random bytes"))?;
    let len = 64 + usize::from(random[0]);
    Ok(random[1..=len]
        .iter()
        .map(|b| char::from(b'a' + b % 26))
        .collect())
}

impl Session {
    /// 里层的错误是服务端拒绝了，再试也一样
    async fn dial(
        cfg: &Arc<Config>,
        parent: Target,
        node: &Proxy,
        net: &impl Network,
    ) -> io::Result<io::Result<Self>> {
        let rate = Arc::<Rate>::default();
        let mut transport = quinn::TransportConfig::default();
        transport
            .keep_alive_interval(Some(KEEP_ALIVE))
            // 下载走 DATAGRAM，解码任务偶尔来不及时在这里等；满了丢最老的
            .datagram_receive_buffer_size(Some(8 << 20))
            // 报告和 UDP 上传同一个队列，不能排太长
            .datagram_send_buffer_size(32 << 10)
            .congestion_controller_factory(Arc::new(uplink::Uplink(rate.clone())));
        if cfg!(target_os = "android") {
            // 与 hysteria2 的 UDP 一样：有的虚拟网络收下 UDP_SEGMENT 却丢掉整批
            transport.enable_segmentation_offload(false);
        }
        let options = &node.hy_options;
        let request = http::Request::post("https://xwan/auth")
            .header(
                "xwan-auth",
                node.password
                    .as_deref()
                    .ok_or(invalid("missing xwan password"))?,
            )
            .header("xwan-version", VERSION)
            .header("xwan-rate", options.down * 8)
            .header("xwan-window", WINDOW)
            .header("xwan-stream-window", STREAM_WINDOW)
            .header("xwan-padding", padding()?)
            .body(())
            .map_err(io::Error::other)?;
        let (link, response) =
            Link::dial(cfg, parent, node, net, transport, &rate, request).await?;
        match response.status().as_u16() {
            233 => {}
            505 => return Ok(Err(invalid("the xwan server speaks another version"))),
            _ => return Ok(Err(invalid("xwan authentication rejected"))),
        }
        let quic = &link.quic;
        if quic.max_datagram_size().is_none() {
            return Err(invalid("the QUIC peer cannot carry datagrams"));
        }
        let accept = response
            .headers()
            .get("xwan-rate")
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        if let Some(accept) = accept.filter(|v| *v > 0 && options.up > 0) {
            rate.limit(options.up.min(accept / 8).max(uplink::RATE));
        }
        let session = Self {
            inbox: Inbox::new(WINDOW, STREAM_WINDOW),
            udp: Default::default(),
            link,
        };
        let quic = &session.link.quic;
        let (tx, rx) = mpsc::channel(4096);
        session
            .link
            .spawn_io(receive(quic.clone(), tx, session.udp.clone()));
        tokio::spawn(decode(
            quic.clone(),
            rx,
            session.inbox.clone(),
            session.link.xwan_batch.clone(),
        ));
        let (wr, rr) = quic.open_bi().await.map_err(io::Error::other)?;
        tokio::spawn(allow(quic.clone(), wr, rr, session.inbox.clone()));
        Ok(Ok(session))
    }
}

/// 把 DATAGRAM 从连接上取下来，当场记下时间
async fn receive(quic: Connection, engine: mpsc::Sender<(Bytes, Instant)>, udp: Arc<UdpSessions>) {
    while let Ok(packet) = quic.read_datagram().await {
        let now = Instant::now();
        let Some(first) = packet.first() else {
            continue;
        };
        if first & wire::KIND == wire::UDP {
            udp.take(packet);
        } else if engine.send((packet, now)).await.is_err() {
            break;
        }
    }
    udp.open().clear();
}

/// 解码结束（出错，或运行时关了）时连接也没用了：关掉它，等着的流都出错，下次使用时重拨
struct Engine {
    quic: Connection,
    inbox: Arc<Inbox>,
    error: Option<io::Error>,
}
impl Drop for Engine {
    fn drop(&mut self) {
        let cause = self.quic.close_reason();
        self.quic.close(NO_ERROR.into(), b"");
        self.inbox.fail(&match (cause, &self.error) {
            (Some(e), _) => format!("xwan: {e}"),
            (None, Some(e)) => e.to_string(),
            (None, None) => "xwan: connection closed".to_owned(),
        });
    }
}

async fn decode(
    quic: Connection,
    mut input: mpsc::Receiver<(Bytes, Instant)>,
    inbox: Arc<Inbox>,
    packing: std::sync::Weak<batch::Batch>,
) {
    let deliver = Box::new({
        let inbox = inbox.clone();
        move |symbol| inbox.symbol(symbol)
    });
    let mut engine = Engine {
        quic,
        inbox,
        error: None,
    };
    let mut rx = rx::Receiver::new(Instant::now(), deliver);
    // 收包和解码各自保留调度机会。复用一批的空间，避免首次突发时反复扩容。
    const DECODE_BATCH: usize = 64;
    let mut batch = Vec::with_capacity(DECODE_BATCH);
    let mut tick = tokio::time::interval(Duration::from_millis(4));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ticking = false;
    let mut clear = false;
    loop {
        tokio::select! {
            n = input.recv_many(&mut batch, DECODE_BATCH) => {
                if n == 0 {
                    return;
                }
                rx.hurry(batch[0].1.elapsed() >= TOO_LATE);
                for (packet, at) in batch.drain(..) {
                    match rx.arrive(packet, at) {
                        Ok(None) => {}
                        Ok(Some(report)) => engine.report(report),
                        Err(e) => {
                            engine.error = Some(e);
                            return;
                        }
                    }
                }
                // 有丢包、待补的缺口或解码积压时，小块更快释放。只在状态变化时同步。
                let next = rx.can_pack_more() && input.len() < DECODE_BATCH;
                if next != clear {
                    clear = next;
                    if let Some(socket) = packing.upgrade() {
                        socket.set_clear(clear);
                    }
                }
                engine.inbox.wake();
            }
            _ = tick.tick(), if ticking => {}
        }
        let (report, more) = rx.due(Instant::now(), || engine.quic.min_rtt());
        ticking = more;
        if let Some(report) = report {
            engine.report(report);
        }
    }
}
impl Engine {
    /// 发不出去就算了：连接断了的话 `decode` 自己会结束
    fn report(&self, report: Bytes) {
        let _ = self.quic.send_datagram(report);
    }
}

/// 流量控制流：App 读走了多少，就让服务端再发多少
async fn allow(
    quic: Connection,
    mut wr: quinn::SendStream,
    _rr: quinn::RecvStream,
    inbox: Arc<Inbox>,
) {
    let _ = wr.set_priority(1); // 在上传之前
    let mut out = Vec::new();
    wire::put_varint(&mut out, wire::CREDIT);
    while wr.write_all(&out).await.is_ok() {
        out = tokio::select! {
            grants = inbox.grants() => grants,
            _ = quic.closed() => return,
        };
    }
}
