use super::{h2_connect, invalid, BoxStream};
use bytes::{Bytes, BytesMut};
use futures_util::{stream, TryStreamExt};
use http::{Request, Uri, Version};
use prost::Message;
use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, Weak,
    },
    task::{ready, Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWrite, SimplexStream, WriteHalf};
use h2::client::SendRequest;
use tokio::task::JoinHandle;
use tokio_util::io::StreamReader;

#[derive(Message)]
struct Hunk {
    #[prost(bytes = "bytes", tag = "1")]
    data: Bytes,
}

fn message_size(header: &[u8]) -> io::Result<usize> {
    let n = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
    if header[0] != 0 || n > 4 << 20 {
        return Err(invalid("invalid gRPC message"));
    }
    Ok(5 + n)
}

// Keep complete protobuf messages in their HTTP/2 Bytes allocation. Copy only a
// message that crosses DATA frames, preserving subsequent messages in the frame.
fn next_hunk(partial: &mut BytesMut, data: &mut Bytes) -> io::Result<Option<Bytes>> {
    let message = if partial.is_empty() && data.len() >= 5 && data.len() >= message_size(data)? {
        let size = message_size(data)?;
        data.split_to(size)
    } else {
        if partial.len() < 5 {
            let n = data.len().min(5 - partial.len());
            partial.extend_from_slice(&data.split_to(n));
            if partial.len() < 5 {
                return Ok(None);
            }
        }
        let size = message_size(partial)?;
        // A regular multi-frame response should only grow the buffer once.
        // Do not eagerly allocate an entire peer-advertised 4 MiB message.
        if partial.len() == 5 && !data.is_empty() {
            partial.reserve((size - 5).min(32 * 1024));
        }
        let n = data.len().min(size - partial.len());
        partial.extend_from_slice(&data.split_to(n));
        if partial.len() < size {
            return Ok(None);
        }
        partial.split().freeze()
    };
    Hunk::decode(message.slice(5..))
        .map(|hunk| Some(hunk.data))
        .map_err(io::Error::other)
}

// The uplink must keep consuming application writes while h2 grants credit.
// Coalesce small protocol records in this bounded, one-way buffer.
struct Writer {
    socket: WriteHalf<SimplexStream>,
    worker: JoinHandle<io::Result<()>>,
    ended: bool,
    _lease: Option<Lease>,
}

impl Writer {
    fn new(mut tx: h2::SendStream<Bytes>, lease: Option<Lease>) -> Self {
        // The pipe allocates as data arrives. Grow the message only on sustained
        // writes, so a new or interactive RPC starts with a small allocation.
        // Bound the peer's wait for a complete message to two default DATA
        // frames, including the envelope, without shrinking the write pipe.
        const MAX_HUNK: usize = 32 * 1024 - 9;
        let (mut reader, socket) = tokio::io::simplex(256 * 1024);
        let worker = tokio::spawn(async move {
            const HEADER: usize = 9;
            let mut capacity = 4096;
            loop {
                let mut frame = BytesMut::with_capacity(HEADER + capacity);
                frame.resize(HEADER, 0);
                let n = reader.read_buf(&mut frame).await?;
                if n == 0 {
                    break;
                }
                if n >= capacity {
                    capacity = (capacity * 2).min(MAX_HUNK);
                } else if n < capacity / 4 {
                    capacity = (n * 2).max(4096);
                }
                let varint = prost::encoding::encoded_len_varint(n as u64);
                let start = HEADER - (6 + varint);
                let body = n + 1 + varint;
                frame[start + 1..start + 5].copy_from_slice(&(body as u32).to_be_bytes());
                frame[start + 5] = 0x0a;
                prost::encoding::encode_varint(n as u64, &mut &mut frame[start + 6..HEADER]);
                super::send_h2(&mut tx, frame.freeze().slice(start..)).await?;
            }
            tx.send_data(Bytes::new(), true).map_err(io::Error::other)
        });
        Self {
            socket,
            worker,
            ended: false,
            _lease: lease,
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.worker.abort();
    }
}
impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        ready!(Pin::new(&mut self.socket).poll_shutdown(cx))?;
        let result = ready!(std::future::Future::poll(Pin::new(&mut self.worker), cx));
        self.ended = true;
        Poll::Ready(result.map_err(io::Error::other)?)
    }
}
pub(super) async fn connect(wire: BoxStream, uri: &Uri) -> io::Result<BoxStream> {
    open(h2_connect(wire).await?, uri, None).await
}

/// 每条 h2 连接上同时承载的流数上限，超过就另开连接
const MAX_STREAMS: usize = 32;
/// 每个节点最多留几条连接
const MAX_CONNECTIONS: usize = 8;
/// 没有流的连接留多久
const IDLE: Duration = Duration::from_secs(30);
// Several short-lived calls can all time out before h2 notices a broken
// transport. Carry the first unanswered attempt across calls on this wire.
const SILENCE: Duration = Duration::from_secs(3);

#[derive(Default)]
struct ReplyWatch {
    received: AtomicBool,
    since: Mutex<Option<Instant>>,
}

impl ReplyWatch {
    fn observe(&self, data: &[u8]) {
        if !data.is_empty() {
            self.received.store(true, Ordering::Release);
        }
    }

    fn request(&self, now: Instant) {
        let mut since = self.since.lock().unwrap();
        if self.received.swap(false, Ordering::AcqRel) || since.is_none() {
            *since = Some(now);
        }
    }

    fn stalled(&self, now: Instant) -> bool {
        let since = self.since.lock().unwrap();
        since.is_some_and(|start| now.saturating_duration_since(start) >= SILENCE)
            && !self.received.load(Ordering::Acquire)
    }
}

static GENERATION: AtomicUsize = AtomicUsize::new(0);
/// 网络切换后旧连接走的是旧网络，作废它们（同 xhttp 连接池）
pub(crate) fn invalidate() {
    GENERATION.fetch_add(1, Ordering::Relaxed);
}

/// 同一节点的 gRPC 流共用 h2 连接（同 mihomo 的 gun transport、meow-rs 的 connect_shared）。
/// 以前每条代理连接都新建 TCP + TLS + h2 再开一条流。
#[derive(Default)]
pub struct Pool(Arc<Mutex<Vec<Arc<Shared>>>>);
struct Shared {
    client: SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
    users: AtomicUsize,
    idle_since: Mutex<Instant>,
    replies: Arc<ReplyWatch>,
    generation: usize,
}
impl Shared {
    fn usable(&self, generation: usize) -> bool {
        self.alive.load(Ordering::Acquire)
            && self.generation == generation
            && !self.replies.stalled(Instant::now())
            && (self.users.load(Ordering::Acquire) > 0
                || self.idle_since.lock().unwrap().elapsed() < IDLE)
    }
}
struct Lease {
    shared: Arc<Shared>,
    pool: Weak<Mutex<Vec<Arc<Shared>>>>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        if self.shared.users.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        *self.shared.idle_since.lock().unwrap() = Instant::now();
        let pool = self.pool.clone();
        // 空闲到期后从池里拿掉；最后一个 SendRequest 释放后 h2 连接自行关闭
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                tokio::time::sleep(IDLE + Duration::from_secs(1)).await;
                if let Some(pool) = pool.upgrade() {
                    let generation = GENERATION.load(Ordering::Relaxed);
                    pool.lock().unwrap().retain(|s| s.usable(generation));
                }
            });
        }
    }
}
impl Pool {
    /// 有可用的连接就在上面开一条新流，不拨号、不握手；没有或开流失败返回 None，由调用方照常拨号
    pub async fn reuse(&self, uri: &Uri) -> Option<BoxStream> {
        let generation = GENERATION.load(Ordering::Relaxed);
        let shared = {
            let mut list = self.0.lock().unwrap();
            list.retain(|s| s.usable(generation));
            let shared = list
                .iter()
                .find(|s| s.users.load(Ordering::Acquire) < MAX_STREAMS)?
                .clone();
            shared.users.fetch_add(1, Ordering::AcqRel);
            shared
        };
        let lease = Lease { shared: shared.clone(), pool: Arc::downgrade(&self.0) };
        match open(shared.client.clone(), uri, Some(lease)).await {
            Ok(stream) => Some(stream),
            Err(_) => {
                shared.alive.store(false, Ordering::Release);
                None
            }
        }
    }
    /// 在新拨好的连接上握手 h2，放进池里再开流
    pub async fn connect(&self, wire: BoxStream, uri: &Uri) -> io::Result<BoxStream> {
        // Inspect only read progress. HEADERS, PING, WINDOW_UPDATE and traffic
        // on other streams are all evidence of a responsive peer. Removing a
        // stale sender from the pool never aborts leases already in use.
        let generation = GENERATION.load(Ordering::Relaxed);
        let replies = Arc::new(ReplyWatch::default());
        let watch = replies.clone();
        let wire = tokio_util::io::InspectReader::new(wire, move |data| watch.observe(data));
        let (client, conn) = h2::client::Builder::new()
            .initial_window_size(1 << 20)
            .initial_connection_window_size(4 << 20)
            // Accept a complete 32 KiB response plus its envelope in a single
            // frame. The peer can still choose smaller frames.
            .max_frame_size(64 * 1024)
            .handshake(wire)
            .await
            .map_err(io::Error::other)?;
        let alive = Arc::new(AtomicBool::new(true));
        let flag = alive.clone();
        tokio::spawn(async move {
            let _ = conn.await;
            flag.store(false, Ordering::Release);
        });
        let shared = Arc::new(Shared {
            client: client.clone(),
            alive,
            users: AtomicUsize::new(1),
            idle_since: Mutex::new(Instant::now()),
            generation,
            replies,
        });
        {
            let generation = GENERATION.load(Ordering::Relaxed);
            let mut list = self.0.lock().unwrap();
            list.retain(|s| s.usable(generation));
            if shared.generation == generation && list.len() < MAX_CONNECTIONS {
                list.push(shared.clone());
            }
        }
        let lease = Lease { shared, pool: Arc::downgrade(&self.0) };
        open(client, uri, Some(lease)).await
    }
}

async fn open(client: SendRequest<Bytes>, uri: &Uri, lease: Option<Lease>) -> io::Result<BoxStream> {
    if let Some(lease) = &lease {
        lease.shared.replies.request(Instant::now());
    }
    let mut client = client.ready().await.map_err(io::Error::other)?;
    let req = Request::post(uri)
        .version(Version::HTTP_2)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(io::Error::other)?;
    let (response, tx) = client.send_request(req, false).map_err(io::Error::other)?;
    let stream = stream::once(async move {
        let response = response.await.map_err(io::Error::other)?;
        if response.status() != 200
            || response
                .headers()
                .get("grpc-status")
                .is_some_and(|s| s != "0")
        {
            return Err(invalid("gRPC request refused"));
        }
        let state = (response.into_body(), BytesMut::new(), Bytes::new());
        Ok(stream::try_unfold(
            state,
            |(mut rx, mut partial, mut data)| async move {
                loop {
                    if let Some(hunk) = next_hunk(&mut partial, &mut data)? {
                        if !hunk.is_empty() {
                            return Ok(Some((hunk, (rx, partial, data))));
                        }
                        continue;
                    }
                    match rx.data().await {
                        Some(chunk) => {
                            data = chunk.map_err(io::Error::other)?;
                            rx.flow_control()
                                .release_capacity(data.len())
                                .map_err(io::Error::other)?;
                        }
                        None => {
                            if !partial.is_empty()
                                || rx
                                    .trailers()
                                    .await
                                    .map_err(io::Error::other)?
                                    .as_ref()
                                    .and_then(|t| t.get("grpc-status"))
                                    .is_some_and(|s| s != "0")
                            {
                                return Err(invalid("incomplete or unsuccessful gRPC stream"));
                            }
                            return Ok(None);
                        }
                    }
                }
            },
        ))
    })
    .try_flatten();
    Ok(Box::new(tokio::io::join(
        StreamReader::new(Box::pin(stream)),
        Writer::new(tx, lease),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn consecutive_short_calls_share_a_silence_window_until_input() {
        let watch = ReplyWatch::default();
        let t = Instant::now();
        assert!(!watch.stalled(t + IDLE));
        watch.request(t);
        watch.request(t + Duration::from_millis(1600));
        watch.observe(&[]);
        assert!(!watch.stalled(t + Duration::from_millis(2900)));
        assert!(watch.stalled(t + SILENCE));
        watch.observe(&[1]);
        assert!(!watch.stalled(t + IDLE));
        watch.request(t + IDLE);
        assert!(!watch.stalled(t + IDLE + Duration::from_secs(1)));
        assert!(watch.stalled(t + IDLE + SILENCE));
    }

    #[tokio::test]
    async fn retiring_silent_connection_keeps_its_stream_readable() {
        let (a, b) = tokio::io::duplex(8192);
        let (opened, ready) = tokio::sync::oneshot::channel();
        let (permit, resume) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let mut server = h2::server::Builder::new()
                .handshake::<_, Bytes>(b)
                .await
                .unwrap();
            let (_req, mut response) = server.accept().await.unwrap().unwrap();
            opened.send(()).unwrap();
            resume.await.unwrap();
            let mut tx = response
                .send_response(http::Response::new(()), false)
                .unwrap();
            tx.send_data(Bytes::from_static(&[0, 0, 0, 0, 3, 10, 1, 42]), true)
                .unwrap();
            while server.accept().await.is_some() {}
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            let pool = Pool::default();
            let uri = "http://local/service/Tun".parse().unwrap();
            let mut live = pool.connect(Box::new(a), &uri).await.unwrap();
            ready.await.unwrap();
            let watch = pool.0.lock().unwrap()[0].replies.clone();
            watch.received.store(false, Ordering::Release);
            *watch.since.lock().unwrap() = Some(Instant::now() - SILENCE);
            assert!(pool.reuse(&uri).await.is_none());
            permit.send(()).unwrap();
            assert_eq!(live.read_u8().await.unwrap(), 42);
        })
        .await
        .unwrap();
        peer.abort();
    }

    #[test]
    fn handles_fragmented_and_coalesced_messages() {
        let frame = [0, 0, 0, 0, 4, 0x0a, 2, 10, 20];
        let twice = frame.repeat(2);
        for split in 0..=twice.len() {
            let mut partial = BytesMut::new();
            let mut out = Vec::new();
            for part in [&twice[..split], &twice[split..]] {
                let mut bytes = Bytes::copy_from_slice(part);
                while let Some(hunk) = next_hunk(&mut partial, &mut bytes).unwrap() {
                    out.push(hunk);
                }
                assert!(bytes.is_empty());
            }
            assert!(partial.is_empty());
            assert_eq!(out, vec![Bytes::from_static(&[10, 20]); 2]);
        }
        for invalid in [[1, 0, 0, 0, 0], [0, 0, 0x40, 0, 1]] {
            assert!(
                next_hunk(&mut BytesMut::new(), &mut Bytes::copy_from_slice(&invalid)).is_err()
            );
        }
    }

    /// 两条流共用一条 h2 连接；网络切换作废后不再复用
    #[tokio::test]
    async fn pool_reuses_one_h2_connection_until_invalidated() {
        let (a, b) = tokio::io::duplex(65536);
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let server = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new().handshake::<_, Bytes>(b).await.unwrap();
            while let Some(Ok((_req, mut response))) = conn.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let mut tx = response.send_response(http::Response::new(()), false).unwrap();
                tx.send_data(Bytes::from_static(&[0, 0, 0, 0, 3, 10, 1, 42]), false).unwrap();
                std::mem::forget(tx);
            }
        });
        let uri: Uri = "http://local/service/Tun".parse().unwrap();
        let pool = Pool::default();
        tokio::time::timeout(Duration::from_secs(5), async {
            assert!(pool.reuse(&uri).await.is_none());
            let mut first = pool.connect(Box::new(a), &uri).await.unwrap();
            assert_eq!(first.read_u8().await.unwrap(), 42);
            let mut second = pool.reuse(&uri).await.expect("second stream reuses the connection");
            assert_eq!(second.read_u8().await.unwrap(), 42);
            assert_eq!(accepted.load(Ordering::SeqCst), 2);
            assert_eq!(pool.0.lock().unwrap().len(), 1);
            invalidate();
            assert!(pool.reuse(&uri).await.is_none());
        })
        .await
        .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn bulk_hunks_remain_bounded_and_deliver_every_byte() {
        let (a, b) = tokio::io::duplex(128 * 1024);
        let data: Vec<_> = (0..300_123).map(|v| (v % 251) as u8).collect();
        let peer = tokio::spawn(async move {
            let mut conn = h2::server::handshake(b).await.unwrap();
            let (req, mut response) = conn.accept().await.unwrap().unwrap();
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut rx = req.into_body();
            let mut partial = BytesMut::new();
            let mut plain = Vec::new();
            while let Some(data) = rx.data().await {
                let mut data = data.unwrap();
                rx.flow_control().release_capacity(data.len()).unwrap();
                while let Some(hunk) = next_hunk(&mut partial, &mut data).unwrap() {
                    assert!(hunk.len() <= 32 * 1024 - 9);
                    plain.extend_from_slice(&hunk);
                }
            }
            assert!(partial.is_empty());
            let mut tx = response
                .send_response(http::Response::new(()), false)
                .unwrap();
            let mut response = vec![0, 0, 0, 128, 4, 10, 128, 128, 2];
            response.resize(32768 + 9, 42);
            tx.send_data(Bytes::from(response), true).unwrap();
            (plain, driver)
        });
        tokio::time::timeout(Duration::from_secs(5), async move {
            let mut stream = Pool::default()
                .connect(Box::new(a), &"http://local/service/Tun".parse().unwrap())
                .await
                .unwrap();
            stream.write_all(&data).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, vec![42; 32768]);
            let (plain, driver) = peer.await.unwrap();
            assert_eq!(plain, data);
            driver.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tiny_h2_window_allows_half_close_and_reports_failed_trailers() {
        let (a, b) = tokio::io::duplex(256);
        let peer = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .initial_window_size(7)
                .handshake::<_, Bytes>(b)
                .await
                .unwrap();
            let (req, mut response) = conn.accept().await.unwrap().unwrap();
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut rx = req.into_body();
            let mut partial = BytesMut::new();
            let mut plain = Vec::new();
            while let Some(data) = rx.data().await {
                let mut data = data.unwrap();
                rx.flow_control().release_capacity(data.len()).unwrap();
                while let Some(hunk) = next_hunk(&mut partial, &mut data).unwrap() {
                    plain.extend_from_slice(&hunk);
                }
            }
            assert!(partial.is_empty());
            assert_eq!(plain, [17; 128]);
            let mut tx = response
                .send_response(http::Response::new(()), false)
                .unwrap();
            tx.send_data(Bytes::from_static(&[0, 0, 0, 0, 3, 10, 1, 42]), false)
                .unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", "7".parse().unwrap());
            tx.send_trailers(trailers).unwrap();
            driver.await.unwrap();
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async move {
            let mut stream = connect(Box::new(a), &"http://local/service/Tun".parse().unwrap())
                .await
                .unwrap();
            stream.write_all(&[17; 128]).await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 42);
            assert!(stream
                .read_u8()
                .await
                .unwrap_err()
                .to_string()
                .contains("gRPC"));
            drop(stream);
            peer.await.unwrap();
        })
        .await
        .unwrap();
    }
}
