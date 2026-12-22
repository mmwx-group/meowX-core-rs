// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_session_test.go,
// with the request helpers of internal/testutil/request.go that it uses.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::spdy_flow_control_test::*;
use super::spdy_proxy_client_socket_io_test::*;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::base::{
    self, HostConn, NetError, StreamSocket, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_FAILED,
    ERR_HTTP2_PROTOCOL_ERROR, ERR_HTTP2_SERVER_REFUSED_STREAM, ERR_IO_PENDING,
    ERR_SOCKET_NOT_CONNECTED, OK,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::spdy::{ClientStream, Priority, StreamRequest as _, DEFAULT_PRIORITY};
use crate::internal::net::ssl;
use crate::internal::quiche::common::Headers;
use crate::internal::quiche::http2::decoder::{ErrorCode, FrameType};
use crate::internal::quiche::http2::{
    CompressionOption, DataIR, Framer, GoAwayIR, HeadersIR, SettingsIR, UnknownIR,
    CONNECTION_HEADER_PREFIX,
};
use crate::internal::testutil::headerblock::{self, headers};
use crate::internal::testutil::{on_sequence, SSLClientSocket};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Bounds every wait on the peer or on a completion, as the deadlines of the
/// Go tests do.
pub(super) async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    match tokio::time::timeout(TIMEOUT, f).await {
        Ok(v) => v,
        Err(_) => panic!("{what} blocked"),
    }
}

/// Polls a condition that the network sequence brings about.
pub(super) async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    within(what, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

/// One direction of a net.Pipe.
#[derive(Default)]
struct PipeHalf {
    data: Vec<u8>,
    pos: usize,
    writing: bool,
    closed: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl PipeHalf {
    fn wake(&mut self) {
        for waker in [self.reader.take(), self.writer.take()]
            .into_iter()
            .flatten()
        {
            waker.wake();
        }
    }
}

/// Go: net.Pipe. Nothing is buffered: a write completes only after the other
/// end has read all of it, which is how the tests hold a frame in flight.
pub(super) struct NetPipe {
    read: Arc<Mutex<PipeHalf>>,
    write: Arc<Mutex<PipeHalf>>,
}

pub(super) fn net_pipe() -> (NetPipe, NetPipe) {
    let (a, b) = (
        Arc::<Mutex<PipeHalf>>::default(),
        Arc::<Mutex<PipeHalf>>::default(),
    );
    (
        NetPipe {
            read: a.clone(),
            write: b.clone(),
        },
        NetPipe { read: b, write: a },
    )
}

impl NetPipe {
    fn close(&self) {
        for half in [&self.read, &self.write] {
            let mut half = half.lock().unwrap();
            half.closed = true;
            half.wake();
        }
    }
}

impl Drop for NetPipe {
    fn drop(&mut self) {
        self.close();
    }
}

impl AsyncRead for NetPipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut half = self.read.lock().unwrap();
        if half.closed {
            return Poll::Ready(Ok(()));
        }
        if !half.writing || half.pos == half.data.len() {
            half.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.remaining().min(half.data.len() - half.pos);
        let pos = half.pos;
        buf.put_slice(&half.data[pos..pos + n]);
        half.pos += n;
        if half.pos == half.data.len() {
            half.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NetPipe {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut half = self.write.lock().unwrap();
        if half.writing && half.pos == half.data.len() {
            half.writing = false;
            return Poll::Ready(Ok(half.data.len()));
        }
        if half.closed {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        if !half.writing {
            half.data = buf.to_vec();
            half.pos = 0;
            half.writing = true;
            half.wake();
        }
        half.writer = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

/// The server's end of the connection.
pub(super) struct Peer(pub(super) NetPipe);

impl Peer {
    pub(super) async fn read_full(&mut self, n: usize) -> Vec<u8> {
        let mut b = vec![0; n];
        within("peer read", self.0.read_exact(&mut b))
            .await
            .unwrap();
        b
    }

    /// `None` when the client closed the connection.
    pub(super) async fn read_frame(&mut self) -> Option<Vec<u8>> {
        let mut b = vec![0; 9];
        within("peer frame", self.0.read_exact(&mut b)).await.ok()?;
        let n = usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]);
        b.resize(9 + n, 0);
        within("peer frame", self.0.read_exact(&mut b[9..]))
            .await
            .ok()?;
        Some(b)
    }

    pub(super) async fn frame(&mut self) -> Vec<u8> {
        self.read_frame().await.expect("connection closed")
    }

    #[track_caller]
    pub(super) fn check_frame<'a>(&'a mut self, want: &'a str) -> impl Future<Output = ()> + 'a {
        let caller = std::panic::Location::caller();
        async move {
            let got = to_hex(&self.frame().await);
            assert_eq!(got, want, "frame checked at {caller}");
        }
    }

    pub(super) async fn send_frames(&mut self, frames: &[Vec<u8>]) {
        for f in frames {
            within("peer write", self.0.write_all(f)).await.unwrap();
        }
    }

    /// Everything up to the end of the stream.
    pub(super) async fn drain(&mut self) -> usize {
        let mut b = Vec::new();
        within("peer drain", self.0.read_to_end(&mut b))
            .await
            .unwrap();
        b.len()
    }

    pub(super) async fn check_padded_reset(&mut self, id: u32, code: ErrorCode) {
        let data = self.frame().await;
        assert!(
            data[3] == 0
                && data[4] == 9
                && be32(&data[5..]) == id
                && (48..=72).contains(&(data.len() + 13))
                && usize::from(data[9]) == data.len() - 10
                && data[10..].iter().all(|&b| b == 0),
            "bad reset padding {}",
            to_hex(&data)
        );
        let b = self.frame().await;
        assert!(
            b[3] == 3 && b.len() == 13 && be32(&b[5..]) == id && be32(&b[9..]) == code.0,
            "bad reset {}",
            to_hex(&b)
        );
    }
}

pub(super) fn to_hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

/// Go: the zero wire.Framer.
pub(super) fn wire_framer() -> Framer {
    Framer::new(CompressionOption::EnableCompression)
}

/// Go: `&testutil.Request{...}`.
pub(super) struct Request {
    pub(super) headers: Headers,
    pub(super) priority: Priority,
    pub(super) end_stream: bool,
    /// A blocked request is visible as soon as it queues for stream credit.
    /// An immediate request is visible after it sends its headers.
    pub(super) on_queued: Option<Box<dyn FnOnce()>>,
}

pub(super) fn connect_request() -> Request {
    Request {
        headers: headers(&[(":method", "CONNECT"), (":authority", "test.example:443")]),
        priority: DEFAULT_PRIORITY,
        end_stream: false,
        on_queued: None,
    }
}

pub(super) fn padded_data_ir(stream_id: u32, data: &[u8], fin: bool, padding: i32) -> DataIR {
    let mut ir = DataIR::new(stream_id, data);
    ir.fin = fin;
    ir.set_padding_len(padding);
    ir
}

/// A DATA frame with END_STREAM.
pub(super) fn fin_data_ir(stream_id: u32, data: &[u8]) -> DataIR {
    let mut ir = DataIR::new(stream_id, data);
    ir.fin = true;
    ir
}

/// HEADERS with a literal block fragment.
pub(super) fn raw_headers(stream_id: u32, flags: u8, block: &[u8]) -> Vec<u8> {
    wire_framer().serialize_unknown(&UnknownIR::new(stream_id, FrameType::HEADERS, flags, block))
}

/// Go: `SessionKey{}`.
pub(super) fn empty_key() -> SessionKey {
    SessionKey {
        host_port_pair: Default::default(),
        proxy_chain: base::direct_proxy_chain(),
        network_anonymization_key: Default::default(),
    }
}

/// A session whose peer is on the other end of a pipe. Closed on drop, as by
/// t.Cleanup.
pub(super) struct PipeSession {
    pub(super) s: Rc<Session>,
    pub(super) pool: Rc<SessionPool>,
}

impl std::ops::Deref for PipeSession {
    type Target = Rc<Session>;
    fn deref(&self) -> &Rc<Session> {
        &self.s
    }
}

impl Drop for PipeSession {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.s.close();
        }
    }
}

/// Most wire tests need a single session without a controlling client.
pub(super) fn create_test_session(
    key: &SessionKey,
    conn: Rc<dyn ssl::ClientSocket>,
    pool: &Rc<SessionPool>,
) -> Result<Rc<Session>, i32> {
    pool.create_available_session_from_socket(key, conn)?;
    Ok(pool.sessions.borrow().last().unwrap().clone())
}

pub(super) fn host_conn(pipe: NetPipe) -> HostConn {
    let mut conn = HostConn::new(pipe);
    conn.local_addr = Some(SocketAddr::from(([127, 0, 0, 1], 1)));
    conn.remote_addr = Some(SocketAddr::from(([127, 0, 0, 1], 443)));
    conn
}

pub(super) async fn pipe_session(
    runner: &Rc<SingleThreadTaskRunner>,
    alps: Option<Vec<u8>>,
) -> (PipeSession, Peer) {
    pipe_session_with_properties(runner, &empty_key(), &ServerProperties::new(), alps).await
}

pub(super) async fn pipe_session_with_properties(
    runner: &Rc<SingleThreadTaskRunner>,
    key: &SessionKey,
    properties: &Rc<ServerProperties>,
    alps: Option<Vec<u8>>,
) -> (PipeSession, Peer) {
    let (client, server) = net_pipe();
    let pool = SessionPool::new(runner, properties);
    let s = create_test_session(
        key,
        SSLClientSocket::new(host_conn(client), alps, runner),
        &pool,
    )
    .unwrap();
    let s = PipeSession { s, pool };
    let mut server = Peer(server);
    assert_eq!(
        server.read_full(CONNECTION_HEADER_PREFIX.len()).await,
        CONNECTION_HEADER_PREFIX
    );
    server
        .check_frame("000018040000000000000100010000000200000000000404000000000600040000")
        .await;
    server.check_frame("00000408000000000007ff0001").await;
    (s, server)
}

pub(super) fn start_open(s: &Rc<Session>, request: Request) -> JoinHandle<Result<TestStream, i32>> {
    tokio::task::spawn_local(open_request(s.clone(), request))
}

pub(super) async fn expect_open(opened: JoinHandle<Result<TestStream, i32>>) -> TestStream {
    within("request headers", opened).await.unwrap().unwrap()
}

pub(super) async fn open_stream(s: &Rc<Session>, server: &mut Peer, id: u32) -> TestStream {
    let opened = start_open(s, connect_request());
    let b = server.frame().await;
    assert!(
        b[3] == 1 && b[4] == 0x24 && be32(&b[5..]) == id,
        "unexpected HEADERS {}",
        to_hex(&b)
    );
    expect_open(opened).await
}

/// Go: testutil.OpenRequest. Dropping the future cancels the request.
pub(super) async fn open_request(s: Rc<Session>, mut request: Request) -> Result<TestStream, i32> {
    let st = s.request_stream(request.on_queued.take()).await?;
    let mut rv = st.set_priority(DEFAULT_PRIORITY);
    if rv == OK && request.priority != DEFAULT_PRIORITY {
        rv = st.set_priority(request.priority);
    }
    if rv == OK {
        rv = st
            .send_request_headers_and_wait(headerblock::new(&request.headers), request.end_stream)
            .await;
    }
    if rv != OK {
        st.close();
        return Err(rv);
    }
    Ok(st)
}

/// Go: testutil.ReadResponse, with the check of its status.
pub(super) async fn read_response(st: &TestStream, want: i32) -> Headers {
    let block = st.read_response().await.unwrap();
    let status = block.find(b":status").expect("missing :status").value();
    assert_eq!(status, want.to_string().as_bytes());
    headerblock::consolidated(&block)
}

impl Session {
    /// 0 when the session is still available.
    pub(super) fn err(&self) -> NetError {
        if self.error_on_close.get() != OK {
            return self.error_on_close.get();
        }
        self.error_on_unavailable.get()
    }

    pub(super) fn can_open_stream(&self) -> bool {
        self.availability_state.get() == AvailabilityState::Available
    }

    pub(super) fn close(&self) {
        self.abort(ERR_ABORTED);
        self.close_transport();
    }

    pub(super) async fn request_stream(
        &self,
        on_queued: Option<Box<dyn FnOnce()>>,
    ) -> Result<TestStream, i32> {
        let request = StreamRequest::new(self.self_rc());
        let (tx, rx) = oneshot::channel();
        let mut rv = request.start_request(
            DEFAULT_PRIORITY,
            Box::new(move |rv| {
                let _ = tx.send(rv);
            }),
        );
        if rv == ERR_IO_PENDING {
            if let Some(on_queued) = on_queued {
                on_queued();
            }
            rv = within("stream request", rx).await.unwrap();
        }
        if rv != OK {
            return Err(rv);
        }
        let socket = request.stream.borrow().clone().unwrap();
        request.release_stream();
        // checkStream.
        let rv = socket.set_priority(
            socket
                .spdy_stream()
                .map_or(DEFAULT_PRIORITY, |stream| stream.priority.get()),
        );
        if rv != OK {
            return Err(rv);
        }
        Ok(TestStream::new(socket))
    }
}

/// Frame bytes and ordered input fields captured with the bundled v154
/// AArch64 executable against a local TLS h2 server. The dummy user is
/// demo:pass. Holding stream 5 open exercises the exclusive dependency of 7.
#[tokio::test]
async fn test_naive_capture() {
    async fn freeze(
        s: &Rc<Session>,
        server: &mut Peer,
        h: &Headers,
        priority: Priority,
        end_stream: bool,
        want: &str,
    ) -> TestStream {
        let opened = start_open(
            s,
            Request {
                headers: h.clone(),
                priority,
                end_stream,
                on_queued: None,
            },
        );
        server.check_frame(want).await;
        expect_open(opened).await
    }
    on_sequence(|runner| async move {
        let (s, mut server) = pipe_session(&runner, None).await;
        let f = wire_framer();
        const OK_BLOCK: &[u8] = b"\x88";
        let preamble = headers(&[
            (":method", "GET"),
            (":authority", "proxy.example:53107"),
            (":scheme", "https"),
            (":path", "/"),
            ("sec-ch-ua", "\"Chromium\";v=\"154\", \"Google Chrome\";v=\"154\", \"Not A(Brand\";v=\"99\""),
            ("sec-ch-ua-mobile", "?0"),
            ("sec-ch-ua-platform", "\"Linux\""),
            ("upgrade-insecure-requests", "1"),
            ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"),
            ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
            ("sec-fetch-site", "none"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-user", "?1"),
            ("sec-fetch-dest", "document"),
            ("accept-encoding", "gzip, deflate, br, zstd"),
            ("accept-language", "en-US,en;q=0.9"),
            ("priority", "u=0, i"),
        ]);
        let mut connect = headers(&[
            (":method", "CONNECT"),
            (":authority", "target.example:443"),
            ("padding", "#*!\"$@*@@,@!\"#@*XXXXX"),
            ("x-test", "value"),
            ("padding-type-request", "1, 0"),
            ("proxy-authorization", "Basic ZGVtbzpwYXNz"),
        ]);
        let first = freeze(&s, &mut server, &preamble, Priority::Highest, true, "0001c201250000000180000000ff82418eaec3f9f4b97c8e9ae82dc6d9081d878440874148b1275ad1ffb8fe6f4f61e935b4ff3f7de0fe42db5fcfd29fce239e6a0aa5e9ec3d25fe7efbc1fc85b6bf9fa53f9d274a90ff576c1d527f3f7de0fe5f7ff9408b4148b1275ad1ad49e33505023f30408d4148b1275ad1ad5d034ca7b29f07224c696e7578224092b6b9ac1c8558d520a4b6c2ad617b5a54251f01317aced07f66a281b0dae053fafc087ed4ce6aadf2a7979c89c6bfb521aeba0bc8b1e632586d975765c53facd8f7e8cff4a506ea5531149d4ffda97a7b0f49580b6d2e05c0b814dc394761986d975765cf53e5497ca589d34d1f43aeba0c41a4c7a98f33a69a3fdf9a68fa1d75d0620d263d4c79a68fbed00177fe8d48e62b03ee697e8d48e62b1e0b1d7f46a4731581d754df5f2c7cfdf6800bbdf43aeba0c41a4c7a9841a6a8b22c5f249c754c5fbef046cfdf6800bbbf408a4148b4a549275906497f83a8f517408a4148b4a549275a93c85f86a87dcd30d25f408a4148b4a549275ad416cf023f31408a4148b4a549275a42a13f8690e4b692d49f50929bd9abfa5242cb40d25fa523b3e94f684c9f518b2d4b70ddf45abefb4005df4086aec31ec327d785b6007d286f").await;
        let mut ack = SettingsIR::new();
        ack.is_ack = true;
        server
            .send_frames(&[
                f.serialize_settings(&SettingsIR::new()),
                f.serialize_settings(&ack),
                raw_headers(1, 5, OK_BLOCK),
            ])
            .await;
        read_response(&first, 200).await;
        server.check_frame("000000040100000000").await;
        let second = freeze(&s, &mut server, &connect, DEFAULT_PRIORITY, false, "00006c01240000000380000000920207434f4e4e454354418d48ec98a95cbe474d7416e34d334085ac72486aa615232a212224402a40402c40212223402a58585858584085f2b24a84ff84ee3a2d2f408fac72486aa6593eab2ad617b5a5427f830fd280718fba34188a7ee2e298fdd7e39fe69f7f").await;
        server
            .send_frames(&[raw_headers(3, 4, b"\x88\x00\x12padding-type-reply\x011")])
            .await;
        let reply = read_response(&second, 200).await;
        assert_eq!(headerblock::get(&reply, b"Padding-Type-Reply"), b"1");
        let third = freeze(
            &s,
            &mut server,
            &preamble,
            Priority::Highest,
            true,
            "00001601250000000580000000ff82d08784cfcecdcccbcac9c8c7c6c5c4c3",
        )
        .await;
        second.close();
        server.check_padded_reset(3, ErrorCode::CANCEL).await;
        connect[2].value = b")\"?@*,&!*?,<\"#<;XXXX".to_vec();
        let fourth = freeze(&s, &mut server, &connect, DEFAULT_PRIORITY, false, "00002901240000000780000005920207434f4e4e454354c27f021429223f402a2c26212a3f2c3c22233c3b58585858c1c0bf").await;
        server
            .send_frames(&[raw_headers(5, 5, OK_BLOCK), raw_headers(7, 4, OK_BLOCK)])
            .await;
        read_response(&third, 200).await;
        read_response(&fourth, 200).await;
        assert!(s.can_open_stream(), "{}", s.err());
    })
    .await;
}

#[tokio::test]
async fn test_fast_open_and_half_close() {
    on_sequence(|runner| async move {
        let mut f = wire_framer();
        let (s, mut server) = pipe_session(&runner, None).await;
        let opened = start_open(&s, connect_request());
        server.frame().await;
        let st = expect_open(opened).await;
        assert!(st.id() == 1 && st.local_addr().is_some() && st.remote_addr().is_some());
        let sent = start_write(&st, b"payload");
        server.check_frame("0000070000000000017061796c6f6164").await;
        expect_write(sent, 7).await;
        let h = headerblock::new(&headers(&[(":status", "100")]));
        server
            .send_frames(&[
                f.serialize_headers(&HeadersIR::new(1, h)),
                raw_headers(1, 0, b""),
                f.serialize_unknown(&UnknownIR::new(1, FrameType::CONTINUATION, 4, &[0x88])),
            ])
            .await;
        read_response(&st, 200).await;
        server
            .send_frames(&[
                f.serialize_data(&padded_data_ir(1, b"part1", false, 2)),
                f.serialize_data(&padded_data_ir(1, b"part2", true, 7)),
            ])
            .await;
        server.check_frame("000000000100000001").await;
        assert_eq!(st.read_all().await.unwrap(), b"part1part2");
        assert_eq!(st.close_write().await, OK);
        let rv = st.write(b"x").await;
        assert_eq!(
            response_complete(rv).unwrap_or(rv),
            ERR_SOCKET_NOT_CONNECTED
        );
        // io.ErrClosedPipe
        assert_eq!(st.write_error(), base::ERR_CONNECTION_RESET);
        st.close();
        // net.ErrClosed
        assert_eq!(st.read(10).await, Err(ERR_ABORTED));
    })
    .await;
}

#[tokio::test]
async fn test_stream_reset_and_go_away() {
    on_sequence(|runner| async move {
        let f = wire_framer();
        let (s, mut server) = pipe_session(&runner, None).await;
        let a = open_stream(&s, &mut server, 1).await;
        let b = open_stream(&s, &mut server, 3).await;
        let c = open_stream(&s, &mut server, 5).await;
        server
            .send_frames(&[f.serialize_data(&DataIR::new(3, b"data before headers"))])
            .await;
        server
            .check_padded_reset(3, ErrorCode::PROTOCOL_ERROR)
            .await;
        assert_eq!(
            b.read_response().await.unwrap_err(),
            ERR_HTTP2_PROTOCOL_ERROR
        );
        server
            .send_frames(&[f.serialize_go_away(&GoAwayIR::new(1, ErrorCode::NO_ERROR, b"drain"))])
            .await;
        assert_eq!(
            c.read_response().await.unwrap_err(),
            ERR_HTTP2_SERVER_REFUSED_STREAM
        );
        assert!(!s.can_open_stream(), "GOAWAY session still available");
        // StartGoingAway fails the pending and rejected requests. A new
        // StartRequest sees STATE_GOING_AWAY instead, while stream 1 is active.
        let rv = open_request(s.clone(), connect_request()).await;
        assert_eq!(rv.err(), Some(ERR_FAILED));
        server
            .send_frames(&[
                raw_headers(1, 4, &[0x88]),
                f.serialize_data(&fin_data_ir(1, b"draining")),
            ])
            .await;
        read_response(&a, 200).await;
        server.check_frame("000000000100000001").await;
        assert_eq!(a.read_all().await.unwrap(), b"draining");
        assert_eq!(server.drain().await, 0, "session did not close");
        let rv = open_request(s.clone(), connect_request()).await;
        assert_eq!(rv.err(), Some(ERR_CONNECTION_CLOSED));
    })
    .await;
}
