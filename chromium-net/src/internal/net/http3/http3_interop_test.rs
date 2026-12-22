// Rust translation of internal/net/http3/http3_interop_test.go (naiveproxy-go e610e492).
//
// The peer is a program that takes a directory for root.pem and a mode of
// naiveproxy-go's tools/interop/http3_peer.py, prints its UDP port and the port
// of the CONNECT target, and runs until stdin closes. QUICHE_H3_PEER names it:
// either the binary that tools/interop/http3_go_peer/build.sh compiles, or
// "python -B http3_peer.py" with aioquic. As in Go, the tests are skipped
// without it.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::future::Future;
use std::io::{self, BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::rc::{Rc, Weak};
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::{sleep, timeout, Instant};

use super::quic_chromium_client_stream_io_test::TestStream;
use super::quic_chromium_client_stream_test::check_stream_state;
use super::quic_session_pool_test::*;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::base::{
    IOBuffer, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_FAILED, ERR_IO_PENDING, ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED,
    ERR_QUIC_PROTOCOL_ERROR, ERR_TIMED_OUT, OK,
};
use crate::internal::net::cert;
use crate::internal::net::socket::ServiceEndpoint;
use crate::internal::net::spdy::{Priority, QUICClientStream, DEFAULT_PRIORITY};
use crate::internal::net::ssl;
use crate::internal::quiche::common::{Headers, HttpHeaderBlock};
use crate::internal::quiche::quic::core::{self as quic_core, http as qh, HostDatagram, HostDatagramConn, QuicError};
use crate::internal::testutil::{headerblock, on_sequence, result_cell};

pub(super) const SECOND: Duration = Duration::from_secs(1);

pub(super) struct Peer {
    pub(super) runner: Rc<SingleThreadTaskRunner>,
    pub(super) port: u16,
    target: u16,
    pub(super) client: Rc<ssl::QUICCryptoConfig>,
    process: RefCell<Child>,
    dialed: RefCell<Vec<(TestPool, Rc<Session>)>>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let process = self.process.get_mut();
        drop(process.stdin.take());
        let status = process.wait().unwrap();
        assert!(status.success() || std::thread::panicking(), "peer: {status}");
    }
}

/// startPeer. Closes the dialed sessions and then checks how the peer ends.
pub(super) async fn with_peer<F: Future<Output = ()>>(mode: &str, test: impl FnOnce(Rc<Peer>) -> F) {
    let Ok(command) = std::env::var("QUICHE_H3_PEER") else {
        eprintln!("skipped: set QUICHE_H3_PEER to an HTTP/3 proxy peer");
        return;
    };
    on_sequence(|runner| async move {
        let p = Rc::new(start_peer(&runner, &command, mode));
        timeout(40 * SECOND, test(p.clone())).await.expect("the test took too long");
        let dialed = p.dialed.take();
        for (pool, s) in dialed {
            s.close().await;
            pool.close().await;
        }
    })
    .await;
}

fn start_peer(runner: &Rc<SingleThreadTaskRunner>, command: &str, mode: &str) -> Peer {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir: PathBuf = std::env::temp_dir().join(format!("quiche-h3-interop-{}-{n}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut words = command.split_whitespace();
    let mut process = Command::new(words.next().unwrap())
        .args(words)
        .arg(&dir)
        .arg(mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the HTTP/3 peer");
    let mut line = String::new();
    io::BufReader::new(process.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let ports: Vec<u16> = line.split_whitespace().map(|port| port.parse().unwrap()).collect();
    let pem = std::fs::read(dir.join("root.pem")).unwrap();
    std::fs::remove_file(dir.join("root.pem")).unwrap();
    let _ = std::fs::remove_dir(&dir);
    let verifier = cert::Verifier::new(Some(&pem)).unwrap();
    let client = ssl::NativeClientContext::new(runner, Some(ssl::new_naive_config_service()), Some(verifier))
        .new_quic_crypto_config(HashSet::from(["proxy.example".to_string()]));
    Peer {
        runner: runner.clone(),
        port: ports[0],
        target: ports[1],
        client: Rc::new(client),
        process: RefCell::new(process),
        dialed: RefCell::default(),
    }
}

struct UdpDatagram(tokio::net::UdpSocket);

impl HostDatagram for UdpDatagram {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.0.poll_send(cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = tokio::io::ReadBuf::new(buf);
        ready!(self.0.poll_recv(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
}

pub(super) struct Request {
    headers: Headers,
    priority: Priority,
    end_stream: bool,
}

pub(super) struct Response {
    status_code: u16,
    headers: HttpHeaderBlock,
    pub(super) body: TestStream,
}

impl Response {
    fn header(&self, name: &str) -> String {
        header(&self.headers, name)
    }
}

fn header(block: &HttpHeaderBlock, name: &str) -> String {
    String::from_utf8(headerblock::get(&headerblock::consolidated(block), name.as_bytes())).unwrap()
}

pub(super) async fn open_request(s: &Session, req: Request, on_queued: impl FnOnce()) -> Result<TestStream, i32> {
    // A blocked request is visible as soon as it queues for stream credit.
    // An immediate request is visible after it sends its headers.
    let on_queued = Cell::new(Some(on_queued));
    let signal_queued = || {
        if let Some(on_queued) = on_queued.take() {
            on_queued();
        }
    };
    let st = s.request_stream(signal_queued).await?;
    let mut rv = st.set_priority(DEFAULT_PRIORITY);
    if rv == OK && req.priority != DEFAULT_PRIORITY {
        rv = st.set_priority(req.priority);
    }
    if rv == OK {
        rv = st.send_request_headers(headerblock::new(&req.headers), req.end_stream);
    }
    if rv != OK {
        st.close();
        return Err(rv);
    }
    signal_queued();
    Ok(st)
}

async fn read_response(st: TestStream, limit: Duration) -> Result<Response, i32> {
    let headers = match st.read_response(limit).await {
        Ok(headers) => headers,
        Err(rv) => {
            st.close();
            return Err(rv);
        }
    };
    let status_code = header(&headers, ":status").parse().unwrap();
    Ok(Response { status_code, headers, body: st })
}

pub(super) async fn round_trip(s: &Session, req: Request) -> Result<Response, i32> {
    read_response(open_request(s, req, || {}).await?, 10 * SECOND).await
}

fn get(path: &str) -> Request {
    let headers = [(":method", "GET"), (":authority", "proxy.example"), (":scheme", "https"), (":path", path)];
    Request { headers: headerblock::headers(&headers), priority: Priority::Highest, end_stream: true }
}

impl Peer {
    pub(super) async fn dial(&self) -> Rc<Session> {
        self.dial_with(|udp| udp).await
    }

    async fn dial_with(&self, wrap: impl Fn(HostDatagramConn) -> HostDatagramConn + 'static) -> Rc<Session> {
        let proxy = self.endpoint();
        let pool = TestPool::new(&self.runner);
        pool.network
            .set_resolve(move || async move { Ok(ServiceEndpoint { addr: Some(proxy), ..ServiceEndpoint::default() }) });
        pool.network.set_dial(move |endpoint| {
            assert_eq!(endpoint, proxy, "unexpected QUIC dial");
            let udp = wrap(open_socket(proxy));
            async { Ok(udp) }
        });
        let key = test_session_alias_key(self.port);
        pool.seed_config(&key, &self.client);
        let s = acquire(&pool, &key).await.unwrap();
        self.dialed.borrow_mut().push((pool, s.clone()));
        s
    }

    pub(super) fn endpoint(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.port))
    }

    fn command(&self, command: &str) {
        self.process.borrow_mut().stdin.as_mut().unwrap().write_all(command.as_bytes()).unwrap();
    }

    pub(super) fn request(&self, op: &str) -> Request {
        let authority = format!("127.0.0.1:{}", self.target);
        let headers = [
            (":method", "CONNECT"),
            (":authority", authority.as_str()),
            ("proxy-authorization", "Basic ZGVtbzpwYXNz"),
            ("x-test", op),
        ];
        Request { headers: headerblock::headers(&headers), priority: DEFAULT_PRIORITY, end_stream: false }
    }

    pub(super) async fn connect(&self, s: &Session, index: usize) -> TestStream {
        use Priority::*;
        let priority = [Throttled, Idle, Lowest, Low, Medium, Highest][index % 6];
        let mut queued = 0;
        let st = open_request(s, Request { priority, ..self.request("connect") }, || queued += 1).await.unwrap();
        let r = read_response(st, 6 * SECOND).await.unwrap();
        let context = format!("stream {} invalid response {:?}", r.body.id(), r.headers);
        assert!(queued == 1 && r.status_code == 200 && r.header("padding-type-reply") == "0", "{context}");
        assert_eq!(r.header("x-proxy"), "Independent QUIC loopback peer", "{context}");
        r.body
    }

    /// A session that belongs to no pool, over a transport of its own.
    pub(super) fn unpooled_session(&self, pool: &TestPool, require_confirmation: bool) -> Rc<Session> {
        let key = test_session_alias_key(self.port);
        let conn = quic_core::QuicSessionPool::new_client_session(
            Some(&pool.quic_session_pool),
            open_socket(self.endpoint()),
            key.session_key.clone(),
            require_confirmation,
            self.client.for_server("proxy.example", self.port).as_ref(),
        )
        .unwrap();
        let s = Session::new(conn, Weak::new(), key, None, self.runner.clone());
        s.initialize().unwrap();
        s
    }

    async fn expect_connection_error(&self, s: &Session, op: &str, code: qh::ErrorCode, wire: u64) -> QuicError {
        let result = timeout(4 * SECOND, round_trip(s, self.request(op))).await.expect(op);
        assert_eq!(result.err(), Some(ERR_QUIC_PROTOCOL_ERROR), "{op}");
        timeout(4 * SECOND, s.done.wait()).await.expect("connection not closed");
        let err = s.conn.error().unwrap();
        let ce = err.connection().expect("connection error");
        assert!(!ce.remote && ce.code == wire && ce.internal_code() == code.0, "{op}: {ce:?}");
        err
    }
}

pub(super) fn open_socket(proxy: SocketAddr) -> HostDatagramConn {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.connect(proxy).unwrap();
    socket.set_nonblocking(true).unwrap();
    let socket = tokio::net::UdpSocket::from_std(socket).unwrap();
    let (local_addr, remote_addr) = (socket.local_addr().ok(), socket.peer_addr().ok());
    HostDatagramConn { io: Box::new(UdpDatagram(socket)), local_addr, remote_addr }
}

impl Session {
    pub(super) async fn crypto_connect_and_wait(&self) -> Result<(), QuicError> {
        let (tx, rx) = oneshot::channel();
        let result = self.conn.crypto_connect(Box::new(move |result| {
            let _ = tx.send(result);
        }));
        match result {
            Err(QuicError::Net(ERR_IO_PENDING)) => rx.await.unwrap(),
            result => result,
        }
    }
}

pub(super) async fn echo(st: &TestStream, data: &[u8]) {
    echo_without_disconnect(st, data).await;
    st.close();
}

async fn echo_without_disconnect(st: &TestStream, data: &[u8]) {
    let send = async {
        let rv = st.write(data).await;
        if rv != OK {
            return rv;
        }
        st.close_write()
    };
    let (sent, echoed) = tokio::join!(send, st.read_all());
    let echoed = echoed.unwrap_or_else(|rv| panic!("read on stream {}: {rv}", st.id()));
    assert_eq!(sent, OK, "write on stream {}", st.id());
    assert!(echoed == data, "stream {} echo got {} bytes, want {}", st.id(), echoed.len(), data.len());
}

/// Polls the state that another part of the sequence changes.
#[track_caller]
pub(super) fn wait_for_stream<'a>(
    st: &'a TestStream,
    condition: impl Fn(&qh::SpdyStream) -> bool + 'a,
) -> impl Future<Output = ()> + 'a {
    let caller = std::panic::Location::caller();
    let deadline = Instant::now() + 3 * SECOND;
    async move {
        while !condition(&st.h3()) {
            assert!(
                st.handle_err.get() == OK && Instant::now() < deadline,
                "{caller}: stream state did not arrive: {} / {:?}",
                st.handle_err.get(),
                st.session.conn.error()
            );
            sleep(Duration::from_millis(1)).await;
        }
    }
}

async fn wait_for_read_reset(st: &TestStream) {
    wait_for_stream(st, |_| st.raw.read_state().reset && st.read_eof.get()).await;
}

#[tokio::test]
async fn test_http3_connect() {
    for mode in ["accept", "reject", "retry"] {
        with_peer(mode, |p| async move {
            let s = p.dial().await;
            let resp = round_trip(&s, get("/")).await.unwrap();
            assert_eq!(resp.body.read_all().await, Ok(vec![]));
            resp.body.close();
            let tasks: Vec<_> = (0..8usize)
                .map(|index| {
                    let (p, s) = (p.clone(), s.clone());
                    tokio::task::spawn_local(async move {
                        let st = p.connect(&s, index).await;
                        echo(&st, &[0xa5, index as u8].repeat(125000 + index)).await;
                    })
                })
                .collect();
            for task in tasks {
                task.await.unwrap();
            }
            let encoder = s.h3.encoder();
            let maximum = encoder.maximum_dynamic_table_capacity();
            assert!(
                maximum == 0 || encoder.dynamic_table_entry_referenced(),
                "peer negotiated QPACK but outgoing headers did not refer to entries"
            );
            assert!(s.h3.decoder().unwrap().dynamic_table_entry_referenced(), "no incoming QPACK references");
            assert_eq!(s.active.borrow().len(), 0, "streams leaked");
            s.close().await;
            let next = p.dial().await;
            let mut settings = qh::SettingsFrame::new();
            assert!(qh::decode_settings(&next.conn.early_application_state().unwrap(), &mut settings));
            assert_eq!(
                settings.get(&qh::SETTINGS_QPACK_MAX_TABLE_CAPACITY).copied().unwrap_or(0),
                maximum,
                "session ticket did not restore settings"
            );
            let st = p.connect(&next, 0).await;
            echo(&st, &b"resumed".repeat(18000)).await;
            assert_eq!(next.conn.early_data_accepted(), mode != "reject", "{mode}: 0-RTT result");
        })
        .await;
    }
}

#[tokio::test]
async fn test_http3_continuous_preamble_read() {
    with_peer("accept", |p| async move {
        for (close_session, path, blocks) in [(false, "/continuous.css", 12), (true, "/continuous.js", 20)] {
            let s = p.dial().await;
            let st = round_trip(&s, get(path)).await.unwrap().body;
            // The sequencer must continue decoding through trailers even when
            // no application Read has consumed the first DATA frame yet.
            wait_for_stream(&st, |_| {
                st.trailers.borrow().as_ref().is_some_and(|trailers| header(trailers, "x-continuous") == "done")
            })
            .await;
            check_stream_state(&st, true, false);
            let mut body: Vec<u8> = (0..blocks).flat_map(|i| [i; 4096]).collect();
            body.push(b'!');
            // PreambleGetter reads a non-root response only once, into 64 KiB.
            let want = body.len().min(64 << 10);
            let first = st.read(64 << 10).await.unwrap();
            assert!(first == body[..want], "first read {}, want {want}", first.len());
            check_stream_state(&st, true, want == body.len());
            assert!(st.read_full(body.len() - want).await.unwrap() == body[want..]);
            check_stream_state(&st, true, true);
            // QuicProxyClientSocket never requests trailing headers. Even
            // after the sequencer drains, ReadBody cannot signal EOF yet.
            wait_for_stream(&st, |_| st.read_eof.get()).await;
            let cancel = async {
                wait_for_stream(&st, |_| st.read_body_callback.borrow().is_some()).await;
                if close_session {
                    s.close().await;
                } else {
                    st.close();
                }
            };
            let (result, ()) = tokio::join!(timeout(3 * SECOND, st.read(64 << 10)), cancel);
            assert_eq!(result.expect("pending read still blocked after cancellation"), Err(ERR_ABORTED));
        }
    })
    .await;
}

#[tokio::test]
async fn test_http3_resume_blocked_region() {
    with_peer("accept", |p| async move {
        let s = p.dial().await;
        let st = open_request(&s, p.request("blocked-resume"), || {}).await.unwrap();
        // A blocked QPACK section and the beginning of DATA share one
        // sequencer block. The peer sends the insert only after our signal.
        wait_for_stream(&st, |q| q.blocked_on_decoding_headers() && st.raw.read_state().fin_received).await;
        assert_eq!(st.start_headers(), ERR_IO_PENDING, "premature response");
        assert_eq!(st.write(b"unblock").await, OK);
        let resp = read_response(st, 6 * SECOND).await.unwrap();
        assert_eq!((resp.status_code, resp.header("x-unblocked").as_str()), (200, "yes"));
        assert_eq!(resp.body.close_write(), OK);
        assert!(resp.body.read_all().await.unwrap() == b"resumed".repeat(5000));
        // The decoder acknowledgement also has to be accepted by the peer.
        echo(&p.connect(&s, 1).await, b"next request").await;
        resp.body.close();
    })
    .await;
}

#[tokio::test]
async fn test_http3_reset_unread_data() {
    with_peer("accept", |p| async move {
        let s = p.dial().await;
        let st = round_trip(&s, p.request("reset-unread-data")).await.unwrap().body;
        wait_for_stream(&st, qh::SpdyStream::has_bytes_to_read).await;
        assert_eq!(st.read_full(17).await.unwrap(), [b'x'; 17]);
        // A fresh ReadBody after the reset must see the closed read side
        // even if the HTTP/3 decoder previously held unread DATA.
        assert_eq!(st.write(b"discard the unread response").await, OK);
        wait_for_read_reset(&st).await;
        assert_eq!(st.read(17).await, Ok(vec![]), "stale DATA after reset");
        check_stream_state(&st, true, true);
        assert_eq!(st.write(b"peer reset affects only reads").await, OK);
        st.close();
    })
    .await;
}

#[tokio::test]
async fn test_http3_preamble_socket_state() {
    with_peer("accept", |p| async move {
        let s = p.dial().await;
        let st = round_trip(&s, get("/")).await.unwrap().body;
        assert_eq!(st.read_all().await, Ok(vec![]));
        // Reading EOF does not call Handle::OnFinRead. The preamble handle
        // survives GOAWAY above its ID but not the transport closing.
        check_stream_state(&st, true, true);
        let result = round_trip(&s, p.request("goaway")).await;
        assert_eq!(result.err(), Some(ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED));
        check_stream_state(&st, true, true);
        s.close().await;
        check_stream_state(&st, false, false);
    })
    .await;
}

#[tokio::test]
async fn test_http3_disconnect_after_fin() {
    with_peer("trace-eof", |p| async move {
        let s = p.dial().await;
        let first = round_trip(&s, get("/")).await.unwrap().body;
        assert_eq!(first.read_all().await, Ok(vec![]));
        check_stream_state(&first, true, true);
        first.close();
        first.close();
        check_stream_state(&first, false, false);
        let second = p.connect(&s, 0).await;
        echo_without_disconnect(&second, b"read through remote FIN").await;
        check_stream_state(&second, true, true);
        second.close();
        second.close();
        check_stream_state(&second, false, false);
        // Flush both disconnects before closing the connection. Leave this
        // final handle alive for the session-level close without another reset.
        let last = round_trip(&s, get("/")).await.unwrap().body;
        assert_eq!(last.read_all().await, Ok(vec![]));
        s.close().await;
        check_stream_state(&last, false, false);
    })
    .await;
}

#[tokio::test]
async fn test_http3_cancel_and_go_away() {
    with_peer("trace-cancel", |p| async move {
        let short = Duration::from_millis(40);
        let s = p.dial().await;
        let st = open_request(&s, p.request("hang"), || {}).await.unwrap();
        assert!(st.is_open(), "request detached before receiving a response");
        assert_eq!(st.start_headers(), ERR_IO_PENDING, "premature response");
        assert_eq!(st.read_response(short).await.err(), Some(ERR_TIMED_OUT), "header deadline");
        st.close();
        assert!(!st.is_open(), "canceled request still has an open handle");
        assert_eq!(st.set_priority(Priority::Highest), OK, "changing priority on detached handle");
        assert_eq!(st.read_response(SECOND).await.err(), Some(ERR_ABORTED), "read after cancel");
        let st = open_request(&s, p.request("reset"), || {}).await.unwrap();
        // An IETF RESET_STREAM closes only the read side. Even without
        // response headers the client waits for the other half or cancellation.
        wait_for_read_reset(&st).await;
        check_stream_state(&st, true, true);
        assert_eq!(st.read_response(short).await.err(), Some(ERR_TIMED_OUT), "read-only reset before headers");
        let result = round_trip(&s, p.request("invalid-headers")).await;
        assert_eq!(result.err(), Some(ERR_QUIC_PROTOCOL_ERROR), "invalid response headers");
        assert!(s.can_open_stream(), "stream error closed the session: {:?}", s.conn.error());
        let st = p.connect(&s, 0).await;
        let result = round_trip(&s, p.request("goaway")).await;
        assert_eq!(result.err(), Some(ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED));
        assert!(!s.can_open_stream(), "session still open for new streams");
        assert!(s.is_connected(), "GOAWAY detached the session handle");
        let result = open_request(&s, p.request("connect"), || {}).await;
        assert_eq!(result.err(), Some(ERR_CONNECTION_CLOSED));
        check_stream_state(&st, true, true);
        echo_without_disconnect(&st, b"earlier stream survives GOAWAY").await;
    })
    .await;
}

#[tokio::test]
async fn test_http3_posted_headers_and_go_away() {
    for (name, status, err, closed) in [
        ("reject", 0, ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED, false),
        ("accept", 200, OK, false),
        ("hints", 103, OK, false),
        ("reject-close", 0, ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED, true),
        ("accept-close", 0, ERR_QUIC_PROTOCOL_ERROR, true),
    ] {
        with_peer("trace-posted", |p| async move {
            let s = p.dial().await;
            let st = open_request(&s, p.request("reply-before-goaway"), || {}).await.unwrap();
            assert_eq!(st.start_headers(), ERR_IO_PENDING, "expected a pending header read");
            assert_eq!(st.write(name.as_bytes()).await, OK);
            match st.read_response(5 * SECOND).await {
                Ok(response) => assert_eq!((header(&response, ":status"), err), (status.to_string(), OK), "{name}"),
                Err(rv) => assert_eq!((0, rv), (status, err), "{name}"),
            }
            if closed {
                let done = timeout(5 * SECOND, s.done.wait()).await;
                done.expect("connection remained open after duplicate SETTINGS");
                assert!(st.read_headers_callback.borrow().is_none(), "close did not drain posted header callback");
            }
            // Early Hints runs synchronously. GOAWAY must cancel the posted
            // final-header callback only for a stream at or above its bound.
            let deadline = Instant::now() + 5 * SECOND;
            while s.can_open_stream() && Instant::now() < deadline {
                sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(
                (s.h3.go_away_received.get(), st.initial_headers_arrived.get(), st.headers_delivered.get()),
                (true, true, status == 200),
                "{name}"
            );
            st.close();
        })
        .await;
    }
}

#[tokio::test]
async fn test_http3_go_away_before_release_stream() {
    with_peer("accept", |p| async move {
        let s = p.dial().await;
        let (first, last) = (s.create_handle(), s.create_handle());
        for h in [&first, &last] {
            let rv = h.request_stream(Box::new(|_| panic!("synchronous stream request invoked its callback")));
            assert_eq!(rv, OK);
        }
        // GOAWAY can reach a stream while its session handle still owns it.
        // Both streams already have their decoders and handles attached.
        let id = last.stream_request.borrow().as_ref().unwrap().stream.borrow().as_ref().unwrap().raw.id();
        s.h3.on_http3_go_away(id);
        let (accepted, rejected) = (first.release_stream(), last.release_stream());
        assert!(
            accepted.is_open() && !accepted.has_bytes_to_read() && !rejected.is_open(),
            "GOAWAY did not detach the rejected stream"
        );
        let rv = rejected.write_stream_data(IOBuffer::from_slice(b"data"), false, Box::new(|_| panic!()));
        let want = ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED;
        assert_eq!((rejected.handle_err.get(), rv), (want, want));
        assert_eq!(s.request_stream(|| {}).await.err(), Some(ERR_CONNECTION_CLOSED), "new stream after GOAWAY");
    })
    .await;
}

#[tokio::test]
async fn test_http3_static_stream_binding() {
    with_peer("exact-static-limit", |p| async move {
        let s = p.dial().await;
        s.h3.maybe_initialize_http3_unidirectional_streams(
            &|stream_type| panic!("reauthorized HTTP/3 stream {stream_type}"),
            None,
        );
        for i in 0..2 {
            echo(&p.connect(&s, i).await, b"survives duplicate binding attempt").await;
        }
    })
    .await;
}

#[tokio::test]
async fn test_http3_static_stream_limits() {
    for (mode, reason, code) in [
        ("short-static-limit", "new unidirectional limit 2 decreases the current limit: 3", 0xa),
        (
            "reject-static-limit",
            "Server rejected 0-RTT, aborting because new unidirectional initial stream limit 2 is less than current open streams: 3",
            0x1,
        ),
    ] {
        with_peer(mode, |p| async move {
            if mode == "reject-static-limit" {
                let s = p.dial().await;
                echo(&p.connect(&s, 0).await, b"obtain session ticket").await;
                s.close().await;
            }
            // Require confirmation even when the cached ticket can send
            // SETTINGS early. The peer's new limits must fail the handshake.
            let pool = TestPool::new(&p.runner);
            let app = p.unpooled_session(&pool, true);
            app.conn.start_reading();
            let result = timeout(4 * SECOND, app.crypto_connect_and_wait()).await.unwrap();
            let err = result.expect_err("accepted a peer with only two unidirectional streams");
            let ce = err.connection().expect("connection error");
            assert!(!ce.application && !ce.remote && ce.code == code && ce.reason == reason.as_bytes(), "{ce:?}");
            app.conn.close().await;
            pool.close().await;
        })
        .await;
    }
}

#[tokio::test]
async fn test_http3_handle_close_with_and_without_fin() {
    with_peer("accept", |p| async move {
        for (code, want) in
            [(qh::NO_ERROR, ERR_CONNECTION_CLOSED), (qh::HTTP_CLOSED_CRITICAL_STREAM, ERR_QUIC_PROTOCOL_ERROR)]
        {
            let s = p.dial().await;
            // A completed GET still has an attached handle. Keep a second
            // request open without either FIN on the very same connection.
            let completed = round_trip(&s, get("/")).await.unwrap().body;
            wait_for_stream(&completed, |_| completed.raw.has_clean_fin()).await;
            let pending = open_request(&s, p.request("hang"), || {}).await.unwrap();
            assert_eq!(pending.start_headers(), ERR_IO_PENDING, "unexpected CONNECT response");
            s.conn.close_with_quic_error(code.0, "end of test").await;
            s.done.wait().await;
            assert!(!s.is_connected(), "session handle still attached after connection close");
            assert!(!completed.is_open() && !pending.is_open(), "session closure did not detach both handles");
            let clean = if code == qh::NO_ERROR { OK } else { want };
            assert_eq!(completed.handle_io_complete(OK), clean, "completion after FIN");
            assert_eq!(pending.handle_io_complete(OK), ERR_QUIC_PROTOCOL_ERROR, "completion before FIN");
            assert_eq!(completed.handle_io_complete(ERR_FAILED), ERR_FAILED, "lost synchronous write error");
            assert_eq!(completed.handle_err.get(), want, "stream with both FINs");
            assert_eq!(pending.read_response(SECOND).await.err(), Some(ERR_QUIC_PROTOCOL_ERROR), "stream lacking FINs");
            assert_eq!(s.active.borrow().len(), 0, "active handles after shutdown");
        }
    })
    .await;
}

#[tokio::test]
async fn test_http3_datagram_connection_error() {
    with_peer("datagram", |p| async move {
        let s = p.dial().await;
        let st = p.connect(&s, 0).await;
        echo_without_disconnect(&st, b"CONNECT before DATAGRAM").await;
        let err = p.expect_connection_error(&s, "invalid-quarter-id", qh::HTTP_FRAME_ERROR, 0x106).await;
        let ce = err.connection().unwrap();
        assert!(
            ce.application && ce.reason == b"Received HTTP Datagram with invalid quarter stream ID 1073741824",
            "{ce:?}"
        );
        st.close();
    })
    .await;
}

#[tokio::test]
async fn test_http3_connection_errors() {
    with_peer("accept", |p| async move {
        for (op, code, wire) in [
            ("duplicate-settings", qh::HTTP_INVALID_FRAME_SEQUENCE_ON_CONTROL_STREAM, 0x105),
            ("stop-control", qh::HTTP_CLOSED_CRITICAL_STREAM, 0x104),
            ("fin-control", qh::INVALID_STREAM_ID, 0xa),
            ("second-control", qh::HTTP_DUPLICATE_UNIDIRECTIONAL_STREAM, 0x103),
            ("reset-encoder", qh::HTTP_CLOSED_CRITICAL_STREAM, 0x104),
            ("invalid-priority", qh::INVALID_PRIORITY_UPDATE, 0x101),
            ("bad-data", qh::HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM, 0x105),
        ] {
            let s = p.dial().await;
            p.expect_connection_error(&s, op, code, wire).await;
        }
    })
    .await;
}

#[tokio::test]
async fn test_http3_resets() {
    with_peer("trace-resets", |p| async move {
        let s = p.dial().await;
        let st = open_request(&s, p.request("blocked-reset"), || {}).await.unwrap();
        wait_for_stream(&st, qh::SpdyStream::blocked_on_decoding_headers).await;
        assert_eq!(st.start_headers(), ERR_IO_PENDING, "blocked headers completed early");
        assert_eq!(st.write(b"reset now").await, OK);
        wait_for_read_reset(&st).await;
        assert!(st.read_headers_callback.borrow().is_some(), "RESET_STREAM alone completed blocked headers");
        // Handle::ReadBody observes read_side_closed() while ReadInitialHeaders
        // is still pending.
        assert_eq!(st.read(1).await, Ok(vec![]), "new Fast Open read after reset");
        assert_eq!(st.write(b"stop now").await, OK);
        let result = st.read_response(2 * SECOND).await;
        assert_eq!(result.err(), Some(ERR_QUIC_PROTOCOL_ERROR), "reset on blocked headers");

        let stream = round_trip(&s, p.request("reset-after-response")).await.unwrap().body;
        assert_eq!(stream.write(b"reset response").await, OK);
        wait_for_read_reset(&stream).await;
        assert_eq!(stream.read(1).await, Ok(vec![]), "reset response");
        check_stream_state(&stream, true, true);
        assert_eq!(stream.write(b"request remains writable").await, OK);
        assert_eq!(stream.close_write(), OK);
        check_stream_state(&stream, false, false);
        stream.close();
        assert_eq!(stream.read(1).await, Err(ERR_ABORTED));

        let pending = round_trip(&s, p.request("reset-pending")).await.unwrap().body;
        let stop = async {
            wait_for_stream(&pending, |_| pending.read_body_callback.borrow().is_some()).await;
            assert_eq!(pending.write(b"reset now").await, OK);
            wait_for_read_reset(&pending).await;
            assert!(
                pending.read_body_callback.borrow().is_some(),
                "RESET_STREAM alone completed a pending body read"
            );
            assert_eq!(pending.write(b"stop now").await, OK);
        };
        let (result, ()) = tokio::join!(pending.read(1), stop);
        assert_eq!(result, Err(ERR_QUIC_PROTOCOL_ERROR), "STOP_SENDING did not release pending read");
        check_stream_state(&pending, false, false);
        assert_eq!(pending.write(b"late").await, ERR_QUIC_PROTOCOL_ERROR, "write to detached handle");
        pending.close();

        echo_without_disconnect(&p.connect(&s, 0).await, b"new stream after isolated errors").await;
    })
    .await;
}

#[derive(Default)]
struct WriteGate {
    paused: std::sync::atomic::AtomicBool,
    waiting: std::sync::Mutex<Option<Waker>>,
}

impl WriteGate {
    fn pause(&self) {
        self.paused.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    fn resume(&self) {
        self.paused.store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(waker) = self.waiting.lock().unwrap().take() {
            waker.wake();
        }
    }
}

struct GatedDatagram {
    io: Box<dyn HostDatagram>,
    gate: std::sync::Arc<WriteGate>,
}

impl HostDatagram for GatedDatagram {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        if self.gate.paused.load(std::sync::atomic::Ordering::SeqCst) {
            self.gate.waiting.lock().unwrap().replace(cx.waker().clone());
            return Poll::Pending;
        }
        self.io.poll_send(cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.io.poll_recv(cx, buf)
    }
}

#[tokio::test]
async fn test_http3_write_blocked_and_resumed() {
    with_peer("accept", |p| async move {
        let gate = std::sync::Arc::new(WriteGate::default());
        let wrapper = gate.clone();
        let s = p
            .dial_with(move |c| HostDatagramConn { io: Box::new(GatedDatagram { io: c.io, gate: wrapper.clone() }), ..c })
            .await;
        let st = p.connect(&s, 0).await;
        let mut payload = b"0123456789abcdef".repeat(32768);
        gate.pause();
        let send = async {
            assert_eq!(st.write(&payload).await, OK);
            assert_eq!(st.write(b"next frame").await, OK);
            assert_eq!(st.close_write(), OK);
        };
        let receive = async {
            wait_for_stream(&st, |_| st.write_callback.borrow().is_some()).await;
            gate.resume();
            st.read_all().await.unwrap()
        };
        let ((), got) = tokio::join!(send, receive);
        payload.extend(b"next frame");
        assert!(got == payload, "resumption corrupted DATA, got {} bytes", got.len());
        st.close();
    })
    .await;
}

#[tokio::test]
async fn test_http3_slow_read_does_not_block_session() {
    with_peer("accept", |p| async move {
        let s = p.dial().await;
        let slow = p.connect(&s, 0).await;
        let payload = b"slow response".repeat(32000);
        assert_eq!(slow.write(&payload).await, OK);
        assert_eq!(slow.close_write(), OK);
        wait_for_stream(&slow, qh::SpdyStream::has_bytes_to_read).await;
        check_stream_state(&slow, true, false);
        echo(&p.connect(&s, 1).await, b"independent response").await;
        assert!(slow.read_all().await.unwrap() == payload);
        slow.close();
    })
    .await;
}

#[tokio::test]
async fn test_http3_blocked_stream_requests() {
    for goaway in [false, true] {
        with_peer("limited", |p| async move {
            let s = p.dial().await;
            // Aborting the task drops the request, which cancels it.
            let enqueue = || async {
                let (queued, joined) = oneshot::channel();
                let (s, req) = (s.clone(), p.request("connect"));
                let task = tokio::task::spawn_local(async move {
                    open_request(&s, req, move || queued.send(()).unwrap()).await
                });
                joined.await.expect("early return");
                task
            };
            let first = enqueue().await;
            let middle = enqueue().await;
            let last = enqueue().await;
            middle.abort();
            assert!(middle.await.err().unwrap().is_cancelled());
            assert!(s.conn.num_pending_stream_requests() == 2 && s.can_open_stream());
            p.command(if goaway { "-" } else { "+" });
            if goaway {
                timeout(5 * SECOND, async {
                    while s.can_open_stream() {
                        sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("no GOAWAY");
                // No ID has been allocated, so neither request is rejected
                // by the GOAWAY stream-ID check.
                assert_eq!(s.conn.num_pending_stream_requests(), 2, "pending after GOAWAY");
                assert_eq!(s.request_stream(|| {}).await.err(), Some(ERR_CONNECTION_CLOSED));
                first.abort();
                assert!(first.await.err().unwrap().is_cancelled());
                s.close().await;
                let result = timeout(5 * SECOND, last).await.unwrap().unwrap();
                assert_eq!(result.err(), Some(ERR_CONNECTION_CLOSED), "connection close after GOAWAY");
            } else {
                for (i, task) in [first, last].into_iter().enumerate() {
                    let st = timeout(5 * SECOND, task).await.unwrap().unwrap().unwrap();
                    assert_eq!(st.id(), 4 * i as u64);
                    let response = read_response(st, 5 * SECOND).await.unwrap();
                    assert_eq!(response.status_code, 200);
                    echo(&response.body, b"opened from queue").await;
                }
            }
            assert_eq!(
                (s.conn.num_pending_stream_requests(), s.active.borrow().len(), s.can_open_stream()),
                (0, 0, !goaway)
            );
        })
        .await;
    }
}

/// One MAX_STREAMS frame grants two IDs. OnRequestCompleteSuccess for
/// the first must run before the next request is taken from the queue.
#[tokio::test]
async fn test_http3_cancel_next_request_on_grant() {
    with_peer("limited", |p| async move {
        let s = p.dial().await;
        let requests: Rc<Vec<_>> = Rc::new((0..3).map(|_| s.create_handle()).collect());
        let granted = Rc::new(RefCell::new(Vec::new()));
        for i in 0..3 {
            let (handles, ids) = (requests.clone(), granted.clone());
            let rv = requests[i].request_stream(Box::new(move |rv| {
                assert_eq!(rv, OK, "grant");
                assert_ne!(i, 1, "canceled request received a stream");
                if i == 0 {
                    handles[1].cancel_request();
                }
                ids.borrow_mut().push(handles[i].release_stream().raw.id());
            }));
            assert_eq!(rv, ERR_IO_PENDING, "expected to queue stream request {i}");
        }
        p.command("+");
        timeout(5 * SECOND, async {
            while granted.borrow().len() < 2 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("no grant");
        assert_eq!(*granted.borrow(), [0, 4]);
    })
    .await;
}

/// An immediately available stream runs DoRequestStreamComplete in DoLoop.
/// A queued request completes through OnRequestCompleteSuccess or Failure
/// without re-entering that state machine.
#[tokio::test]
async fn test_http3_stream_request_completion() {
    for action in ["grant", "close", "cancel"] {
        with_peer("limited", |p| async move {
            let s = p.dial().await;
            let h = s.create_handle();
            let (tx, rx) = oneshot::channel();
            let rv = h.request_stream(Box::new(move |rv| tx.send(rv).unwrap()));
            assert_eq!(rv, ERR_IO_PENDING);
            let request = h.stream_request.borrow().clone().unwrap();
            assert!(s.can_open_stream() && s.conn.num_pending_stream_requests() == 1);
            match action {
                "grant" => p.command("+"),
                "close" => s.close().await,
                _ => h.cancel_request(),
            }
            // Canceling drops the callback.
            let rv = timeout(5 * SECOND, rx).await.unwrap().unwrap_or(ERR_ABORTED);
            assert_eq!(s.conn.num_pending_stream_requests(), 0);
            assert_eq!(
                request.next_state.get(),
                StreamRequestState::RequestStreamComplete,
                "queued completion re-entered DoLoop"
            );
            if action != "grant" {
                assert_eq!(rv, if action == "cancel" { ERR_ABORTED } else { ERR_CONNECTION_CLOSED }, "{action}");
                assert!(request.stream.borrow().is_none());
                assert!(action != "cancel" || h.stream_request.borrow().is_none());
                return;
            }
            assert_eq!(rv, OK);
            let st = h.release_stream();
            assert!(
                st.raw.id() == 0 && request.callback.borrow().is_none() && h.stream_request.borrow().is_none(),
                "queued stream not transferred"
            );
            let (result, callback) = result_cell();
            assert_eq!((h.request_stream(callback), result.get()), (OK, None));
            {
                let request = h.stream_request.borrow();
                let request = request.as_ref().unwrap();
                assert!(
                    request.next_state.get() == StreamRequestState::None && request.callback.borrow().is_none(),
                    "immediate request used the pending callback"
                );
            }
            let next = h.release_stream();
            assert!(next.raw.id() == 4 && h.stream_request.borrow().is_none(), "immediate stream not transferred");
            QUICClientStream::close(&*next);
            QUICClientStream::close(&*st);
        })
        .await;
    }
}

#[tokio::test]
async fn test_http3_pending_control_fin() {
    // PendingStream processes FIN before the type is known. On promotion
    // the sequencer unblocks the buffered SETTINGS. Receiving a later FIN
    // on an already active stream is covered by test_http3_connection_errors.
    with_peer("pending-control-fin", |p| async move {
        let s = p.dial().await;
        echo(&p.connect(&s, 0).await, b"SETTINGS and FIN in the first STREAM frame").await;
        assert!(s.h3.settings_received.get(), "did not process SETTINGS on the promoted control stream");
        // The original stream still owns the control stream slot.
        let code = qh::HTTP_DUPLICATE_UNIDIRECTIONAL_STREAM;
        let err = p.expect_connection_error(&s, "second-control", code, 0x103).await;
        assert_eq!(err.connection().unwrap().reason, b"Control stream is received twice.");
    })
    .await;
}

#[tokio::test]
async fn test_http3_unrecognized_stream() {
    // The peer resets stream 3 before writing its type. This must leave
    // the connection usable even though the error is H3_CLOSED_CRITICAL_STREAM.
    with_peer("untyped", |p| async move {
        let s = p.dial().await;
        let r = timeout(4 * SECOND, round_trip(&s, p.request("unknown-unidirectional"))).await.unwrap().unwrap();
        assert_eq!(r.header("x-stop-sending"), qh::STREAM_CREATION_ERROR.to_string(), "STOP_SENDING error");
        r.body.close();
        echo(&p.connect(&s, 0).await, b"continued after unknown stream").await;
    })
    .await;
}
