// Rust translation of naiveproxy-go e610e492 internal/net/tools/naive/naive_proxy_test.go.
//
// The scripted proxy at the top also serves the other tests of the package.
// It replaces the HTTP/2 session pool and the host sockets, as in Go. The
// sequence, the test and the application share one thread and tokio's paused
// clock, so a test steps through the protocol with settle() where Go waits on
// channels. The cleanup timer of these proxies is stopped: a test sweeps by
// itself, except in test_idle_check_period.
//
// TestPreambleEmptyRead has no counterpart. A Rust read has a single result,
// so there is neither a read without progress nor an error next to data.
// The tests of crate::Client at the end are not in the Go file.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::rc::{Rc, Weak};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use super::naive_padding_test::SequenceReader;
use super::*;
use crate::internal::base::{SingleThreadTaskRunner, TimeDelta, TimeTicks};
use crate::internal::net::base::{
    self, AsyncStream, CompletionOnceCallback, HostConn, HostPortPair, IOBuffer, StreamSocket,
};
use crate::internal::net::{http, http2, socket, spdy, ssl};
use crate::internal::quiche::common::{Headers, HttpHeaderBlock};
use crate::internal::testutil::{headerblock, on_sequence, settle, SSLClientSocket};
use crate::internal::url;

/// Go: testutil.Request. A header block which reached the scripted proxy.
#[derive(Clone)]
pub(super) struct Request {
    pub(super) headers: Headers,
    pub(super) priority: spdy::Priority,
    pub(super) end_stream: bool,
}

impl Request {
    pub(super) fn get(&self, name: &str) -> String {
        String::from_utf8(headerblock::get(&self.headers, name.as_bytes())).unwrap()
    }

    pub(super) fn is_connect(&self) -> bool {
        self.get(":method") == "CONNECT"
    }

    /// The method and path of a request.
    fn line(&self) -> String {
        format!("{} {}", self.get(":method"), self.get(":path"))
    }
}

/// Go: scriptedRequest and scriptedStream. Both halves of one HTTP/2 stream:
/// the traits face the proxy socket and the methods script the server.
pub(super) struct ScriptedStream {
    weak_self: Weak<ScriptedStream>,
    session: Rc<ScriptedSession>,
    delegate: RefCell<Option<Weak<dyn spdy::StreamDelegate>>>,
    priority: Cell<spdy::Priority>,

    // The script. A new stream answers with 200 and an empty body.
    pub(super) response: RefCell<Headers>,
    pub(super) response_pending: Cell<bool>,
    pub(super) body: RefCell<VecDeque<u8>>,
    /// The result after the body. None keeps the response open.
    pub(super) end: Cell<Option<i32>>,
    pub(super) reusable: Cell<bool>,
    pub(super) buffered: Cell<bool>,
    pub(super) hold_writes: Cell<bool>,
    pub(super) hold_fin: Cell<bool>,
    pub(super) on_close: RefCell<Option<Box<dyn Fn()>>>,

    headers_received: Cell<bool>,
    pub(super) pending_read: RefCell<Option<(IOBuffer, CompletionOnceCallback)>>,
    /// The buffer size of every read.
    pub(super) reads: RefCell<Vec<usize>>,
    pub(super) written: RefCell<Vec<u8>>,
    pending_write: RefCell<Option<(usize, CompletionOnceCallback)>>,
    pending_fin: RefCell<Option<CompletionOnceCallback>>,
    pub(super) fins: Cell<i32>,
    pub(super) closes: Cell<i32>,
}

impl ScriptedStream {
    fn new(session: Rc<ScriptedSession>) -> Rc<ScriptedStream> {
        Rc::new_cyclic(|weak_self| ScriptedStream {
            weak_self: weak_self.clone(),
            session,
            delegate: RefCell::new(None),
            priority: Cell::new(spdy::DEFAULT_PRIORITY),
            response: RefCell::new(headerblock::headers(&[(":status", "200")])),
            response_pending: Cell::new(false),
            body: RefCell::default(),
            end: Cell::new(Some(0)),
            reusable: Cell::new(false),
            buffered: Cell::new(false),
            hold_writes: Cell::new(false),
            hold_fin: Cell::new(false),
            on_close: RefCell::new(None),
            headers_received: Cell::new(false),
            pending_read: RefCell::new(None),
            reads: RefCell::default(),
            written: RefCell::default(),
            pending_write: RefCell::new(None),
            pending_fin: RefCell::new(None),
            fins: Cell::new(0),
            closes: Cell::new(0),
        })
    }

    fn origin(&self) -> Rc<TestOrigin> {
        self.session.origin.upgrade().expect("the origin is gone")
    }

    pub(super) fn is_live(&self) -> bool {
        self.closes.get() == 0
    }

    pub(super) fn set_header(&self, name: &str, value: &str) {
        self.response
            .borrow_mut()
            .extend(headerblock::headers(&[(name, value)]));
    }

    pub(super) fn set_body(&self, body: impl AsRef<[u8]>) {
        self.body.replace(body.as_ref().iter().copied().collect());
    }

    fn stream_delegate(&self) -> Option<Rc<dyn spdy::StreamDelegate>> {
        let delegate = self.delegate.borrow().clone();
        delegate?.upgrade()
    }

    fn submit(&self) {
        let weak = self.weak_self.clone();
        self.origin().runner.post_task(Box::new(move || {
            if let Some(st) = weak.upgrade() {
                if let Some(delegate) = st.stream_delegate() {
                    delegate.on_headers_sent();
                }
                if !st.response_pending.get() {
                    st.send_response();
                }
            }
        }));
    }

    pub(super) fn send_response(&self) {
        let Some(delegate) = self.stream_delegate() else {
            return;
        };
        self.response_pending.set(false);
        self.headers_received.set(true);
        let headers = headerblock::new(&self.response.borrow());
        delegate.on_headers_received(&headers);
        self.complete_read();
    }

    fn read_now(&self, buf: &IOBuffer) -> i32 {
        if !self.headers_received.get() {
            return base::ERR_IO_PENDING;
        }
        let mut body = self.body.borrow_mut();
        if body.is_empty() {
            return self.end.get().unwrap_or(base::ERR_IO_PENDING);
        }
        let n = body.len().min(buf.len());
        let data: Vec<u8> = body.drain(..n).collect();
        buf.copy_from(&data) as i32
    }

    fn complete_read(&self) {
        let Some((buf, callback)) = self.pending_read.take() else {
            return;
        };
        match self.read_now(&buf) {
            base::ERR_IO_PENDING => drop(self.pending_read.replace(Some((buf, callback)))),
            rv => callback(rv),
        }
    }

    /// The server sends another block of the body.
    pub(super) fn feed(&self, data: impl AsRef<[u8]>) {
        self.body.borrow_mut().extend(data.as_ref());
        self.complete_read();
    }

    /// The server ends the body. Zero is END_STREAM.
    pub(super) fn finish(&self, rv: i32) {
        self.end.set(Some(rv));
        self.complete_read();
    }

    pub(super) fn has_pending_write(&self) -> bool {
        self.pending_write.borrow().is_some()
    }

    /// Completes a held write in full.
    pub(super) fn release_write(&self) {
        let (n, callback) = self.pending_write.take().expect("no pending write");
        callback(n as i32);
    }

    pub(super) fn fail_write(&self, rv: i32) {
        let (_, callback) = self.pending_write.take().expect("no pending write");
        callback(rv);
    }

    pub(super) fn release_fin(&self, rv: i32) {
        let callback = self.pending_fin.take().expect("no pending FIN");
        callback(rv);
    }
}

impl spdy::StreamRequest for ScriptedStream {
    fn start_request(&self, priority: spdy::Priority, _: CompletionOnceCallback) -> i32 {
        self.priority.set(priority);
        base::OK
    }
    fn cancel_request(&self) {}
    fn release_stream(&self) -> Option<Rc<dyn spdy::ClientStream>> {
        Some(self.weak_self.upgrade()?)
    }
}

impl spdy::ClientStream for ScriptedStream {
    fn set_delegate(&self, delegate: Option<Weak<dyn spdy::StreamDelegate>>) {
        self.delegate.replace(delegate);
    }
    fn fail_pending_read(&self, status: i32) {
        let pending = self.pending_read.take();
        if let Some((_, callback)) = pending {
            callback(status);
        }
    }
    fn set_priority(&self, priority: spdy::Priority) -> i32 {
        self.priority.set(priority);
        base::OK
    }
    /// Records the submission. The write completion and any response arrive
    /// on the next turn of the network sequence.
    fn send_request_headers(&self, headers: HttpHeaderBlock, end_stream: bool) -> i32 {
        let request = Request {
            headers: headerblock::consolidated(&headers),
            priority: self.priority.get(),
            end_stream,
        };
        let st = self.weak_self.upgrade().unwrap();
        let origin = self.origin();
        if origin.hold_headers.get() {
            origin.held.borrow_mut().push((request, st));
        } else {
            origin.record(request, st);
        }
        base::ERR_IO_PENDING
    }
    fn is_closed(&self) -> bool {
        !self.is_live() || !self.reusable.get()
    }
    fn is_open(&self) -> bool {
        !spdy::ClientStream::is_closed(self)
    }
    fn read_buffer_empty(&self) -> bool {
        !self.buffered.get()
    }
}

impl AsyncStream for ScriptedStream {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.reads.borrow_mut().push(buf.len());
        let rv = self.read_now(&buf);
        if rv == base::ERR_IO_PENDING {
            let old = self.pending_read.replace(Some((buf, callback)));
            assert!(old.is_none(), "second pending read");
        }
        rv
    }
    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if !self.is_live() {
            return base::ERR_SOCKET_NOT_CONNECTED;
        }
        buf.with(|b| self.written.borrow_mut().extend_from_slice(b));
        if !self.hold_writes.get() {
            return buf.len() as i32;
        }
        let old = self.pending_write.replace(Some((buf.len(), callback)));
        assert!(old.is_none(), "second pending write");
        base::ERR_IO_PENDING
    }
    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        assert!(!self.has_pending_write(), "early FIN");
        self.fins.set(self.fins.get() + 1);
        if !self.hold_fin.get() {
            return base::OK;
        }
        self.pending_fin.replace(Some(callback));
        base::ERR_IO_PENDING
    }
}

impl StreamSocket for ScriptedStream {
    fn close(&self) {
        self.closes.set(self.closes.get() + 1);
        if self.closes.get() != 1 {
            return;
        }
        let pending = (
            self.delegate.take(),
            self.pending_read.take(),
            self.pending_write.take(),
            self.pending_fin.take(),
        );
        drop(pending);
        self.session.active.set(self.session.active.get() - 1);
        if self.session.active.get() == 0 && self.session.going_away.get() {
            self.session.close();
        }
        if let Some(on_close) = &*self.on_close.borrow() {
            on_close();
        }
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(SocketAddr::from(([192, 0, 2, 1], 8443)))
    }
}

pub(super) struct ScriptedSession {
    weak_self: Weak<ScriptedSession>,
    key: http2::SessionKey,
    origin: Weak<TestOrigin>,
    active: Cell<i32>,
    pub(super) going_away: Cell<bool>,
    pub(super) closed: Cell<bool>,
}

impl ScriptedSession {
    fn close(&self) {
        self.going_away.set(true);
        self.closed.set(true);
    }

    pub(super) fn can_open_stream(&self) -> bool {
        !self.going_away.get()
    }
}

impl spdy::Session for ScriptedSession {
    fn new_stream_request(&self) -> Rc<dyn spdy::StreamRequest> {
        self.active.set(self.active.get() + 1);
        ScriptedStream::new(self.weak_self.upgrade().unwrap())
    }
}

/// The transport of an HTTP proxy. It accepts the CONNECT and all data.
#[derive(Clone)]
pub(super) struct CaptureIo(pub(super) Arc<Mutex<CaptureState>>);

pub(super) struct CaptureState {
    pub(super) input: VecDeque<u8>,
    pub(super) output: Vec<u8>,
}

impl CaptureIo {
    pub(super) fn new(reply: &[u8]) -> CaptureIo {
        CaptureIo(Arc::new(Mutex::new(CaptureState {
            input: reply.iter().copied().collect(),
            output: Vec::new(),
        })))
    }
}

impl AsyncRead for CaptureIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let input = &mut self.0.lock().unwrap().input;
        if input.is_empty() {
            return Poll::Pending;
        }
        let n = input.len().min(buf.remaining());
        let data: Vec<u8> = input.drain(..n).collect();
        buf.put_slice(&data);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for CaptureIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.lock().unwrap().output.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct UnexpectedTls;

impl ssl::HostTls for UnexpectedTls {
    fn connect(&self, _: HostConn, _: &HostPortPair, _: &ssl::SocketConfig) -> ssl::HostTlsFuture {
        panic!("unexpected TLS handshake");
    }
}

type Respond = Box<dyn Fn(&Request, &Rc<ScriptedStream>)>;
type FailTls = Box<dyn Fn(&base::NetworkAnonymizationKey) -> i32>;

/// Keeps the scripted proxy and its stream lifetime entirely in the test
/// peer. Real session insertion, drain and reuse use wire tests in http2.
pub(super) struct TestOrigin {
    weak_self: Weak<TestOrigin>,
    pub(super) runner: Rc<SingleThreadTaskRunner>,
    pub(super) sessions: RefCell<Vec<Rc<ScriptedSession>>>,
    pub(super) requests: RefCell<Vec<Request>>,
    /// The streams of `requests`.
    pub(super) streams: RefCell<Vec<Rc<ScriptedStream>>>,
    respond: RefCell<Respond>,
    /// Go: beforeHeaders. Submissions wait in `held`.
    hold_headers: Cell<bool>,
    held: RefCell<Vec<(Request, Rc<ScriptedStream>)>>,
    pub(super) fail_tls: RefCell<Option<FailTls>>,
    /// The transports of an HTTP proxy and what they answer.
    pub(super) tcp_reply: RefCell<Vec<u8>>,
    pub(super) tcp: RefCell<Vec<CaptureIo>>,
    proxies: RefCell<Vec<Rc<Proxy>>>,
}

impl TestOrigin {
    fn new(runner: &Rc<SingleThreadTaskRunner>) -> Rc<TestOrigin> {
        Rc::new_cyclic(|weak_self| TestOrigin {
            weak_self: weak_self.clone(),
            runner: runner.clone(),
            sessions: RefCell::default(),
            requests: RefCell::default(),
            streams: RefCell::default(),
            respond: RefCell::new(Box::new(|_, _| {})),
            hold_headers: Cell::new(false),
            held: RefCell::default(),
            fail_tls: RefCell::new(None),
            tcp_reply: RefCell::new(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()),
            tcp: RefCell::default(),
            proxies: RefCell::default(),
        })
    }

    pub(super) fn set_respond(&self, respond: impl Fn(&Request, &Rc<ScriptedStream>) + 'static) {
        *self.respond.borrow_mut() = Box::new(respond);
    }

    fn record(&self, request: Request, st: Rc<ScriptedStream>) {
        if request.is_connect() {
            st.end.set(None);
        }
        self.respond.borrow()(&request, &st);
        self.requests.borrow_mut().push(request);
        self.streams.borrow_mut().push(st.clone());
        st.submit();
    }

    fn release_headers(&self) {
        self.hold_headers.set(false);
        for (request, st) in self.held.take() {
            self.record(request, st);
        }
    }

    pub(super) fn session(&self, index: usize) -> Rc<ScriptedSession> {
        self.sessions.borrow()[index].clone()
    }

    pub(super) fn session_count(&self) -> usize {
        self.sessions.borrow().len()
    }

    pub(super) fn stream(&self, index: usize) -> Rc<ScriptedStream> {
        self.streams.borrow()[index].clone()
    }

    pub(super) fn last_stream(&self) -> Rc<ScriptedStream> {
        self.streams.borrow().last().expect("no request").clone()
    }

    pub(super) fn log(&self) -> Vec<String> {
        self.requests.borrow().iter().map(Request::line).collect()
    }

    /// A request context of the client which reaches this origin.
    pub(super) fn context(
        self: &Rc<Self>,
        config: &Config,
        limits: socket::PoolLimits,
    ) -> UrlRequestContext {
        let mut context =
            build_url_request_context(config, limits, network_context(&self.runner, self.clone()));
        let session = Rc::get_mut(&mut context.session).expect("the session is not shared yet");
        session.spdy_session_pool = self.clone();
        context
    }

    pub(super) fn proxy_with(
        self: &Rc<Self>,
        options: Options,
        limits: socket::PoolLimits,
    ) -> Rc<Proxy> {
        let config = must_parse_options(&options);
        let context = self.context(&config, limits);
        self.start(&config, context)
    }

    pub(super) fn start(&self, config: &Config, context: UrlRequestContext) -> Rc<Proxy> {
        let p = Proxy::new(config, context);
        p.cleanup_timer.stop();
        self.proxies.borrow_mut().push(p.clone());
        p
    }

    pub(super) fn proxy(self: &Rc<Self>, concurrency: i32) -> Rc<Proxy> {
        self.proxy_with(https_options(concurrency), normal_socket_pool_limits())
    }

    /// Drops a proxy which was never closed, and all that it did.
    pub(super) fn discard(&self, p: Rc<Proxy>) {
        let weak = Rc::downgrade(&p);
        drop(p);
        self.proxies
            .borrow_mut()
            .retain(|p| !Weak::ptr_eq(&Rc::downgrade(p), &weak));
        assert_eq!(weak.strong_count(), 0, "a reference cycle holds the proxy");
        self.requests.take();
        self.streams.take();
        self.sessions.take();
        self.tcp.take();
    }

    /// Limits the pool to `n` sockets.
    fn limited_proxy(self: &Rc<Self>, n: i64) -> Rc<Proxy> {
        let limits = socket::PoolLimits {
            max_sockets_per_proxy_chain: n,
            ..normal_socket_pool_limits()
        };
        self.proxy_with(https_options(1), limits)
    }
}

impl http::ClientSocketFactory for TestOrigin {
    fn connect_tcp(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<SingleThreadTaskRunner>,
        done: http::TcpConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        let conn = CaptureIo::new(&self.tcp_reply.borrow());
        self.tcp.borrow_mut().push(conn.clone());
        done(Some(HostConn::new(conn)), base::OK);
        None
    }
    fn connect_ssl(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<ssl::ClientContext>,
        params: socket::SSLSocketParams,
        done: http::SslConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        let rv = self
            .fail_tls
            .borrow()
            .as_ref()
            .map_or(base::OK, |fail| fail(&params.network_anonymization_key));
        if rv != base::OK {
            done(None, rv);
            return None;
        }
        let conn = HostConn::new(CaptureIo::new(b""));
        done(
            Some(SSLClientSocket::new(conn, None, &self.runner)),
            base::OK,
        );
        None
    }
}

impl http::SpdySessionPool for TestOrigin {
    fn find_available_session(&self, key: &http2::SessionKey) -> Option<Rc<dyn spdy::Session>> {
        let sessions = self.sessions.borrow();
        let session = sessions
            .iter()
            .find(|s| s.key == *key && s.can_open_stream())?;
        Some(session.clone())
    }
    fn create_available_session_from_socket(
        &self,
        key: &http2::SessionKey,
        _: Rc<dyn ssl::ClientSocket>,
    ) -> Result<Rc<dyn spdy::Session>, i32> {
        let session = Rc::new_cyclic(|weak_self| ScriptedSession {
            weak_self: weak_self.clone(),
            key: key.clone(),
            origin: self.weak_self.clone(),
            active: Cell::new(0),
            going_away: Cell::new(false),
            closed: Cell::new(false),
        });
        self.sessions.borrow_mut().push(session.clone());
        Ok(session)
    }
    fn close_current_idle_sessions(&self) {
        for s in self
            .sessions
            .borrow()
            .iter()
            .filter(|s| s.active.get() == 0)
        {
            s.close();
        }
    }
    fn close_all_sessions(&self) {
        for s in self.sessions.borrow().iter() {
            s.close();
        }
    }
}

pub(super) fn network_context(
    runner: &Rc<SingleThreadTaskRunner>,
    client_socket_factory: Rc<dyn http::ClientSocketFactory>,
) -> http::NetworkSessionContext {
    http::NetworkSessionContext {
        runner: runner.clone(),
        client_socket_factory,
        proxy_delegate: None,
        chain: base::direct_proxy_chain(),
        host_tls: Some(Rc::new(UnexpectedTls)),
    }
}

pub(super) fn https_options(concurrency: i32) -> Options {
    Options {
        proxy: "https://demo:pass@proxy.test:8443".to_string(),
        extra_headers: b"X-Extra: test".to_vec(),
        insecure_concurrency: concurrency,
        ..Default::default()
    }
}

pub(super) fn must_parse_options(o: &Options) -> Config {
    let mut config = Config::new();
    config.parse(o).unwrap();
    config
}

/// Runs a test against a scripted origin. Then it closes the proxies and
/// checks that nothing keeps them or their sessions alive.
pub(super) async fn with_origin<F, Fut>(f: F)
where
    F: FnOnce(Rc<TestOrigin>) -> Fut,
    Fut: Future<Output = ()>,
{
    let owned: Rc<RefCell<Vec<(Weak<Proxy>, Weak<http::NetworkSession>)>>> = Rc::default();
    let o = owned.clone();
    on_sequence(|runner| async move {
        // All tests share the origin of TimeTicks. Move this test's clock past
        // it, and past the idle timeout of a connection without any write.
        TimeTicks::now();
        advance(TimeDelta::from_seconds(30 * 24 * 3600)).await;
        let origin = TestOrigin::new(&runner);
        f(origin.clone()).await;
        for p in origin.proxies.take() {
            p.close();
            o.borrow_mut()
                .push((Rc::downgrade(&p), Rc::downgrade(&p.context.session)));
        }
        settle().await;
    })
    .await;
    for (p, session) in owned.take() {
        assert_eq!(p.strong_count(), 0, "a reference cycle holds the proxy");
        assert_eq!(
            session.strong_count(),
            0,
            "a reference cycle holds the session"
        );
    }
}

pub(super) async fn advance(d: TimeDelta) {
    tokio::time::advance(d.to_std()).await;
}

pub(super) const MICROSECOND: TimeDelta = TimeDelta::from_microseconds(1);

pub(super) fn target() -> url::SchemeHostPort {
    request_endpoint(&HostPortPair {
        host: "target.invalid".to_string(),
        port: 443,
    })
    .unwrap()
}

/// A dial of the application. Dropping it gives up, like the future of
/// crate::Client::dial.
pub(super) struct TestDial {
    result: Rc<RefCell<Option<Result<TunnelStream, i32>>>>,
    waiting: Option<oneshot::Sender<()>>,
}

impl TestDial {
    pub(super) fn start_to(p: &Proxy, endpoint: url::SchemeHostPort) -> TestDial {
        let result = Rc::new(RefCell::new(None));
        let r = result.clone();
        let (waiting, canceled) = oneshot::channel::<()>();
        p.dial(
            endpoint,
            async move {
                let _ = canceled.await;
            },
            Box::new(move |rv| {
                let old = r.borrow_mut().replace(rv);
                assert!(old.is_none(), "second result of a dial");
            }),
        );
        TestDial {
            result,
            waiting: Some(waiting),
        }
    }

    pub(super) fn start(p: &Proxy) -> TestDial {
        TestDial::start_to(p, target())
    }

    pub(super) fn cancel(&mut self) {
        self.waiting.take();
    }

    pub(super) fn is_pending(&self) -> bool {
        self.result.borrow().is_none()
    }

    pub(super) fn take(&self) -> Result<TunnelStream, i32> {
        self.result.take().expect("the dial is pending")
    }

    pub(super) fn error(&self) -> i32 {
        self.take().expect_err("the dial succeeded")
    }
}

/// A shorter settle() for the reference tests, which run many steps.
pub(super) async fn settle_until(done: impl Fn() -> bool) {
    for _ in 0..20 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    assert!(done(), "no progress");
}

pub(super) async fn dial(p: &Proxy) -> TunnelStream {
    let d = TestDial::start(p);
    settle().await;
    d.take().unwrap()
}

pub(super) fn poll_once<F: Future>(f: F) -> Option<F::Output> {
    match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// The number of bytes accepted now, or a net error.
pub(super) fn write_now(c: &mut TunnelStream, data: &[u8]) -> Result<usize, i32> {
    let rv = poll_once(c.write(data)).expect("the write is pending");
    rv.map_err(|err| base::map_system_error(&err))
}

/// None is a pending read.
pub(super) fn read_now(c: &mut TunnelStream, len: usize) -> Option<Result<Vec<u8>, i32>> {
    let mut buf = vec![0; len];
    let rv = poll_once(c.read(&mut buf))?;
    Some(
        rv.map_err(|err| base::map_system_error(&err))
            .map(|n| buf[..n].to_vec()),
    )
}

impl Proxy {
    pub(super) fn connection(&self, id: u32) -> Rc<Connection> {
        self.connection_by_id.borrow()[&id].clone()
    }

    pub(super) fn has_connection(&self, id: u32) -> bool {
        self.connection_by_id.borrow().contains_key(&id)
    }

    /// Go: (*Proxy).sweep with the current time.
    pub(super) fn sweep(&self) {
        self.clean_up_idle_connections(TimeTicks::now());
    }

    fn getter(&self, index: u32) -> Rc<PreambleGetter> {
        self.tunnels.borrow()[&index]
            .url_getter
            .clone()
            .expect("no preamble")
    }

    fn nak(&self, index: u32) -> base::NetworkAnonymizationKey {
        self.tunnels.borrow()[&index].nak.clone()
    }
}

/// Lets a write reach the peer before the clock moves on. It may return
/// while those bytes are still queued.
async fn write_and_wait(st: &ScriptedStream, c: &mut TunnelStream, payload: &[u8]) {
    let before = st.written.borrow().len();
    assert_eq!(write_now(c, payload), Ok(payload.len()));
    settle().await;
    assert_eq!(
        st.written.borrow()[before..],
        *payload,
        "the server did not receive the data"
    );
}

fn is_expired(c: &mut TunnelStream) -> bool {
    match write_now(c, b"expired") {
        Ok(_) => false,
        Err(err) => {
            assert_eq!(err, base::ERR_TIMED_OUT);
            true
        }
    }
}

/// Holds every connection back.
#[derive(Default)]
struct BlockedOrigin {
    started: Cell<usize>,
    released: Rc<Cell<usize>>,
    pending: RefCell<Vec<http::TcpConnectCallback>>,
}

struct OnDrop<F: FnMut()>(F);

impl<F: FnMut()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

impl http::ClientSocketFactory for BlockedOrigin {
    fn connect_tcp(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<SingleThreadTaskRunner>,
        done: http::TcpConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        self.started.set(self.started.get() + 1);
        self.pending.borrow_mut().push(done);
        let released = self.released.clone();
        Some(Rc::new(OnDrop(move || released.set(released.get() + 1))))
    }
    fn connect_ssl(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<ssl::ClientContext>,
        _: socket::SSLSocketParams,
        _: http::SslConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        panic!("TLS connection to an HTTP proxy");
    }
}

impl TestOrigin {
    fn blocked_proxy(self: &Rc<Self>, concurrency: i32) -> (Rc<Proxy>, Rc<BlockedOrigin>) {
        let config = must_parse_options(&Options {
            proxy: "http://proxy.test:8080".to_string(),
            insecure_concurrency: concurrency,
            ..Default::default()
        });
        let blocked = Rc::<BlockedOrigin>::default();
        let context = network_context(&self.runner, blocked.clone());
        let context = build_url_request_context(&config, normal_socket_pool_limits(), context);
        (self.start(&config, context), blocked)
    }
}

#[tokio::test(start_paused = true)]
async fn test_accept_submits_before_next_dial() {
    with_origin(|o| async move {
        let (p, blocked) = o.blocked_proxy(2);
        let mut dials = Vec::new();
        for i in 0..2 {
            dials.push(TestDial::start(&p));
            settle().await;
            assert_eq!(
                blocked.started.get(),
                i + 1,
                "dial {i} waits for the previous connect"
            );
            assert!(dials.iter().all(TestDial::is_pending));
            assert_eq!(p.connection_by_id.borrow().len(), i + 1);
            assert!(
                p.has_connection(i as u32),
                "dial {i} submitted out of order"
            );
        }
        assert!(p.nak(0) != p.nak(1), "reused the predecessor's key");
        // Go cancels the context of both dials.
        for (i, d) in dials.iter_mut().enumerate() {
            d.cancel();
            settle().await;
            assert_eq!(d.error(), base::ERR_ABORTED, "canceled dial");
            assert_eq!(blocked.released.get(), i + 1, "the host still connects");
            assert!(!p.has_connection(i as u32));
        }
        // A completion which the host had already produced has no effect.
        for done in blocked.pending.take() {
            done(Some(HostConn::new(CaptureIo::new(b""))), base::OK);
        }
        settle().await;
        assert!(p.connection_by_id.borrow().is_empty());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_resources() {
    with_origin(|o| async move {
        // A link split across two reads, duplicate paths, a non-default origin,
        // and images. Secondary requests never answer; CONNECT must still start.
        const PREFIX: &str = "<link href='/base.css'><script src='asset.js?x=1'></script>";
        let html = format!(
            "{PREFIX}{}<img src='dir/../i.png'><link href='/base.css#frag'><img src='https://other.test:8443/b.jpg'><img src='//proxy.test/a.png'><img src='bad.txt'>",
            " ".repeat(MAX_BUFFER_SIZE - PREFIX.len() - 7)
        );
        o.set_respond(move |r, st| match r.get(":path").as_str() {
            "/" => {
                st.response.replace(headerblock::headers(&[(":status", "404")]));
                st.set_body(&html);
            }
            "" => {}
            _ => st.response_pending.set(true),
        });
        let p = o.proxy(1);
        let _c = dial(&p).await;
        assert_eq!(o.log(), ["GET /", "GET /base.css", "GET /asset.js?x=1", "HEAD /i.png", "CONNECT "]);
        let entries = o.requests.borrow().clone();
        let (connect, preamble) = entries.split_last().unwrap();
        for (i, r) in preamble.iter().enumerate() {
            assert!(r.end_stream);
            assert_eq!(r.get(":authority"), "proxy.test:8443");
            assert_eq!(r.get("proxy-authorization") + &r.get("x-extra") + &r.get("padding"), "");
            assert_eq!(r.get("referer"), if i == 0 { "" } else { "https://proxy.test:8443/" });
        }
        assert!(!connect.end_stream);
        assert_eq!(connect.get(":authority"), "target.invalid:443");
        assert_eq!(connect.get("proxy-authorization"), "Basic ZGVtbzpwYXNz");
        assert_eq!(connect.get("x-extra"), "test");
        assert!((16..=32).contains(&connect.get("padding").len()));
        assert_eq!(connect.get("padding-type-request"), "1, 0");
        assert_eq!(
            [preamble[0].priority, preamble[1].priority, preamble[2].priority],
            [spdy::Priority::Highest, spdy::Priority::Highest, spdy::Priority::Lowest]
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_index_and_endpoint_port() {
    with_origin(|o| async move {
        let p = o.proxy(1);
        o.set_respond(|_, st| {
            if st.origin().requests.borrow().is_empty() {
                st.end.set(None);
            }
        });
        let g = new_test_getter(&p);
        g.start(None, 0);
        settle().await;

        // DoReadComplete appends by size_t index. Only the artificial
        // SchemeHostPort passed to the multiplexed socket uses uint16_t.
        const WRAP: usize = 1 << 16;
        let empty = new_test_getter(&p).requests.borrow()[0].clone();
        g.requests.borrow_mut().resize(WRAP - 1, empty);
        o.stream(0)
            .feed("<img src='/last.png'><link href='/next.css'>");
        settle().await;
        assert_eq!(g.requests.borrow().len(), WRAP + 1);
        assert_eq!(g.requests.borrow()[WRAP].path, "/next.css");
        let paths: Vec<_> = o.requests.borrow().iter().map(|r| r.get(":path")).collect();
        assert_eq!(paths, ["/", "/last.png", "/"]);
        g.reset(true);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_final_read() {
    with_origin(|o| async move {
        for terminal in [base::OK, base::ERR_CONNECTION_RESET] {
            o.requests.take();
            o.set_respond(move |r, st| {
                if r.get(":path") == "/" {
                    st.set_body("<script src='last.js'>");
                    st.end.set(Some(terminal));
                }
            });
            let g = new_test_getter(&o.proxy(1));
            let result = Rc::new(Cell::new(None));
            let r = result.clone();
            assert_eq!(
                g.start(Some(Box::new(move |rv| r.set(Some(rv)))), 0),
                base::ERR_IO_PENDING
            );
            settle().await;
            assert_eq!(result.get(), Some(terminal));
            assert_eq!(
                o.log(),
                ["GET /", "GET /last.js"],
                "lost final preamble data"
            );
            g.reset(true);
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_encodings() {
    const DEFLATE: &[u8] = include_bytes!("../../filter/testdata/deflate.bin");
    const BROTLI: &[u8] = include_bytes!("../../filter/testdata/brotli.bin");
    const ZSTD: &[u8] = include_bytes!("../../filter/testdata/zstd.bin");
    for (fixture, index, encoding) in [
        (DEFLATE, 0, "gzip"),
        (DEFLATE, 1, "deflate"),
        (DEFLATE, 2, "deflate"),
        (BROTLI, 0, "br"),
        (BROTLI, 1, "gzip, br"),
        (ZSTD, 0, "zstd"),
    ] {
        let mut fixture = fixture;
        let mut body = Vec::new();
        for _ in 0..=index {
            let (len, rest) = fixture.split_at(4);
            let (data, rest) = rest.split_at(u32::from_le_bytes(len.try_into().unwrap()) as usize);
            (body, fixture) = (data.to_vec(), rest);
        }
        with_origin(|o| async move {
            o.set_respond(move |r, st| {
                if r.get(":path") == "/" {
                    st.set_header("content-encoding", encoding);
                    st.set_body(&body);
                }
            });
            let _c = dial(&o.proxy(1)).await;
            assert_eq!(
                o.log(),
                ["GET /", "GET /site.css", "GET /scripts/site.js", "CONNECT "],
                "{encoding}"
            );
        })
        .await;
    }
}

#[test]
fn test_naive_config_defaults() {
    for (android, idle, tunnel) in [(false, 600, 1800), (true, 300, 600)] {
        for (idle_timeout, tunnel_timeout) in [(0, 0), (1, 0), (0, 2), (3, 4)] {
            let mut parsed = default_config(android);
            parsed
                .parse(&Options {
                    idle_timeout,
                    tunnel_timeout,
                    proxy: "http://target.invalid:443".to_string(),
                    ..Default::default()
                })
                .unwrap();
            let or = |v, default| if v == 0 { default } else { v };
            assert_eq!(
                (parsed.idle_timeout, parsed.tunnel_timeout),
                (or(idle_timeout, idle), or(tunnel_timeout, tunnel)),
                "android={android}"
            );
        }
    }
}

// Go only checks the constant. The beat decides when an idle tunnel ends.
#[tokio::test(start_paused = true)]
async fn test_idle_check_period() {
    with_origin(|o| async move {
        let config = must_parse_options(&Options {
            idle_timeout: 90,
            ..https_options(1)
        });
        let p = Proxy::new(&config, o.context(&config, normal_socket_pool_limits()));
        o.proxies.borrow_mut().push(p.clone());
        assert_eq!(
            p.cleanup_timer.get_current_delay(),
            TimeDelta::from_minutes(1)
        );
        let mut c = dial(&p).await;
        let st = o.last_stream();
        write_and_wait(&st, &mut c, b"x").await;
        advance(TimeDelta::from_seconds(60)).await;
        settle().await;
        assert!(st.is_live());
        // Idle for longer than the limit, but between two checks.
        advance(TimeDelta::from_seconds(59)).await;
        settle().await;
        assert!(st.is_live() && o.session(0).can_open_stream());
        advance(TimeDelta::from_seconds(1)).await;
        settle().await;
        assert!(!st.is_live() && is_expired(&mut c));
        assert!(
            !o.session(0).can_open_stream(),
            "the check keeps an idle session"
        );
        assert!(p.cleanup_timer.is_running());
        p.close();
        assert!(!p.cleanup_timer.is_running());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_custom_idle_and_tunnel_timeout() {
    with_origin(|o| async move {
        let p = o.proxy_with(
            Options {
                proxy: "https://proxy.test:443".to_string(),
                idle_timeout: 7,
                tunnel_timeout: 3,
                ..Default::default()
            },
            normal_socket_pool_limits(),
        );
        let mut a = dial(&p).await;
        let a_stream = o.last_stream();
        advance(TimeDelta::from_seconds(3)).await;
        let mut b = dial(&p).await;
        assert_eq!(o.session_count(), 1, "rotation on equality");
        write_and_wait(&a_stream, &mut a, b"x").await;
        advance(TimeDelta::from_milliseconds(700)).await;
        p.sweep(); // expired even before the next dial
        assert!(is_expired(&mut b), "unused stream still live");
        assert!(
            o.session(0).can_open_stream(),
            "closed on exactly a tenth of the idle interval"
        );
        let mut c = dial(&p).await;
        let c_stream = o.last_stream();
        assert_eq!(o.session_count(), 2, "no rotation");
        write_and_wait(&c_stream, &mut c, b"c").await;
        p.sweep();
        assert!(
            o.session(0).can_open_stream(),
            "closed during the same microsecond as the idle deadline"
        );
        advance(MICROSECOND).await;
        p.sweep();
        assert!(
            is_expired(&mut a) && !o.session(0).can_open_stream(),
            "retired stream retained"
        );
        write_and_wait(&c_stream, &mut c, b"active").await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_tunnel_rotation_and_idle() {
    with_origin(|o| async move {
        let p = o.proxy(1);
        let config = must_parse_options(&https_options(1));
        let idle_timeout = TimeDelta::from_seconds(i64::from(config.idle_timeout));
        let tunnel_timeout = TimeDelta::from_seconds(i64::from(config.tunnel_timeout));
        let mut a = dial(&p).await;
        let a_stream = o.last_stream();
        let (key, getter) = (p.nak(0), p.getter(0));
        advance(tunnel_timeout).await;
        let mut b = dial(&p).await;
        assert_eq!(o.session_count(), 1, "rotated on equality");
        advance(MICROSECOND).await;
        let mut c = dial(&p).await;
        let c_stream = o.last_stream();
        write_and_wait(&c_stream, &mut c, b"c").await;
        assert_eq!(o.session_count(), 2, "failed to rotate");
        assert_eq!(p.tunnels.borrow().len(), 1);
        assert!(p.nak(0) != key && !Rc::ptr_eq(&p.getter(0), &getter) && getter.canceled.get());
        assert!(
            *p.connection(0).network_anonymization_key() == key
                && *p.connection(1).network_anonymization_key() == key
                && *p.connection(2).network_anonymization_key() == p.nak(0),
            "rotation must replace the slot key without changing existing connections"
        );
        write_and_wait(&a_stream, &mut a, b"a").await;
        p.sweep();
        write_and_wait(&a_stream, &mut a, b"a").await;
        advance(idle_timeout / 10).await;
        p.sweep();
        assert!(is_expired(&mut b), "inactive old connection not expired");
        write_and_wait(&a_stream, &mut a, b"a").await;
        assert!(
            o.session(0).can_open_stream(),
            "rotation closed active transport"
        );
        advance(idle_timeout / 10 + MICROSECOND).await;
        p.sweep();
        assert!(is_expired(&mut a));
        assert!(
            !o.session(0).can_open_stream(),
            "old transport retained after last stream"
        );
        write_and_wait(&c_stream, &mut c, b"c").await;
        advance(idle_timeout).await;
        p.sweep();
        write_and_wait(&c_stream, &mut c, b"c").await;
        advance(idle_timeout + MICROSECOND).await;
        p.sweep();
        assert!(is_expired(&mut c), "failed to clean up");
        assert!(p.connection_by_id.borrow().is_empty());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_go_away_and_partitioning() {
    with_origin(|o| async move {
        let p = o.proxy(2);
        let mut a = dial(&p).await;
        let _b = dial(&p).await;
        assert_eq!(o.session_count(), 2, "keys not partitioned");
        let first = o.session(0);
        first.going_away.set(true);
        let _c = dial(&p).await;
        assert_eq!(o.session_count(), 3, "GOAWAY session reused");
        assert_eq!(write_now(&mut a, b"a"), Ok(1));
        settle().await;
        assert!(!first.closed.get(), "existing stream interrupted");
        drop(a);
        settle().await;
        assert!(first.closed.get(), "old session retained");
    })
    .await;
}

// Not in the Go file: which partition a dial uses and when it sends a
// preamble.
#[tokio::test(start_paused = true)]
async fn test_partitions_are_used_in_turn() {
    with_origin(|o| async move {
        // The root document remains usable, so another StartOne does nothing.
        o.set_respond(|r, st| st.reusable.set(!r.is_connect()));
        let p = o.proxy(3);
        let mut tunnels = Vec::new();
        for i in 0..7u32 {
            o.requests.take();
            tunnels.push(dial(&p).await);
            assert!(*p.connection(i).network_anonymization_key() == p.nak(i % 3));
            assert_eq!(o.session_count(), (i as usize + 1).min(3));
            let want: &[&str] = if i < 3 {
                &["GET /", "CONNECT "]
            } else {
                &["CONNECT "]
            };
            assert_eq!(o.log(), want, "dial {i}");
        }
        assert!(p.nak(0) != p.nak(1) && p.nak(1) != p.nak(2) && p.nak(0) != p.nak(2));

        // Each expired partition fetches the document again on its next use.
        advance(TimeDelta::from_seconds(1801)).await;
        for _ in 0..2 {
            o.requests.take();
            tunnels.push(dial(&p).await);
            assert_eq!(o.log(), ["GET /", "CONNECT "]);
        }
        assert_eq!(o.session_count(), 5);

        // An ended document leads to one request per dial, not to all of them.
        o.set_respond(|r, st| {
            if r.get(":path") == "/" {
                st.set_body("<link href='a.css'><script src='b.js'>");
            }
        });
        let p = o.proxy(1);
        o.requests.take();
        tunnels.push(dial(&p).await);
        assert_eq!(o.log(), ["GET /", "GET /a.css", "GET /b.js", "CONNECT "]);
        p.context
            .delegate
            .entropy
            .replace(Some(Box::new(SequenceReader(5))));
        for i in 0..8 {
            o.requests.take();
            tunnels.push(dial(&p).await);
            let log = o.log();
            assert_eq!((log.len(), log[1].as_str()), (2, "CONNECT "), "dial {i}");
            assert_ne!(log[0], "CONNECT ");
        }

        // An HTTP proxy has neither a preamble nor a rotation.
        o.requests.take();
        let p = o.proxy_with(
            Options {
                proxy: "http://proxy.test:8080".to_string(),
                ..Default::default()
            },
            normal_socket_pool_limits(),
        );
        tunnels.push(dial(&p).await);
        let key = p.nak(0);
        advance(TimeDelta::from_seconds(3600)).await;
        tunnels.push(dial(&p).await);
        assert!(p.nak(0) == key && p.tunnels.borrow()[&0].url_getter.is_none());
        assert!(o.log().is_empty());
        assert_eq!(o.tcp.borrow().len(), 2);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_cancellation() {
    with_origin(|o| async move {
        o.set_respond(|_, st| st.end.set(None));
        let p = o.proxy(1);
        let mut first = TestDial::start(&p);
        settle().await;
        assert_eq!(o.stream(0).reads.borrow().len(), 1, "preamble not read");
        let mut other = TestDial::start(&p);
        settle().await;
        other.cancel();
        settle().await;
        assert_eq!(other.error(), base::ERR_ABORTED);
        assert!(first.is_pending());
        first.cancel();
        settle().await;
        assert_eq!(first.error(), base::ERR_ABORTED, "preamble survived caller");
        assert!(!o.stream(0).is_live());
        assert_eq!(o.log(), ["GET /"], "canceled request generated CONNECT");
        // The next caller does not wait for another preamble.
        let _c = dial(&p).await;
        assert_eq!(o.log(), ["GET /", "GET /", "CONNECT "]);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_limit() {
    for (html, want) in [
        // CSS wins over the earlier image on release.
        (
            "<img src='a.png'><link href='b.css'><img src='c.gif'>",
            "GET /b.css",
        ),
        // Not in Go: the check for ".js" matches no extension, so a script
        // waits in line with the images.
        ("<img src='a.png'><script src='b.js'>", "HEAD /a.png"),
    ] {
        with_origin(|o| async move {
            // The root retains its handle. Fill the only other slot before the
            // requests arrive.
            o.set_respond(move |r, st| match r.get(":path").as_str() {
                "/" => st.set_body(html),
                _ => st.end.set(None),
            });
            let p = o.limited_proxy(2);
            let slot = reserve_slot(&p, false).await;
            let c = dial(&p).await;
            assert_eq!(
                o.log(),
                ["GET /", "CONNECT "],
                "a queued socket exceeded the limit"
            );
            drop(c);
            slot.reset();
            settle().await;
            assert_eq!(o.log(), ["GET /", "CONNECT ", want]);
            assert_eq!(
                o.last_stream().reads.borrow().len(),
                1,
                "the request was not released"
            );
        })
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn test_idle_cleanup_before_first_write_on_young_clock() {
    with_origin(|o| async move {
        let p = o.proxy(1);
        let mut c = dial(&p).await;
        let c_stream = o.last_stream();
        let mut second = dial(&p).await;
        // The clock of a host that started one idle timeout ago.
        let boot = TimeTicks::from_microseconds(0);
        let idle_timeout = TimeDelta::from_seconds(i64::from(Config::new().idle_timeout));
        p.clean_up_idle_connections(boot + idle_timeout);
        write_and_wait(&c_stream, &mut c, b"first").await;
        p.clean_up_idle_connections(boot + idle_timeout + MICROSECOND);
        assert!(
            is_expired(&mut second),
            "unused stream outlived the monotonic timeout"
        );
        write_and_wait(&c_stream, &mut c, b"second").await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_idle_cleanup_before_first_write() {
    with_origin(|o| async move {
        let p = o.proxy(1);
        let mut empty = dial(&p).await;
        let mut active = dial(&p).await;
        let st = o.last_stream();
        write_and_wait(&st, &mut active, b"a").await;
        p.sweep();
        assert!(is_expired(&mut empty), "null last write retained");
        write_and_wait(&st, &mut active, b"b").await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_idle_cleanup_during_connect() {
    with_origin(|o| async move {
        o.set_respond(|r, st| st.response_pending.set(r.is_connect()));
        let p = o.proxy(1);
        let d = TestDial::start(&p);
        settle().await;
        assert!(
            d.is_pending() && o.log().contains(&"CONNECT ".to_string()),
            "CONNECT not started"
        );
        p.sweep();
        assert_eq!(d.error(), base::ERR_TIMED_OUT);
        assert!(!o.last_stream().is_live());
    })
    .await;
}

/// Go: newTestTunnel(p).urlGetter. A partition of its own.
pub(super) fn new_test_getter(p: &Proxy) -> Rc<PreambleGetter> {
    PreambleGetter::new(
        &p.context.session,
        base::create_transient(),
        &p.context.delegate,
    )
}

#[tokio::test(start_paused = true)]
async fn test_proxy_accept_cancellation() {
    with_origin(|o| async move {
        let p = o.proxy(2);
        let mut d = TestDial::start(&p);
        d.cancel();
        settle().await;
        assert_eq!(d.error(), base::ERR_ABORTED);
        assert_eq!(
            (p.next_state.get(), p.accept_ready.get(), p.next_id.get()),
            (ProxyState::AcceptComplete, true, 0)
        );
        assert!(
            p.tunnels.borrow().is_empty() && o.log().is_empty(),
            "canceled accept started a preamble or consumed a slot"
        );
        let limits = &p.context.session.normal_socket_pool_manager.limits;
        assert_eq!(
            (
                limits.max_sockets_per_proxy_chain,
                limits.max_sockets_per_group
            ),
            (2048, 2040)
        );
        assert_eq!(limits.used_idle_socket_timeout, TimeDelta::from_minutes(1));
        let c = dial(&p).await;
        assert_eq!(
            (p.next_state.get(), p.accept_ready.get(), p.next_id.get()),
            (ProxyState::AcceptComplete, true, 1)
        );
        assert_eq!((p.tunnels.borrow().len(), o.log().len()), (1, 2));
        assert!(
            p.tunnels.borrow().contains_key(&0),
            "first successful accept did not use slot zero"
        );
        // Giving up after the dial has completed changes nothing.
        d.cancel();
        settle().await;
        assert!(p.has_connection(0));
        assert_eq!(
            c.remote_addr(),
            Some(SocketAddr::from(([192, 0, 2, 1], 8443)))
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_headers_are_indexed_by_server() {
    with_origin(|o| async move {
        use http::ProxyDelegate as _;
        let p = o.proxy(2);
        let (a, delegate) = (new_test_getter(&p), &p.context.delegate);
        let mut headers = http::RequestHeaders::new();
        a.add_headers("/a.js", "js", &mut headers);
        let chain = p.context.session.context.chain.clone();
        delegate.set_preamble_request_headers(chain.last(), 1, headers.clone());
        let mut got = http::RequestHeaders::new();
        delegate.on_before_preamble_request(&chain, 0, 1, &mut got);
        assert_eq!(
            got.to_string(),
            headers.to_string(),
            "missing server header vector"
        );
        // Only net/http can parse headers. Take those of a served preamble.
        let _c = dial(&p).await;
        let response = delegate
            .get_preamble_response_headers(chain.last(), 0)
            .expect("no response headers");
        delegate.on_preamble_headers_received(&chain, 0, 1, &response);
        let stored = delegate
            .get_preamble_response_headers(chain.last(), 1)
            .expect("no response headers");
        assert!(
            Rc::ptr_eq(&stored, &response),
            "response slot is not server-scoped"
        );

        let second = test_proxy_chain(base::ProxyScheme::SchemeHTTPS, 443);
        let mut got = http::RequestHeaders::new();
        delegate.on_before_preamble_request(&second, 0, 1, &mut got);
        assert!(
            got.0.is_empty()
                && delegate
                    .get_preamble_response_headers(second.last(), 1)
                    .is_none(),
            "different servers shared preamble headers"
        );
        let other = &o.proxy(1).context.delegate;
        other.on_before_preamble_request(&chain, 0, 1, &mut got);
        assert!(
            got.0.is_empty()
                && other
                    .get_preamble_response_headers(chain.last(), 1)
                    .is_none(),
            "independent clients shared headers"
        );
    })
    .await;
}

// From naive_padding_test.go. That file also builds without the delegate here.
#[test]
fn test_padding_request() {
    use http::ProxyDelegate as _;
    let mut extra = http::RequestHeaders::new();
    extra.add_headers_from_string("X-A: v\r\npadding-type-request: 7");
    let chain = test_proxy_chain(base::ProxyScheme::SchemeHTTPS, 8443);
    let d = NaiveProxyDelegate::new(&extra, &[PaddingType::Variant1, PaddingType::None]);
    let seed = [16u64.to_le_bytes(), 0xfedcba9876543210u64.to_le_bytes()].concat();
    d.entropy
        .replace(Some(Box::new(io::Cursor::new(seed.clone()))));
    let h = d.on_before_tunnel_request(&chain, 0).unwrap();
    let padding = "!\"#$&'()*+,;<>?@".to_string() + &"X".repeat(16);
    let headers = |h: &http::RequestHeaders| String::from_utf8(h.to_string()).unwrap();
    assert_eq!(
        headers(&h),
        format!("padding: {padding}\r\nX-A: v\r\npadding-type-request: 1, 0\r\n\r\n")
    );

    // Go passes empty response headers, which only net/http can make. They
    // select no padding.
    d.padding_type_by_server
        .borrow_mut()
        .insert(chain.last().clone(), PaddingType::None);
    d.entropy.replace(Some(Box::new(io::Cursor::new(seed))));
    let h = d.on_before_tunnel_request(&chain, 0).unwrap();
    assert_eq!(h.0[1].name, b"fastopen");
    let http_chain = test_proxy_chain(base::ProxyScheme::SchemeHTTP, 8443);
    assert!(
        d.get_proxy_chain_padding_type(&http_chain).is_none(),
        "negotiation crossed proxy schemes"
    );

    d.set_preamble_request_headers(chain.last(), 1, h.clone());
    let mut got = http::RequestHeaders::new();
    d.on_before_preamble_request(&chain, 0, 1, &mut got);
    assert_eq!(headers(&got), headers(&h));
    got.set_header("X-A", "previous");
    let before = headers(&got);
    d.on_before_preamble_request(&chain, 0, 2, &mut got);
    assert_eq!(
        headers(&got),
        before,
        "unknown index changed the caller's headers"
    );
    d.on_before_preamble_request(&chain, 0, 1, &mut got);
    assert_eq!(
        headers(&got),
        headers(&h),
        "caller modified the stored headers"
    );
}

pub(super) fn test_proxy_chain(scheme: base::ProxyScheme, port: u16) -> base::ProxyChain {
    let host_port_pair = HostPortPair {
        host: "proxy.test".to_string(),
        port,
    };
    base::ProxyChain::new(Some(&[base::ProxyServer::new(scheme, host_port_pair)]))
}

// ReleaseSocket closes the socket before it can start the next pool request.
// The previous connection must already be absent at that point.
#[tokio::test(start_paused = true)]
async fn test_close_removes_connection_before_releasing_slot() {
    for how in ["read EOF", "disconnect", "cancel connect"] {
        with_origin(|o| async move {
            o.set_respond(move |r, st| st.response_pending.set(r.is_connect()));
            let p = o.proxy(1);
            p.next_id.set(7);
            let d = TestDial::start(&p);
            settle().await;
            let st = o.last_stream();
            let live = Rc::new(RefCell::new(Vec::new()));
            let (l, proxy) = (live.clone(), Rc::downgrade(&p));
            st.on_close.replace(Some(Box::new(move || {
                l.borrow_mut()
                    .push(proxy.upgrade().unwrap().has_connection(7));
            })));
            let dial = p.connection(7).dial.borrow().clone().expect("no dial");
            if how == "cancel connect" {
                // The caller has given up when the result arrives.
                dial.canceled.set(true);
            }
            drop(dial);
            st.send_response();
            settle().await;
            let result = d.take();
            match how {
                "read EOF" => st.finish(base::OK),
                "disconnect" => drop(result),
                _ => assert_eq!(result.unwrap_err(), base::ERR_ABORTED),
            }
            settle().await;
            assert_eq!(
                *live.borrow(),
                [false],
                "{how}: socket released while the connection was still active"
            );
        })
        .await;
    }
}

struct ReservedSlot;

impl AsyncStream for ReservedSlot {
    fn read_async(&self, _: IOBuffer, _: CompletionOnceCallback) -> i32 {
        panic!("read from a reserved slot");
    }
    fn write_async(&self, _: IOBuffer, _: CompletionOnceCallback) -> i32 {
        panic!("write to a reserved slot");
    }
    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        panic!("write to a reserved slot");
    }
}

impl StreamSocket for ReservedSlot {
    fn close(&self) {}
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
}

/// Takes one slot of the pool, or checks that there is none.
async fn reserve_slot(p: &Proxy, want_stalled: bool) -> Rc<socket::ClientSocketHandle> {
    let handle = socket::ClientSocketHandle::new();
    let id = socket::GroupID::new(target(), &base::create_transient())
        .ok()
        .expect("no group");
    let (started, ready) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(None)));
    let (s, r) = (started.clone(), ready.clone());
    let rv = handle.init(
        &p.context.session.get_socket_pool().unwrap(),
        id,
        spdy::Priority::Lowest,
        true,
        Rc::new(move |_, done| {
            s.set(true);
            done(Some(Rc::new(ReservedSlot)), base::OK);
            None
        }),
        Box::new(move |rv| r.set(Some(rv))),
    );
    // An admitted slot starts its connect job on the next task.
    settle().await;
    assert_eq!((rv, started.get()), (base::ERR_IO_PENDING, !want_stalled));
    if want_stalled {
        assert!(handle.cancel_request(true), "slot handed out early");
    } else {
        assert_eq!(ready.get(), Some(base::OK));
    }
    handle
}

/// Logs the index of every stream which closes.
fn log_closes(o: &TestOrigin) -> Rc<RefCell<Vec<usize>>> {
    let order = Rc::new(RefCell::new(Vec::new()));
    for (i, st) in o.streams.borrow().iter().enumerate() {
        let order = order.clone();
        st.on_close
            .replace(Some(Box::new(move || order.borrow_mut().push(i))));
    }
    order
}

#[tokio::test(start_paused = true)]
async fn test_preamble_tunnel_destruction_order() {
    with_origin(|o| async move {
        let p = o.proxy(1 << 30);
        o.set_respond(|_, st| st.end.set(None));
        const SLOTS: [u32; 4] = [19, 0, 1 << 29, 3];
        for i in SLOTS {
            let g = new_test_getter(&p);
            assert_eq!(g.start(None, 0), base::ERR_IO_PENDING);
            let t = Tunnel {
                nak: base::create_transient(),
                deadline: None,
                url_getter: Some(g),
            };
            p.tunnels.borrow_mut().insert(i, t);
            settle().await;
        }
        let order = log_closes(&o);
        p.close();
        let slots: Vec<_> = order.borrow().iter().map(|&i| SLOTS[i]).collect();
        assert_eq!(slots, [1 << 29, 19, 3, 0]);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_request_destruction_order() {
    for disconnect in [false, true] {
        with_origin(|o| async move {
            o.set_respond(|r, st| {
                if r.get(":path") == "/" {
                    st.set_body("<img src=1.png><img src=2.png><img src=3.png><img src=4.png><img src=5.png>");
                }
                st.end.set(None);
            });
            let p = o.proxy(1);
            let g = new_test_getter(&p);
            g.start(None, 0);
            settle().await;
            assert_eq!(o.log().len(), 6);
            // The first handle still owns an outstanding read. Its stale
            // completion must be ignored once the vector has been destroyed.
            let (_, stale) = o.stream(0).pending_read.take().expect("no outstanding read");
            let order = log_closes(&o);
            g.reset(disconnect);
            stale(base::OK);
            assert_eq!(*order.borrow(), [5, 4, 3, 2, 1, 0]);
            assert!(g.requests.borrow().is_empty());
            assert_eq!(g.start(None, 0), base::ERR_ABORTED);
        })
        .await;
    }
}

// Not in the Go file. A restarted request has a new job.
#[tokio::test(start_paused = true)]
async fn test_restart_ignores_stale_read() {
    with_origin(|o| async move {
        o.set_respond(|_, st| st.end.set(None));
        let p = o.proxy(1);
        let g = new_test_getter(&p);
        g.start(None, 0);
        settle().await;
        let (_, stale) = o
            .stream(0)
            .pending_read
            .take()
            .expect("no outstanding read");
        let result = Rc::new(Cell::new(None));
        let r = result.clone();
        g.start(Some(Box::new(move |rv| r.set(Some(rv)))), 0);
        stale(base::OK);
        settle().await;
        assert_eq!((o.log().len(), result.get()), (2, None));
        o.stream(1).finish(base::ERR_CONNECTION_RESET);
        assert_eq!(result.get(), Some(base::ERR_CONNECTION_RESET));
        g.reset(true);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_repeated_start_one_keeps_pending_job() {
    with_origin(|o| async move {
        o.set_respond(|_, st| {
            st.response_pending.set(true);
            st.end.set(None);
        });
        let g = new_test_getter(&o.proxy(1));
        g.start(None, 0);
        settle().await;
        assert_eq!(o.log().len(), 1);
        g.start_one();
        settle().await;
        assert_eq!(o.log().len(), 2);
        // The new request is the only waiter. Complete the first job, while
        // the second one is still waiting for its response headers.
        let first = o.stream(0);
        assert!(first.is_live(), "StartOne disconnected the old job");
        first.send_response();
        settle().await;
        assert_eq!(
            first.reads.borrow().len(),
            1,
            "new request did not take over the first stream"
        );
        g.reset(true);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_restart_during_resource_submission() {
    with_origin(|o| async move {
        o.set_respond(|r, st| match r.get(":path").as_str() {
            "/" if st.origin().requests.borrow().is_empty() => {
                st.set_body("<link href='held.css'><script src='next");
            }
            "/" => st.set_body(".js'>"),
            "/held.css" => st.response_pending.set(true),
            _ => {}
        });
        let p = o.proxy(1);
        let g = new_test_getter(&p);
        // Force both StartOne calls to choose the root.
        p.context
            .delegate
            .entropy
            .replace(Some(Box::new(io::repeat(0))));
        g.start_one();
        settle().await;
        assert_eq!(o.log(), ["GET /", "GET /held.css"]);
        g.start_one();
        settle().await;
        assert!(!o.stream(0).is_live());
        o.stream(1).send_response();
        settle().await;
        assert_eq!(
            o.log(),
            ["GET /", "GET /held.css", "GET /", "GET /next.js"],
            "restart lost the previous root read"
        );
        g.reset(true);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_start_one_returns_with_pending_headers() {
    with_origin(|o| async move {
        // The pool can hand the first job's result to the second request
        // before the second job has even queued its HEADERS.
        o.set_respond(|_, st| {
            st.response_pending
                .set(st.origin().requests.borrow().is_empty())
        });
        let p = o.proxy(1);
        let g = new_test_getter(&p);
        g.start(None, 0);
        settle().await;
        assert_eq!(o.log().len(), 1);
        // StartOne submits without waiting for either set of HEADERS.
        o.hold_headers.set(true);
        assert_eq!(g.start_one(), base::ERR_IO_PENDING);
        settle().await;
        assert_eq!(o.held.borrow().len(), 1);
        o.stream(0).send_response();
        settle().await;
        assert!(g.requests.borrow()[0].pending.get().is_none());
        assert_eq!(
            o.log().len(),
            1,
            "second job bypassed its blocked header write"
        );
        o.release_headers();
        settle().await;
        assert_eq!(o.log().len(), 2);
        // Nobody waits for the second stream any more. It idles in the pool.
        let second = o.stream(1);
        assert!(second.reads.borrow().is_empty() && second.is_live());
        p.close_idle_connections();
        assert!(!second.is_live());
        g.reset(true);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_preamble_handle_reuse_and_retirement() {
    with_origin(|o| async move {
        o.set_respond(|_, st| st.reusable.set(true));
        let p = o.limited_proxy(1);
        let g = new_test_getter(&p);
        let start = |want: usize| {
            let (g, o) = (g.clone(), o.clone());
            async move {
                g.start(None, 0);
                settle().await;
                assert!(g.requests.borrow()[0].pending.get().is_none());
                assert_eq!(o.log().len(), want, "wrong number of GETs");
            }
        };
        start(1).await;
        start(1).await;
        for _ in 0..32 {
            g.start_one();
            settle().await;
        }
        assert_eq!(o.log().len(), 1, "reused handle created more work");
        // Holding a socket keeps its group active even though the body ended.
        reserve_slot(&p, true).await;
        o.stream(0).reusable.set(false);
        start(2).await;
        assert!(!o.stream(0).is_live(), "stale socket retained");
        // An already accepted stream can outlive GOAWAY. Only a fresh
        // request, after that stream ends, must open a replacement session.
        o.session(0).going_away.set(true);
        start(2).await;
        o.stream(1).reusable.set(false);
        g.release_closed_streams();
        assert!(
            !o.stream(1).is_live(),
            "closed preamble stream retained after GOAWAY"
        );
        start(3).await;
        assert_eq!(o.session_count(), 2, "unavailable session was reused");
        start(3).await;
        o.stream(2).buffered.set(true);
        start(4).await;
        g.reset(true);
        assert!(
            o.streams.borrow().iter().all(|st| !st.is_live()),
            "socket leaked on getter shutdown"
        );
        reserve_slot(&p, false).await.reset();

        // Not in Go: retirement returns an idle stream to the pool instead.
        let g = new_test_getter(&p);
        g.start(None, 0);
        settle().await;
        let st = o.last_stream();
        g.reset(false);
        assert!(st.is_live());
        p.close_idle_connections();
        assert!(!st.is_live());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_close_while_preamble_is_queued() {
    with_origin(|o| async move {
        let p = o.limited_proxy(1);
        let slot = reserve_slot(&p, false).await;
        let first = TestDial::start(&p);
        settle().await;
        assert!(
            p.getter(0).requests.borrow()[0].pending.get().is_some(),
            "the preamble is not queued"
        );
        // One accepted request owns the preamble. Other callers are still
        // waiting to submit their accept when cancellation and shutdown race.
        let mut waiting: Vec<_> = (0..16).map(|_| TestDial::start(&p)).collect();
        for d in waiting.iter_mut().step_by(2) {
            d.cancel();
        }
        p.close();
        settle().await;
        for d in waiting.iter().chain([&first]) {
            assert_eq!(d.error(), ERR_CLOSED);
        }
        assert_eq!(
            TestDial::start(&p).error(),
            ERR_CLOSED,
            "dial after shutdown"
        );
        slot.reset();
        settle().await;
        assert_eq!(
            o.session_count(),
            0,
            "canceled queued request opened a socket"
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_idle_disconnect_order() {
    with_origin(|o| async move {
        let (p, blocked) = o.blocked_proxy(1);
        let order = Rc::new(RefCell::new(Vec::new()));
        for id in [9, 0, u32::MAX, 2, 7, 3] {
            p.next_id.set(id);
            let order = order.clone();
            p.dial(
                target(),
                std::future::pending(),
                Box::new(move |rv| order.borrow_mut().push((id, rv.unwrap_err()))),
            );
            settle().await;
            assert!(p.has_connection(id));
        }
        // Not in Go: a wrapped ID does not replace a live connection.
        p.next_id.set(u32::MAX);
        let mut extra = TestDial::start(&p);
        settle().await;
        assert_eq!((p.next_id.get(), p.connection_by_id.borrow().len()), (2, 7));
        extra.cancel();
        settle().await;
        assert!(!p.has_connection(1));

        p.sweep();
        let want = [0, 2, 3, 7, 9, u32::MAX].map(|id| (id, base::ERR_TIMED_OUT));
        assert_eq!(*order.borrow(), want);
        assert!(
            p.connection_by_id.borrow().is_empty(),
            "idle cleanup left a pending CONNECT in the active map"
        );
        assert_eq!(blocked.released.get(), 7);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_late_connect_completion_after_idle_cleanup() {
    with_origin(|o| async move {
        let (p, blocked) = o.blocked_proxy(1);
        p.next_id.set(7);
        let d = TestDial::start(&p);
        settle().await;
        let old = p.connection(7);
        p.sweep();
        assert_eq!(blocked.released.get(), 1);
        assert!(
            !p.has_connection(7),
            "pending CONNECT was not canceled and removed during cleanup"
        );

        // A wrapped ID may now belong to a later accept. A callback the pool
        // already delivered still owns the old handle, never the new connection.
        let next = Connection::new(old.id, &p.context, p.nak(0));
        p.connection_by_id
            .borrow_mut()
            .insert(next.id, next.clone());
        p.on_connect_complete(&old, base::OK);
        assert_eq!(
            d.error(),
            base::ERR_TIMED_OUT,
            "late success replaced the timeout"
        );
        assert!(
            old.disconnected.get(),
            "late callback retained the old handle"
        );
        assert!(
            Rc::ptr_eq(&p.connection(7), &next),
            "late callback removed the replacement"
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_late_run_completion_after_id_reuse() {
    with_origin(|o| async move {
        let p = o.proxy(1);
        let old = Connection::new(u32::MAX, &p.context, base::create_transient());
        let next = Connection::new(old.id, &p.context, base::create_transient());
        p.connection_by_id
            .borrow_mut()
            .insert(next.id, next.clone());
        p.close_connection(&old);
        assert!(
            Rc::ptr_eq(&p.connection(next.id), &next),
            "a stale run callback removed the replacement connection"
        );
        p.close_connection(&next);
        assert!(
            !p.has_connection(next.id),
            "the live run callback did not close the connection"
        );
    })
    .await;
}

// Not in the Go file: what `padding-type-reply` selects for the relay.
#[tokio::test(start_paused = true)]
async fn test_padding_negotiation() {
    for (reply, want) in [
        (
            Some(("padding-type-reply", "1")),
            Some(PaddingType::Variant1),
        ),
        // A legacy server.
        (Some(("padding", "~~~~")), Some(PaddingType::Variant1)),
        (Some(("padding-type-reply", "0")), Some(PaddingType::None)),
        // A server without support for padding.
        (None, Some(PaddingType::None)),
        (Some(("padding-type-reply", "2")), None),
    ] {
        with_origin(|o| async move {
            o.set_respond(move |r, st| {
                if let (true, Some((name, value))) = (r.is_connect(), reply) {
                    st.set_header(name, value);
                }
            });
            let p = o.proxy(1);
            let d = TestDial::start(&p);
            settle().await;
            let st = o.last_stream();
            let result = d.take();
            let Some(want) = want else {
                assert_eq!(result.unwrap_err(), base::ERR_INVALID_RESPONSE);
                assert!(!st.is_live());
                return;
            };
            let mut c = result.unwrap();
            for i in 0..10u8 {
                let payload = [i; 300];
                let start = st.written.borrow().len();
                assert_eq!(write_now(&mut c, &payload), Ok(300));
                settle().await;
                let wire = st.written.borrow()[start..].to_vec();
                if want == PaddingType::Variant1 && i < 8 {
                    assert_eq!(wire[..2], 300u16.to_be_bytes(), "{reply:?}, write {i}");
                    assert_eq!(wire.len(), 303 + usize::from(wire[2]));
                    assert_eq!(wire[3..303], payload);
                } else {
                    assert_eq!(wire, payload, "{reply:?}, write {i}");
                }

                let mut block = payload.to_vec();
                if want == PaddingType::Variant1 && i < 8 {
                    block = [&[1, 44, 5], &payload[..], &[0; 5]].concat();
                }
                st.feed(&block);
                settle().await;
                assert_eq!(
                    read_now(&mut c, 400),
                    Some(Ok(payload.to_vec())),
                    "{reply:?}, read {i}"
                );
            }

            // The type is known now: the next dial does not wait for the reply.
            o.set_respond(|r, st| st.response_pending.set(r.is_connect()));
            let mut early = dial(&p).await;
            let st = o.last_stream();
            assert_eq!(
                o.requests.borrow().last().unwrap().get("fastopen"),
                "",
                "the marker went out"
            );
            assert_eq!(write_now(&mut early, b"early"), Ok(5));
            settle().await;
            let wire = st.written.borrow().clone();
            assert_eq!(wire.len() > 5, want == PaddingType::Variant1);
            assert!(read_now(&mut early, 1).is_none());
            st.response
                .replace(headerblock::headers(&[(":status", "403")]));
            st.send_response();
            settle().await;
            assert_eq!(
                read_now(&mut early, 1),
                Some(Err(base::ERR_TUNNEL_CONNECTION_FAILED))
            );
            assert!(!st.is_live() && !p.has_connection(1));
        })
        .await;
    }
}

/// The host of a real client on the network thread. Every connection hands
/// its other end to the test.
fn test_client(conns: mpsc::UnboundedSender<DuplexStream>, alive: Arc<()>) -> crate::Client {
    let config = crate::Config {
        server_name: "proxy.test".to_string(),
        port: 8080,
        protocol: crate::Protocol::Http,
        ..Default::default()
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let host = move || crate::Host {
        network: socket::Network {
            resolve: Rc::new(move || {
                Box::pin(async move {
                    Ok(socket::ServiceEndpoint {
                        addr: Some(addr),
                        ..Default::default()
                    })
                })
            }),
            dial: Rc::new(move |_, _| {
                let (conns, alive) = (conns.clone(), alive.clone());
                Box::pin(async move {
                    let _alive = alive;
                    let (client, server) = tokio::io::duplex(1 << 10);
                    let _ = conns.send(server);
                    if conns.is_closed() {
                        std::future::pending::<()>().await;
                    }
                    Ok(HostConn::new(client))
                })
            }),
        },
        tls: None,
    };
    crate::Client::new(&config, host).unwrap()
}

async fn within<F: Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), f)
        .await
        .expect("no progress")
}

/// Answers one CONNECT with 200 and no padding.
async fn accept_connect(conns: &mut mpsc::UnboundedReceiver<DuplexStream>) -> DuplexStream {
    let mut server = conns.recv().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(server.read_u8().await.unwrap());
    }
    assert!(request.starts_with(b"CONNECT target.invalid:443 HTTP/1.1\r\n"));
    server.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    server
}

/// Waits until the network thread has released everything of a client.
async fn wait_released(alive: Arc<()>) {
    within(async {
        while Arc::strong_count(&alive) != 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn test_client_drop_closes_tunnels() {
    let (tx, mut conns) = mpsc::unbounded_channel();
    let alive = Arc::new(());
    let client = test_client(tx, alive.clone());
    let mut tunnels = Vec::new();
    let mut servers = Vec::new();
    for _ in 0..2 {
        let (tunnel, server) = within(async {
            tokio::join!(
                client.dial("target.invalid", 443),
                accept_connect(&mut conns)
            )
        })
        .await;
        tunnels.push(tunnel.unwrap());
        servers.push(server);
    }
    tunnels[0].write_all(b"ping").await.unwrap();
    let mut b = [0; 4];
    within(servers[0].read_exact(&mut b)).await.unwrap();
    assert_eq!(&b, b"ping");
    drop(client);
    for (tunnel, server) in tunnels.iter_mut().zip(&mut servers) {
        let err = within(tunnel.read(&mut b)).await.unwrap_err();
        assert_eq!(base::map_system_error(&err), base::ERR_ABORTED);
        assert_eq!(
            within(server.read(&mut b)).await.unwrap(),
            0,
            "the transport is still open"
        );
    }
    wait_released(alive).await;
}

// The transport takes 1 KiB at a time, so most of the upload is still queued
// when the application drops its stream.
#[tokio::test]
async fn test_client_stream_drop_delivers_upload() {
    let (tx, mut conns) = mpsc::unbounded_channel();
    let alive = Arc::new(());
    let client = test_client(tx, alive.clone());
    let (tunnel, mut server) = within(async {
        tokio::join!(
            client.dial("target.invalid", 443),
            accept_connect(&mut conns)
        )
    })
    .await;
    let mut tunnel = tunnel.unwrap();
    let upload: Vec<u8> = (0..2 * MAX_BUFFER_SIZE).map(|i| (i % 251) as u8).collect();
    let mut got = vec![0; MAX_BUFFER_SIZE];
    let (written, read) =
        within(async { tokio::join!(tunnel.write_all(&upload), server.read_exact(&mut got)) })
            .await;
    written.unwrap();
    read.unwrap();
    drop(tunnel);
    within(server.read_to_end(&mut got)).await.unwrap();
    assert!(got == upload, "{} of {} bytes", got.len(), upload.len());
    drop(client);
    wait_released(alive).await;
}

#[tokio::test]
async fn test_client_dial_cancellation() {
    let (tx, mut conns) = mpsc::unbounded_channel();
    let alive = Arc::new(());
    let client = test_client(tx, alive.clone());
    // The proxy never answers this CONNECT.
    let mut dial = Box::pin(client.dial("target.invalid", 443));
    let mut server = tokio::select! {
        _ = &mut dial => panic!("the dial completed"),
        server = within(conns.recv()) => server.unwrap(),
    };
    assert_eq!(within(server.read_u8()).await.unwrap(), b'C');
    drop(dial);
    within(server.read_to_end(&mut Vec::new())).await.unwrap();
    // The host never connects this one.
    conns.close();
    let before = Arc::strong_count(&alive);
    let mut dial = Box::pin(client.dial("target.invalid", 443));
    within(async {
        while Arc::strong_count(&alive) == before {
            assert!(poll_once(&mut dial).is_none());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(dial);
        while Arc::strong_count(&alive) != before {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert_eq!(
        client.dial("a/b", 443).await.unwrap_err(),
        base::ERR_ADDRESS_INVALID
    );
    drop(client);
    wait_released(alive).await;
}
