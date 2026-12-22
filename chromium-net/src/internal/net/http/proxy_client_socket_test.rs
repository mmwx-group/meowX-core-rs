// Rust translation of naiveproxy-go e610e492 internal/net/http/proxy_client_socket_test.go.
//
// The first part holds the helpers which Go shares with the other tests of the
// package. The QUIC proxy socket belongs to the second phase of the port, so
// the QUIC half of each table and the tests which only cover it are absent:
// TestQUICProxyConnectDetachedHandle, TestQuicFastOpenSynchronousReply and
// TestFastOpen/quic.
//
// Go's tests read fields of the sockets. They are private to their modules
// here, so the same states are told apart by what the socket does in them.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::http_auth_cache_test::{test_auth_credentials, test_auth_origin};
use super::http_proxy_connect_job_test::{test_chain, test_context, UnexpectedFactory};
use super::*;
use crate::internal::base::{SingleThreadTaskExecutor, SingleThreadTaskRunner};
use crate::internal::net::base::{
    self, AsyncStream, CompletionOnceCallback, HostConn, HostStream, IOBuffer, StreamSocket,
};
use crate::internal::net::{socket, spdy};
use crate::internal::quiche::common::{Headers, HttpHeaderBlock};
use crate::internal::testutil::{await_rv, headerblock, on_sequence, result_cell, settle};

#[derive(Clone, Debug, PartialEq)]
struct DelegateCall {
    chain: base::ProxyChain,
    proxy_index: usize,
    preamble_index: i32,
}

/// Go: testDelegate. None is Go's zero delegateCall.
#[derive(Default)]
pub(super) struct TestDelegate {
    before: RefCell<Option<DelegateCall>>,
    after: RefCell<Option<DelegateCall>>,
    pub(super) tunnel: RequestHeaders,
    pub(super) preamble: RequestHeaders,
    pub(super) result: RefCell<Option<Rc<ResponseHeaders>>>,
}

impl TestDelegate {
    pub(super) fn tunnel(headers: &[(&str, &str)]) -> Rc<TestDelegate> {
        Rc::new(TestDelegate {
            tunnel: request_headers(headers),
            ..Default::default()
        })
    }

    pub(super) fn fast_open() -> Rc<TestDelegate> {
        TestDelegate::tunnel(&[("fastopen", "1")])
    }

    fn call(
        chain: &base::ProxyChain,
        proxy_index: usize,
        preamble_index: i32,
    ) -> Option<DelegateCall> {
        Some(DelegateCall {
            chain: chain.clone(),
            proxy_index,
            preamble_index,
        })
    }

    fn check_calls(&self, chain: &base::ProxyChain, preamble_index: i32, received: bool) {
        let before = TestDelegate::call(chain, chain.length() - 1, preamble_index);
        let after = if received { before.clone() } else { None };
        assert_eq!(*self.before.borrow(), before);
        assert_eq!(*self.after.borrow(), after);
    }
}

impl ProxyDelegate for TestDelegate {
    fn on_before_tunnel_request(
        &self,
        chain: &base::ProxyChain,
        index: usize,
    ) -> Result<RequestHeaders, i32> {
        self.before.replace(TestDelegate::call(chain, index, -1));
        Ok(self.tunnel.clone())
    }

    fn on_tunnel_headers_received(
        &self,
        chain: &base::ProxyChain,
        index: usize,
        h: &ResponseHeaders,
    ) -> i32 {
        self.after.replace(TestDelegate::call(chain, index, -1));
        self.result.replace(Some(Rc::new(h.clone())));
        base::OK
    }

    fn on_before_preamble_request(
        &self,
        chain: &base::ProxyChain,
        index: usize,
        i: i32,
        header: &mut RequestHeaders,
    ) {
        self.before.replace(TestDelegate::call(chain, index, i));
        *header = self.preamble.clone();
    }

    fn on_preamble_headers_received(
        &self,
        chain: &base::ProxyChain,
        index: usize,
        i: i32,
        h: &Rc<ResponseHeaders>,
    ) {
        self.after.replace(TestDelegate::call(chain, index, i));
        self.result.replace(Some(h.clone()));
    }
}

pub(super) fn request_headers(headers: &[(&str, &str)]) -> RequestHeaders {
    RequestHeaders(headers.iter().map(|(n, v)| Header::new(n, v)).collect())
}

pub(super) fn endpoint() -> base::HostPortPair {
    host_port("2001:db8::1", 443)
}

pub(super) fn host_port(host: &str, port: u16) -> base::HostPortPair {
    base::HostPortPair {
        host: host.to_string(),
        port,
    }
}

/// The runner of a test that does not leave the calling task. Nothing runs
/// what is posted to it.
pub(super) fn inline_runner() -> Rc<SingleThreadTaskRunner> {
    SingleThreadTaskExecutor::new().task_runner()
}

pub(super) fn test_proxy(
    runner: &Rc<SingleThreadTaskRunner>,
    d: &Rc<TestDelegate>,
) -> Rc<NetworkSession> {
    let mut context = test_context(
        runner,
        test_chain(base::ProxyScheme::SchemeHTTPS, 443),
        Rc::new(UnexpectedFactory),
    );
    context.proxy_delegate = Some(d.clone());
    let session = NetworkSession::new(socket::PoolLimits::default(), context);
    session.http_auth_cache.add(
        &test_auth_origin(),
        AuthTarget::AuthProxy,
        "",
        AuthScheme::AuthSchemeBasic,
        &base::NetworkAnonymizationKey::default(),
        b"Basic",
        &test_auth_credentials("test", "pass"),
        "/",
    );
    session
}

fn proxy_auth_controller(p: &NetworkSession) -> Rc<AuthController> {
    AuthController::new(
        AuthTarget::AuthProxy,
        make_proxy_url(p.context.chain.last()),
        base::NetworkAnonymizationKey::default(),
        p.http_auth_cache.clone(),
        p.http_auth_handler_factory.clone(),
    )
}

fn new_http_socket(p: &NetworkSession, socket: Rc<dyn StreamSocket>) -> Rc<HttpProxyClientSocket> {
    HttpProxyClientSocket::new(
        socket,
        endpoint(),
        p.context.chain.clone(),
        p.context.chain.length() - 1,
        proxy_auth_controller(p),
        p.context.proxy_delegate.clone(),
    )
}

pub(super) fn new_spdy_socket(
    p: &NetworkSession,
    stream: &Rc<TestStream>,
) -> Rc<SpdyProxyClientSocket> {
    SpdyProxyClientSocket::new(
        stream.clone(),
        p.context.chain.clone(),
        p.context.chain.length() - 1,
        endpoint(),
        proxy_auth_controller(p),
        p.context.proxy_delegate.clone(),
    )
}

/// The callback of an operation which must not become pending.
pub(super) fn unexpected_completion() -> CompletionOnceCallback {
    Box::new(|rv| panic!("unexpected asynchronous completion: {rv}"))
}

pub(super) fn read_now(socket: &dyn StreamSocket, len: usize) -> i32 {
    socket.read_async(IOBuffer::new(len), unexpected_completion())
}

pub(super) fn write_now(socket: &dyn StreamSocket, data: &[u8]) -> i32 {
    socket.write_async(IOBuffer::from_slice(data), unexpected_completion())
}

#[tokio::test]
async fn test_connect_http() {
    on_sequence(|runner| async move {
        for (response, received, want) in [
            ("HTTP/1.1 200 OK\r\nx: ok\r\n\r\n", true, base::OK),
            ("HTTP/1.1 200 OK\r\n\r\nextra", true, base::ERR_TUNNEL_CONNECTION_FAILED),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nextra",
                true,
                base::ERR_TUNNEL_CONNECTION_FAILED,
            ),
            (
                "HTTP/1.1 407\r\nProxy-Authenticate: Basic\r\nX: secret\r\n\r\n",
                true,
                base::ERR_PROXY_AUTH_REQUESTED,
            ),
            (
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
                true,
                base::ERR_TUNNEL_CONNECTION_FAILED,
            ),
            ("HTTP/1.1 204\r\n\r\n", true, base::ERR_TUNNEL_CONNECTION_FAILED),
            ("abcdefgh", false, base::ERR_TUNNEL_CONNECTION_FAILED),
            ("HTTP/0.9 200\r\n\r\n", false, base::ERR_TUNNEL_CONNECTION_FAILED),
        ] {
            let d = TestDelegate::tunnel(&[
                ("padding", "x"),
                ("fastopen", "1"),
                ("proxy-authorization", "overridden"),
            ]);
            let p = test_proxy(&runner, &d);
            let (c, mut server) = tokio::io::duplex(4096);
            let done = tokio::task::spawn_local(async move {
                let mut got = Vec::new();
                while !got.ends_with(b"\r\n\r\n") {
                    let mut tmp = [0; 256];
                    let n = server.read(&mut tmp).await.unwrap();
                    assert_ne!(n, 0, "closed before the request");
                    got.extend_from_slice(&tmp[..n]);
                }
                server.write_all(response.as_bytes()).await.unwrap();
                (got, server)
            });
            let s = new_http_socket(&p, HostStream::new(HostConn::new(c), &runner));
            let rv = await_rv(|cb| s.connect(cb)).await;
            s.close();
            let (got, _server) = done.await.unwrap();
            let result = d.result.borrow().clone();
            assert_eq!(rv, want, "{response:?}");
            assert_eq!(result.is_some(), received, "{response:?}");
            d.check_calls(&p.context.chain, -1, received);
            if let Some(result) = result.filter(|result| result.status_code == 407) {
                // Go looks at the socket's own headers through the delegate's
                // pointer. The delegate has a copy from before this step.
                assert!(result.has_header("X"));
                let mut response = ResponseInfo {
                    headers: Some(result.clone()),
                    ..Default::default()
                };
                sanitize_proxy_auth(&mut response);
                let headers = response.headers.unwrap();
                assert!(!headers.has_header("X"), "failed to sanitize 407");
                assert!(headers.has_header("Proxy-Authenticate"));
            }
            assert_eq!(
                String::from_utf8_lossy(&got),
                "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: overridden\r\npadding: x\r\nfastopen: 1\r\n\r\n"
            );
        }
    })
    .await;
}

/// The first read has the CONNECT response, the second one a transport error.
/// Subsequent reads cannot recover that error from the transport. Go returns
/// the error together with the response.
struct FinalHeaderConn {
    response: &'static [u8],
    err: i32,
    reads: Cell<i32>,
    idle: Cell<bool>,
}

impl FinalHeaderConn {
    fn new(response: &'static [u8], err: i32) -> Rc<FinalHeaderConn> {
        Rc::new(FinalHeaderConn {
            response,
            err,
            reads: Cell::new(0),
            idle: Cell::new(true),
        })
    }
}

impl AsyncStream for FinalHeaderConn {
    fn read_async(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        self.reads.set(self.reads.get() + 1);
        match self.reads.get() {
            1 => {
                buf.with_mut(|buf| buf[..self.response.len()].copy_from_slice(self.response));
                self.response.len() as i32
            }
            2 => self.err,
            _ => 0,
        }
    }
    fn write_async(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        buf.len() as i32
    }
    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        base::ERR_NOT_IMPLEMENTED
    }
}

impl StreamSocket for FinalHeaderConn {
    fn close(&self) {}
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn is_connected(&self) -> bool {
        true
    }
    fn is_connected_and_idle(&self) -> bool {
        self.idle.get()
    }
}

#[test]
fn test_http_proxy_socket_final_header_read_error() {
    for response in [
        &b"HTTP/1.1 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ] {
        let raw = FinalHeaderConn::new(response, base::ERR_CONNECTION_RESET);
        let p = test_proxy(&inline_runner(), &Rc::default());
        let s = new_http_socket(&p, raw.clone());
        assert_eq!(s.connect(unexpected_completion()), base::OK);
        // The error is still in the transport, which knows about it.
        assert!(s.is_connected_and_idle());
        raw.idle.set(false);
        assert!(
            s.is_connected() && !s.is_connected_and_idle(),
            "tunnel with a pending transport error was reusable"
        );
        assert_eq!(read_now(&*s, 0), 0, "empty read");
        assert_eq!(raw.reads.get(), 1);
        assert_eq!(read_now(&*s, 1), raw.err, "deferred error");
        assert_eq!(raw.reads.get(), 2);
        assert_eq!(read_now(&*s, 1), 0, "subsequent read");
        assert_eq!(raw.reads.get(), 3);
    }
}

pub(super) struct CloseCountingSocket {
    stream: Rc<HostStream>,
    pub(super) closes: Cell<i32>,
    reads: Cell<i32>,
}

impl CloseCountingSocket {
    fn new(conn: HostConn, runner: &Rc<SingleThreadTaskRunner>) -> Rc<CloseCountingSocket> {
        Rc::new(CloseCountingSocket {
            stream: HostStream::new(conn, runner),
            closes: Cell::new(0),
            reads: Cell::new(0),
        })
    }
}

impl AsyncStream for CloseCountingSocket {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.reads.set(self.reads.get() + 1);
        self.stream.read_async(buf, callback)
    }
    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.stream.write_async(buf, callback)
    }
    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        self.stream.close_write_async(callback)
    }
}

impl StreamSocket for CloseCountingSocket {
    fn close(&self) {
        self.closes.set(self.closes.get() + 1);
        self.stream.close();
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn is_connected(&self) -> bool {
        self.stream.is_connected()
    }
    fn is_connected_and_idle(&self) -> bool {
        self.stream.is_connected_and_idle()
    }
}

#[tokio::test]
async fn test_http_proxy_socket_check_done() {
    on_sequence(|runner| async move {
        let p = test_proxy(&runner, &Rc::default());
        // The proxy can put an arbitrary body after a 407, including in a later
        // read. CheckDone must reject it without accessing the transport.
        let (client, mut server) = tokio::io::duplex(4096);
        let raw = CloseCountingSocket::new(HostConn::new(client), &runner);
        let s = new_http_socket(&p, raw.clone());
        server
            .write_all(b"HTTP/1.1 407\r\nProxy-Authenticate: Basic\r\nContent-Length: 4\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(
            await_rv(|cb| s.connect(cb)).await,
            base::ERR_PROXY_AUTH_REQUESTED
        );
        server.write_all(b"body").await.unwrap();
        let reads = raw.reads.get();
        assert_eq!(read_now(&*s, 1), base::ERR_TUNNEL_CONNECTION_FAILED);
        assert_eq!(write_now(&*s, b"x"), base::ERR_TUNNEL_CONNECTION_FAILED);
        assert_eq!(raw.reads.get(), reads, "407 response body read");
        s.close();
        assert_eq!(raw.closes.get(), 1);

        let (client, mut server) = tokio::io::duplex(4096);
        let raw = CloseCountingSocket::new(HostConn::new(client), &runner);
        let s = new_http_socket(&p, raw.clone());
        assert_eq!(read_now(&*s, 1), base::ERR_TUNNEL_CONNECTION_FAILED);
        assert_eq!(raw.reads.get(), 0);
        let (got, cb) = result_cell();
        assert_eq!(s.connect(cb), base::ERR_IO_PENDING);
        server.read_exact(&mut [0; 1]).await.unwrap();
        s.close();
        s.close();
        settle().await;
        p.close();
        assert_eq!(got.get(), None, "canceled CONNECT completed");
        assert_eq!(raw.closes.get(), 1);
        assert!(!s.is_connected() && !s.is_connected_and_idle());
    })
    .await;
}

#[derive(Default)]
struct PendingHeaderWrite {
    done: RefCell<Option<CompletionOnceCallback>>,
    writes: Cell<i32>,
}

impl AsyncStream for PendingHeaderWrite {
    fn read_async(&self, _: IOBuffer, _: CompletionOnceCallback) -> i32 {
        panic!("read before the request was written");
    }
    fn write_async(&self, _: IOBuffer, done: CompletionOnceCallback) -> i32 {
        self.done.replace(Some(done));
        self.writes.set(self.writes.get() + 1);
        base::ERR_IO_PENDING
    }
    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        base::ERR_NOT_IMPLEMENTED
    }
}

impl StreamSocket for PendingHeaderWrite {
    fn close(&self) {}
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
}

#[test]
fn test_cancel_with_partial_connect_write() {
    let p = test_proxy(&inline_runner(), &Rc::default());
    let w = Rc::new(PendingHeaderWrite::default());
    let s = new_http_socket(&p, w.clone());
    let rv = s.connect(Box::new(|_| panic!("canceled CONNECT completed")));
    s.close();
    // The host might have accepted only the first byte before Close.
    let done = w.done.take().expect("no host write");
    done(1);
    assert_eq!(rv, base::ERR_IO_PENDING);
    assert_eq!(w.writes.get(), 1);
}

// Go ends the CONNECT at the deadline of its context. Here the caller closes
// the socket, which drops the callback.
#[tokio::test(start_paused = true)]
async fn test_http_abort() {
    on_sequence(|runner| async move {
        let (c, r) = tokio::io::duplex(4096);
        let p = test_proxy(&runner, &Rc::default());
        let raw = CloseCountingSocket::new(HostConn::new(c), &runner);
        let s = new_http_socket(&p, raw.clone());
        let (got, cb) = result_cell();
        assert_eq!(s.connect(cb), base::ERR_IO_PENDING);
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(got.get(), None);
        assert_eq!(Rc::strong_count(&got), 2, "the callback is not registered");
        s.close();
        settle().await;
        assert_eq!(got.get(), None, "aborted CONNECT completed");
        assert_eq!(Rc::strong_count(&got), 1, "the callback was retained");
        assert_eq!(raw.closes.get(), 1);
        drop(r);
    })
    .await;
}

/// Go: testStream and testSession. The HTTP/2 stream below a proxy socket,
/// with the request which it was given.
pub(super) struct TestStream {
    weak_self: Weak<TestStream>,
    pub(super) headers: RefCell<Option<Headers>>,
    delegate: RefCell<Option<Weak<dyn spdy::StreamDelegate>>>,
    on_body: RefCell<Option<CompletionOnceCallback>>,

    pub(super) on_close: RefCell<Option<Box<dyn Fn()>>>,
    pub(super) body: RefCell<Vec<u8>>,
    pub(super) written: RefCell<Vec<u8>>,
    pub(super) detached: Cell<bool>,
    pub(super) half_closed: Cell<bool>,
    pub(super) buffered: Cell<bool>,

    pub(super) req_headers: RefCell<Headers>,
    pub(super) req_priority: Cell<spdy::Priority>,
    pub(super) req_end_stream: Cell<bool>,
}

impl AsyncStream for TestStream {
    fn read_async(&self, buf: IOBuffer, done: CompletionOnceCallback) -> i32 {
        if self.delegate.borrow().is_some()
            && self.headers.borrow().is_none()
            && !self.detached.get()
        {
            let weak = self.weak_self.clone();
            self.on_body.replace(Some(Box::new(move |err| {
                if err != base::OK {
                    done(err);
                    return;
                }
                let s = weak.upgrade().expect("the stream is alive");
                done(s.read_async(buf, unexpected_completion()));
            })));
            return base::ERR_IO_PENDING;
        }
        let mut body = self.body.borrow_mut();
        let n = buf.len().min(body.len());
        buf.with_mut(|buf| buf[..n].copy_from_slice(&body[..n]));
        body.drain(..n);
        n as i32
    }

    fn write_async(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        if self.detached.get() {
            return base::ERR_SOCKET_NOT_CONNECTED;
        }
        self.written.borrow_mut().extend_from_slice(&buf.to_vec());
        buf.len() as i32
    }

    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        base::OK
    }
}

impl StreamSocket for TestStream {
    fn close(&self) {
        self.on_body.take();
        self.detached.set(true);
        if let Some(on_close) = &*self.on_close.borrow() {
            on_close();
        }
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
}

impl spdy::ClientStream for TestStream {
    fn set_delegate(&self, delegate: Option<Weak<dyn spdy::StreamDelegate>>) {
        self.delegate.replace(delegate);
    }
    fn fail_pending_read(&self, status: i32) {
        let cb = self.on_body.take();
        if let Some(cb) = cb {
            cb(status);
        }
    }
    fn set_priority(&self, priority: spdy::Priority) -> i32 {
        self.req_priority.set(priority);
        base::OK
    }
    fn send_request_headers(&self, headers: HttpHeaderBlock, end_stream: bool) -> i32 {
        self.req_headers
            .replace(headerblock::consolidated(&headers));
        self.req_end_stream.set(end_stream);
        base::ERR_IO_PENDING
    }
    fn is_closed(&self) -> bool {
        self.detached.get()
    }
    fn is_open(&self) -> bool {
        !self.detached.get() && !self.half_closed.get()
    }
    fn read_buffer_empty(&self) -> bool {
        !self.buffered.get()
    }
}

impl TestStream {
    /// Go: setupSession.
    pub(super) fn new() -> Rc<TestStream> {
        Rc::new_cyclic(|weak_self| TestStream {
            weak_self: weak_self.clone(),
            headers: RefCell::new(None),
            delegate: RefCell::new(None),
            on_body: RefCell::new(None),
            on_close: RefCell::new(None),
            body: RefCell::new(Vec::new()),
            written: RefCell::new(Vec::new()),
            detached: Cell::new(false),
            half_closed: Cell::new(false),
            buffered: Cell::new(false),
            req_headers: RefCell::new(Headers::new()),
            req_priority: Cell::new(spdy::DEFAULT_PRIORITY),
            req_end_stream: Cell::new(false),
        })
    }

    pub(super) fn set_reply(&self, headers: &[(&str, &str)]) {
        self.headers.replace(Some(headerblock::headers(headers)));
    }

    fn stream_delegate(&self) -> Rc<dyn spdy::StreamDelegate> {
        let delegate = self.delegate.borrow().clone();
        delegate
            .expect("no stream delegate")
            .upgrade()
            .expect("the stream delegate is gone")
    }

    fn run_on_body(&self) {
        let cb = self.on_body.take();
        if let Some(cb) = cb {
            cb(base::OK);
        }
    }

    pub(super) fn headers_sent(&self) {
        self.stream_delegate().on_headers_sent();
    }

    /// Go: deliverHeaders(headers, nil).
    pub(super) fn deliver_headers(&self, headers: &[(&str, &str)]) {
        self.set_reply(headers);
        let block = headerblock::new(&headerblock::headers(headers));
        self.stream_delegate().on_headers_received(&block);
        self.run_on_body();
    }

    /// Go: deliverHeaders(nil, err).
    pub(super) fn deliver_error(&self, err: i32) {
        self.headers.replace(None);
        self.detached.set(true);
        self.stream_delegate().on_close(err);
        self.run_on_body();
    }

    pub(super) fn run_connect(&self, socket: &SpdyProxyClientSocket) -> i32 {
        let rv = Rc::new(Cell::new(base::ERR_IO_PENDING));
        let result = rv.clone();
        let err = socket.connect(Box::new(move |err| {
            assert_eq!(
                result.get(),
                base::ERR_IO_PENDING,
                "duplicate CONNECT completion"
            );
            result.set(err);
        }));
        if err != base::ERR_IO_PENDING {
            return err;
        }
        self.headers_sent();
        if self.headers.borrow().is_some() {
            let headers = headerblock::new(self.headers.borrow().as_ref().unwrap());
            self.stream_delegate().on_headers_received(&headers);
            self.run_on_body();
        }
        rv.get()
    }

    /// Go: (*testSession).connect. The job's own completion step maps the
    /// result and passes the socket on.
    pub(super) fn connect(
        self: &Rc<Self>,
        session: &Rc<NetworkSession>,
        endpoint: base::HostPortPair,
    ) -> Result<Rc<dyn StreamSocket>, i32> {
        let params = session.create_proxy_params(
            endpoint,
            session.context.chain.length() - 1,
            &base::NetworkAnonymizationKey::default(),
        );
        let j = HttpProxyConnectJob::new(
            session,
            params,
            socket::ConnectState::new(),
            Box::new(|_, rv| panic!("the job completed with {rv}")),
        );
        let h2 = SpdyProxyClientSocket::new(
            self.clone(),
            j.params.proxy_chain.clone(),
            j.params.proxy_chain_index,
            j.params.endpoint.clone(),
            j.http_auth_controller.clone(),
            session.context.proxy_delegate.clone(),
        );
        j.transport_socket.replace(Some(h2.clone()));
        let err = self.run_connect(&h2);
        assert_ne!(err, base::ERR_IO_PENDING, "CONNECT did not complete");
        let (result, cb) = result_cell();
        j.connect_job.delegate.replace(Some(cb));
        j.next_state
            .set(HttpProxyConnectState::HttpProxyConnectComplete);
        j.on_io_complete(err);
        // The job is only used for this step.
        j.callback.take();
        let err = result.get().expect("the job did not complete");
        if err != base::OK {
            let transport_socket = j.transport_socket.take();
            if let Some(transport_socket) = transport_socket {
                transport_socket.close();
            }
            return Err(err);
        }
        Ok(j.connect_job.pass_socket().expect("no socket"))
    }
}

#[test]
fn test_proxy_client_socket_state() {
    for status in ["200", "403"] {
        let st = TestStream::new();
        let p = test_proxy(&inline_runner(), &Rc::default());
        let socket = new_spdy_socket(&p, &st);
        let check = |connected, idle| {
            assert_eq!(
                (socket.is_connected(), socket.is_connected_and_idle()),
                (connected, idle),
                "status {status}"
            );
        };
        check(false, false);
        st.set_reply(&[(":status", status)]);
        let err = st.run_connect(&socket);
        if status == "200" {
            assert_eq!(err, base::OK);
            check(true, true);
            st.buffered.set(true);
            check(true, false);
            st.buffered.set(false);
            st.half_closed.set(true);
            check(true, false);
            st.half_closed.set(false);
            st.detached.set(true);
            check(false, false);
            st.detached.set(false);
        } else {
            assert_eq!(err, base::ERR_TUNNEL_CONNECTION_FAILED);
            check(false, false);
        }
        socket.close();
        check(false, false);
    }
}

#[test]
fn test_spdy_proxy_client_socket() {
    let d = Rc::new(TestDelegate {
        tunnel: request_headers(&[
            ("padding", "a"),
            ("x-user", "b"),
            ("HOST", "drop"),
            ("connection", "c"),
            ("Transfer-Encoding", "x"),
            ("padding-type-request", "1, 0"),
        ]),
        preamble: request_headers(&[
            ("_method", "GET"),
            ("_path", "/scripts/app.js"),
            ("priority", "u=2"),
        ]),
        ..Default::default()
    });
    let p = test_proxy(&inline_runner(), &d);
    let st = TestStream::new();
    st.set_reply(&[(":status", "200"), ("location", "a\x00b")]);
    let err = st.connect(&p, endpoint()).err();
    assert_eq!(
        *st.req_headers.borrow(),
        headerblock::headers(&[
            (":method", "CONNECT"),
            (":authority", "[2001:db8::1]:443"),
            ("padding", "a"),
            ("x-user", "b"),
            ("padding-type-request", "1, 0"),
            ("proxy-authorization", "Basic dGVzdDpwYXNz"),
        ])
    );
    assert!(!st.req_end_stream.get());
    assert_eq!(st.req_priority.get(), spdy::Priority::Lowest);
    assert_eq!(err, Some(base::ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION));
    d.check_calls(&p.context.chain, -1, false);

    let st = TestStream::new();
    st.set_reply(&[
        (":status", "404"),
        ("content-encoding", "br, gzip\x00deflate"),
    ]);
    let conn = st.connect(&p, host_port("preamble", 2));
    let headers = st.req_headers.borrow().clone();
    assert!(st.req_end_stream.get());
    assert_eq!(st.req_priority.get(), spdy::Priority::Low);
    assert_eq!(headers.len(), 5, "{headers:?}");
    assert_eq!(headerblock::get(&headers, b":authority"), b"proxy.test");
    assert_eq!(headerblock::get(&headers, b":path"), b"/scripts/app.js");
    assert_eq!(headerblock::get(&headers, b"proxy-authorization"), b"");
    d.check_calls(&p.context.chain, 2, true);
    let conn = conn.expect("a preamble accepts any status");
    let h = d.result.borrow().clone().expect("no preamble response");
    assert_eq!(h.status_code, 404);
    assert_eq!(
        h.header_values_for_test("Content-Encoding").join(&b';'),
        b"br;gzip;deflate"
    );
    conn.close();
}

#[test]
fn test_fast_open() {
    for status in [200, 403, 0] {
        let st = TestStream::new();
        let d = TestDelegate::fast_open();
        let p = test_proxy(&inline_runner(), &d);
        let conn = st.connect(&p, endpoint()).expect("Fast Open");
        assert!(d.result.borrow().is_none());
        assert_eq!(
            headerblock::get(&st.req_headers.borrow(), b"fastopen"),
            b"",
            "{:?}",
            st.req_headers
        );
        assert!(
            conn.is_connected() && conn.is_connected_and_idle(),
            "Fast Open failed to open before response headers"
        );
        if status == 0 {
            conn.close();
            assert!(st.detached.get());
            continue;
        }
        assert_eq!(write_now(&*conn, b"early"), 5);
        assert_eq!(*st.written.borrow(), b"early");
        st.body.replace(b"reply".to_vec());
        let buf = IOBuffer::new(8);
        let calls = Rc::new(RefCell::new(Vec::new()));
        let c = calls.clone();
        let rv = conn.read_async(buf.clone(), Box::new(move |rv| c.borrow_mut().push(rv)));
        assert!(
            rv == base::ERR_IO_PENDING
                && calls.borrow().is_empty()
                && *st.body.borrow() == b"reply",
            "unverified response body reached the tunnel: {rv}"
        );
        st.deliver_headers(&[(":status", &status.to_string())]);
        if status == 403 {
            assert_eq!(*calls.borrow(), [base::ERR_TUNNEL_CONNECTION_FAILED]);
            assert_eq!(*st.body.borrow(), b"reply");
        } else {
            assert_eq!(*calls.borrow(), [5]);
            assert_eq!(buf.slice(..5).to_vec(), b"reply");
        }
        assert_eq!(
            (conn.is_connected(), conn.is_connected_and_idle()),
            (status == 200, status == 200),
            "connection state after Fast Open reply {status}"
        );
        conn.close();
        d.check_calls(&p.context.chain, -1, true);
    }
}

#[test]
fn test_missing_preamble_fields_never_write_headers() {
    for fields in [("_method", "GET"), ("_path", "/")] {
        let st = TestStream::new();
        let d = Rc::new(TestDelegate {
            preamble: request_headers(&[fields]),
            ..Default::default()
        });
        let p = test_proxy(&inline_runner(), &d);
        let err = st.connect(&p, host_port("preamble", 1)).err();
        assert_eq!(err, Some(base::ERR_INVALID_ARGUMENT), "{fields:?}");
        assert!(st.req_headers.borrow().is_empty(), "{fields:?}");
    }
}

#[test]
fn test_request_headers_iterator() {
    for headers in [
        RequestHeaders::new(),
        request_headers(&[("One", "1"), ("Two", "2")]),
    ] {
        let mut it = RequestHeadersIterator::new(&headers);
        for h in &headers.0 {
            assert!(it.get_next(), "header mismatch: {h:?}");
            assert_eq!(it.name(), h.name);
            assert_eq!(it.value(), h.value);
        }
        assert!(
            !it.get_next() && !it.get_next(),
            "iterator advanced after end"
        );
    }
}
