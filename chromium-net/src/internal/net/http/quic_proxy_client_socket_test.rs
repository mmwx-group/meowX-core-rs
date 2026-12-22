// Rust translation of naiveproxy-go e610e492 internal/net/http/proxy_client_socket_test.go
// and proxy_fastopen_test.go: the tests of the QUIC proxy socket, and the QUIC
// half of the tables which they share with HTTP/2. The other halves are in
// proxy_client_socket_test.rs and proxy_fastopen_test.rs.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::http_auth_cache_test::{test_auth_credentials, test_auth_origin};
use super::http_proxy_connect_job_test::{test_chain, test_context, UnexpectedFactory};
use super::proxy_client_socket_test::{
    endpoint, host_port, inline_runner, read_now, request_headers, unexpected_completion, write_now,
};
use super::*;
use crate::internal::net::base::{self, CompletionOnceCallback, IOBuffer, StreamSocket};
use crate::internal::net::{socket, spdy};
use crate::internal::quiche::common::{Headers, HttpHeaderBlock};
use crate::internal::testutil::{headerblock, result_cell};
use crate::internal::url;

type DelegateCall = (base::ProxyChain, usize, i32);

/// Go: testDelegate.
#[derive(Default)]
struct TestDelegate {
    before: RefCell<Option<DelegateCall>>,
    after: RefCell<Option<DelegateCall>>,
    tunnel: RequestHeaders,
    preamble: RequestHeaders,
    result: RefCell<Option<Rc<ResponseHeaders>>>,
}

impl TestDelegate {
    fn fast_open() -> Rc<TestDelegate> {
        Rc::new(TestDelegate { tunnel: request_headers(&[("fastopen", "1")]), ..Default::default() })
    }

    fn check_calls(&self, chain: &base::ProxyChain, preamble_index: i32, received: bool) {
        let before = Some((chain.clone(), chain.length() - 1, preamble_index));
        assert!(*self.before.borrow() == before);
        assert!(*self.after.borrow() == if received { before } else { None });
    }

    fn status_code(&self) -> Option<i32> {
        self.result.borrow().as_ref().map(|h| h.status_code as i32)
    }
}

impl ProxyDelegate for TestDelegate {
    fn on_before_tunnel_request(&self, chain: &base::ProxyChain, index: usize) -> Result<RequestHeaders, i32> {
        self.before.replace(Some((chain.clone(), index, -1)));
        Ok(self.tunnel.clone())
    }
    fn on_tunnel_headers_received(&self, chain: &base::ProxyChain, index: usize, h: &ResponseHeaders) -> i32 {
        self.after.replace(Some((chain.clone(), index, -1)));
        self.result.replace(Some(Rc::new(h.clone())));
        base::OK
    }
    fn on_before_preamble_request(&self, chain: &base::ProxyChain, index: usize, i: i32, header: &mut RequestHeaders) {
        self.before.replace(Some((chain.clone(), index, i)));
        *header = self.preamble.clone();
    }
    fn on_preamble_headers_received(&self, chain: &base::ProxyChain, index: usize, i: i32, h: &Rc<ResponseHeaders>) {
        self.after.replace(Some((chain.clone(), index, i)));
        self.result.replace(Some(h.clone()));
    }
}

/// Go: testProxy with the chain of the QUIC tests.
fn test_proxy(d: &Rc<TestDelegate>) -> Rc<NetworkSession> {
    let chain = test_chain(base::ProxyScheme::SchemeQUIC, 443);
    let mut context = test_context(&inline_runner(), chain, Rc::new(UnexpectedFactory));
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

fn new_quic_socket(p: &NetworkSession, stream: &Rc<TestStream>) -> Rc<QuicProxyClientSocket> {
    let auth = AuthController::new(
        AuthTarget::AuthProxy,
        make_proxy_url(p.context.chain.last()),
        base::NetworkAnonymizationKey::default(),
        p.http_auth_cache.clone(),
        p.http_auth_handler_factory.clone(),
    );
    let chain = p.context.chain.clone();
    let index = chain.length() - 1;
    QuicProxyClientSocket::new(stream.clone(), chain, index, endpoint(), auth, p.context.proxy_delegate.clone())
}

/// Go: testStream and testSession. The HTTP/3 stream below a proxy socket,
/// with the request which it was given.
struct TestStream {
    weak_self: Weak<TestStream>,
    headers: RefCell<Option<Headers>>,
    on_headers: RefCell<Option<spdy::HeadersCallback>>,
    on_body: RefCell<Option<CompletionOnceCallback>>,

    on_close: RefCell<Option<Box<dyn Fn()>>>,
    body: RefCell<Vec<u8>>,
    written: RefCell<Vec<u8>>,
    detached: Cell<bool>,
    buffered: Cell<bool>,

    req_headers: RefCell<Headers>,
    req_priority: Cell<spdy::Priority>,
    req_end_stream: Cell<bool>,
}

impl spdy::QUICClientStream for TestStream {
    fn set_priority(&self, priority: spdy::Priority) -> i32 {
        self.req_priority.set(priority);
        base::OK
    }
    fn is_open(&self) -> bool {
        !self.detached.get()
    }
    fn has_bytes_to_read(&self) -> bool {
        self.buffered.get()
    }
    fn write_headers(&self, headers: HttpHeaderBlock, fin: bool) -> i32 {
        self.req_headers.replace(headerblock::consolidated(&headers));
        self.req_end_stream.set(fin);
        base::OK
    }
    fn read_initial_headers(&self, callback: spdy::HeadersCallback) -> (Option<HttpHeaderBlock>, i32) {
        if let Some(headers) = &*self.headers.borrow() {
            return (Some(headerblock::new(headers)), base::OK);
        }
        let previous = self.on_headers.replace(Some(callback));
        assert!(previous.is_none(), "second ReadInitialHeaders while pending");
        (None, base::ERR_IO_PENDING)
    }
    fn read_body(&self, buf: IOBuffer, done: CompletionOnceCallback) -> i32 {
        if self.on_headers.borrow().is_some() {
            let weak = self.weak_self.clone();
            self.on_body.replace(Some(Box::new(move |err| {
                if err != base::OK {
                    done(err);
                    return;
                }
                let s = weak.upgrade().expect("the stream is alive");
                done(s.read_body(buf, unexpected_completion()));
            })));
            return base::ERR_IO_PENDING;
        }
        let mut body = self.body.borrow_mut();
        let n = buf.len().min(body.len());
        buf.with_mut(|buf| buf[..n].copy_from_slice(&body[..n]));
        body.drain(..n);
        n as i32
    }
    fn cancel_read_body(&self) {
        self.on_body.take();
    }
    fn write_stream_data(&self, data: IOBuffer, _: bool, _: CompletionOnceCallback) -> i32 {
        if self.detached.get() {
            return base::ERR_SOCKET_NOT_CONNECTED;
        }
        self.written.borrow_mut().extend_from_slice(&data.to_vec());
        base::OK
    }
    fn close_write(&self) -> i32 {
        base::OK
    }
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

impl TestStream {
    /// Go: setupSession.
    fn new() -> Rc<TestStream> {
        Rc::new_cyclic(|weak_self| TestStream {
            weak_self: weak_self.clone(),
            headers: RefCell::default(),
            on_headers: RefCell::default(),
            on_body: RefCell::default(),
            on_close: RefCell::default(),
            body: RefCell::default(),
            written: RefCell::default(),
            detached: Cell::default(),
            buffered: Cell::default(),
            req_headers: RefCell::new(Headers::new()),
            req_priority: Cell::new(spdy::DEFAULT_PRIORITY),
            req_end_stream: Cell::default(),
        })
    }

    fn set_reply(&self, headers: &[(&str, &str)]) {
        self.headers.replace(Some(headerblock::headers(headers)));
    }

    fn req_header(&self, name: &str) -> Vec<u8> {
        headerblock::get(&self.req_headers.borrow(), name.as_bytes()).to_vec()
    }

    /// Go: deliverHeaders. The error stands for a nil block.
    fn deliver_headers(&self, reply: Result<&[(&str, &str)], i32>) {
        let done = self.on_headers.take().expect("no pending ReadInitialHeaders");
        match reply {
            Ok(headers) => {
                self.set_reply(headers);
                done(Some(headerblock::new(&headerblock::headers(headers))), base::OK);
            }
            Err(err) => {
                self.headers.replace(None);
                done(None, err);
            }
        }
        let cb = self.on_body.take();
        if let Some(cb) = cb {
            cb(base::OK);
        }
    }

    /// Go: (*testSession).connect. The job's own completion step maps the
    /// result and passes the socket on.
    fn connect(
        self: &Rc<Self>,
        session: &Rc<NetworkSession>,
        endpoint: base::HostPortPair,
    ) -> Result<Rc<dyn StreamSocket>, i32> {
        let params = session.create_proxy_params(
            endpoint,
            session.context.chain.length() - 1,
            &base::NetworkAnonymizationKey::default(),
        );
        let state = socket::ConnectState::new();
        let unused = Box::new(|_, rv| panic!("the job completed with {rv}"));
        let j = HttpProxyConnectJob::new(session, params, state, unused);
        let q = QuicProxyClientSocket::new(
            self.clone(),
            j.params.proxy_chain.clone(),
            j.params.proxy_chain_index,
            j.params.endpoint.clone(),
            j.http_auth_controller.clone(),
            session.context.proxy_delegate.clone(),
        );
        j.transport_socket.replace(Some(q.clone()));
        let err = q.connect(unexpected_completion());
        let (result, cb) = result_cell();
        j.connect_job.delegate.replace(Some(cb));
        j.next_state.set(HttpProxyConnectState::HttpProxyConnectComplete);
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
        let p = test_proxy(&Rc::default());
        let socket = new_quic_socket(&p, &st);
        let check = |connected, idle| {
            let state = (socket.is_connected(), socket.is_connected_and_idle());
            assert_eq!(state, (connected, idle), "status {status}");
        };
        check(false, false);
        st.set_reply(&[(":status", status)]);
        let err = socket.connect(unexpected_completion());
        if status == "200" {
            assert_eq!(err, base::OK);
            check(true, true);
            st.buffered.set(true);
            check(true, false);
            st.buffered.set(false);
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
fn test_quic_proxy_connect_detached_handle() {
    let st = TestStream::new();
    st.detached.set(true);
    st.set_reply(&[(":status", "200")]);
    let d = Rc::<TestDelegate>::default();
    let result = st.connect(&test_proxy(&d), endpoint());
    assert_eq!(result.err(), Some(base::ERR_CONNECTION_CLOSED), "detached QUIC stream");
    assert!(d.result.borrow().is_none() && st.req_headers.borrow().is_empty());
}

#[test]
fn test_quic_proxy_client_socket() {
    let d = Rc::new(TestDelegate {
        tunnel: request_headers(&[
            ("padding", "a"),
            ("x-user", "b"),
            ("HOST", "drop"),
            ("connection", "c"),
            ("Transfer-Encoding", "x"),
            ("padding-type-request", "1, 0"),
        ]),
        preamble: request_headers(&[("_method", "GET"), ("_path", "/scripts/app.js"), ("priority", "u=2")]),
        ..Default::default()
    });
    let p = test_proxy(&d);
    let st = TestStream::new();
    st.set_reply(&[(":status", "200"), ("location", "a\0b")]);
    let result = st.connect(&p, endpoint());
    let want = headerblock::headers(&[
        (":method", "CONNECT"),
        (":authority", "[2001:db8::1]:443"),
        ("padding", "a"),
        ("x-user", "b"),
        ("padding-type-request", "1, 0"),
        ("proxy-authorization", "Basic dGVzdDpwYXNz"),
    ]);
    assert_eq!(*st.req_headers.borrow(), want);
    assert_eq!((st.req_end_stream.get(), st.req_priority.get()), (false, spdy::Priority::Lowest));
    assert_eq!(result.err(), Some(base::ERR_QUIC_PROTOCOL_ERROR));
    d.check_calls(&p.context.chain, -1, false);

    let st = TestStream::new();
    st.set_reply(&[(":status", "404"), ("content-encoding", "br, gzip\0deflate")]);
    let conn = st.connect(&p, host_port("preamble", 2)).unwrap();
    assert_eq!((st.req_end_stream.get(), st.req_priority.get()), (true, spdy::Priority::Low));
    assert_eq!(st.req_headers.borrow().len(), 5);
    assert_eq!(st.req_header(":authority"), b"proxy.test");
    assert_eq!(st.req_header(":path"), b"/scripts/app.js");
    assert_eq!(st.req_header("proxy-authorization"), b"");
    d.check_calls(&p.context.chain, 2, true);
    let h = d.result.borrow().clone().unwrap();
    assert_eq!(h.status_code, 404);
    assert_eq!(h.header_values_for_test("Content-Encoding"), [&b"br"[..], b"gzip", b"deflate"]);
    conn.close();
}

#[test]
fn test_fast_open() {
    for status in [200, 403, 0] {
        let st = TestStream::new();
        let d = TestDelegate::fast_open();
        let p = test_proxy(&d);
        let conn = st.connect(&p, endpoint()).expect("Fast Open");
        assert!(d.result.borrow().is_none() && st.req_header("fastopen").is_empty());
        assert!(
            conn.is_connected() && conn.is_connected_and_idle(),
            "Fast Open failed to open before response headers"
        );
        if status == 0 {
            conn.close();
            continue;
        }
        assert_eq!(write_now(&*conn, b"early"), 5);
        assert_eq!(*st.written.borrow(), b"early");
        st.body.replace(b"reply".to_vec());
        let buf = IOBuffer::new(8);
        let (result, cb) = result_cell();
        assert_eq!(conn.read_async(buf.clone(), cb), base::ERR_IO_PENDING);
        assert!(
            result.get().is_none() && *st.body.borrow() == b"reply",
            "unverified response body reached the tunnel"
        );
        st.deliver_headers(Ok(&[(":status", &status.to_string())]));
        if status == 403 {
            assert_eq!(result.get(), Some(base::ERR_TUNNEL_CONNECTION_FAILED));
            assert_eq!(*st.body.borrow(), b"reply");
        } else {
            assert_eq!(result.get(), Some(5));
            assert_eq!(buf.slice(..5).to_vec(), b"reply");
        }
        let state = (conn.is_connected(), conn.is_connected_and_idle());
        assert_eq!(state, (status == 200, status == 200), "connection state after Fast Open reply {status}");
        conn.close();
        d.check_calls(&p.context.chain, -1, true);
    }
}

#[test]
fn test_quic_fast_open_synchronous_reply() {
    for status in [200, 403, 407] {
        let st = TestStream::new();
        let d = TestDelegate::fast_open();
        let p = test_proxy(&d);
        st.set_reply(&[(":status", &status.to_string()), ("proxy-authenticate", "Basic")]);
        let result = st.connect(&p, endpoint());
        assert_eq!(d.status_code(), Some(status), "missing synchronous reply");
        match status {
            200 => {
                let conn = result.expect("synchronous success");
                assert_eq!(write_now(&*conn, b"x"), 1);
                assert_eq!(*st.written.borrow(), b"x");
                conn.close();
            }
            403 => assert_eq!(result.err(), Some(base::ERR_TUNNEL_CONNECTION_FAILED), "synchronous refusal"),
            _ => {
                assert_eq!(result.err(), Some(base::ERR_PROXY_AUTH_REQUESTED), "synchronous auth");
                let origin = url::scheme_host_port_from_url(&make_proxy_url(p.context.chain.last()));
                let key = base::NetworkAnonymizationKey::default();
                assert!(p.http_auth_cache.lookup_by_path(&origin, AuthTarget::AuthProxy, &key, "/").is_none());
            }
        }
    }
}

#[test]
fn test_missing_preamble_fields_never_write_headers() {
    for fields in [("_method", "GET"), ("_path", "/")] {
        let st = TestStream::new();
        let d = Rc::new(TestDelegate { preamble: request_headers(&[fields]), ..Default::default() });
        let result = st.connect(&test_proxy(&d), host_port("preamble", 1));
        assert_eq!(result.err(), Some(base::ERR_INVALID_ARGUMENT), "{fields:?}");
        assert!(st.req_headers.borrow().is_empty(), "{fields:?}");
    }
}

#[test]
fn test_fast_open_pending_and_late_io() {
    for (name, reply, pending) in [
        ("h3-reset", Err(base::ERR_QUIC_PROTOCOL_ERROR), base::ERR_QUIC_PROTOCOL_ERROR),
        ("h3-refusal", Ok(&[(":status", "403")][..]), base::ERR_TUNNEL_CONNECTION_FAILED),
    ] {
        let st = TestStream::new();
        let conn = st.connect(&test_proxy(&TestDelegate::fast_open()), endpoint()).expect("Fast Open");
        let (result, cb) = result_cell();
        assert_eq!(conn.read_async(IOBuffer::new(1), cb), base::ERR_IO_PENDING, "{name}");
        st.deliver_headers(reply);
        assert_eq!(result.get(), Some(pending), "{name}: pending callback");
        // The cause, without Go's ERR_SOCKET_NOT_CONNECTED (see fastopen.rs).
        assert_eq!(read_now(&*conn, 1), pending, "{name}: late Read");
        assert_eq!(write_now(&*conn, b"late"), pending, "{name}: late Write");
        assert!(st.written.borrow().is_empty(), "{name}");
        conn.close();
    }
}

#[test]
fn test_fast_open_read_headers_optional() {
    let reply = [(":status", "200")];
    // An immediate reply leaves read_headers_pending_ disengaged.
    let st = TestStream::new();
    let client = test_proxy(&TestDelegate::fast_open());
    let q = new_quic_socket(&client, &st);
    st.set_reply(&reply);
    assert_eq!(q.connect(unexpected_completion()), base::OK, "immediate QUIC reply");
    assert_eq!((q.read_headers_pending.get(), q.next_state.get()), (None, QuicProxySocketState::ConnectComplete));
    st.headers.replace(None);
    // The first asynchronous completion sets the contained bool to false.
    // Another callback still sees the optional, even though its value is false.
    let q = new_quic_socket(&client, &st);
    assert_eq!(q.connect(unexpected_completion()), base::OK, "pending QUIC reply");
    assert_eq!(q.read_headers_pending.get(), Some(true));
    st.deliver_headers(Ok(&reply));
    assert_eq!((q.err.get(), q.read_headers_pending.get()), (base::OK, Some(false)), "completed QUIC reply");
    let failure = headerblock::headers(&[(":status", "407"), ("proxy-authenticate", "Basic")]);
    q.on_read_response_headers_complete(Some(headerblock::new(&failure)), base::OK);
    assert_eq!(
        (q.err.get(), q.next_state.get()),
        (base::ERR_PROXY_AUTH_REQUESTED, QuicProxySocketState::Disconnected),
        "late QUIC authentication"
    );
}

// A stream can synchronously reenter the proxy socket during teardown.
#[test]
fn test_fast_open_reject_before_stream_close() {
    let st = TestStream::new();
    let conn = st.connect(&test_proxy(&TestDelegate::fast_open()), endpoint()).expect("Fast Open");
    let closes = Rc::new(Cell::new(0));
    let (count, reentered) = (closes.clone(), Rc::downgrade(&conn));
    st.on_close.replace(Some(Box::new(move || {
        count.set(count.get() + 1);
        let conn = reentered.upgrade().expect("the socket is closing");
        assert_eq!(read_now(&*conn, 4), base::ERR_TUNNEL_CONNECTION_FAILED);
        assert_eq!(write_now(&*conn, b"late"), base::ERR_TUNNEL_CONNECTION_FAILED);
    })));
    st.deliver_headers(Ok(&[(":status", "403")]));
    assert_eq!(closes.get(), 0, "CONNECT refusal closed the stream before Disconnect");
    conn.close();
    assert_eq!(closes.get(), 1);
}
