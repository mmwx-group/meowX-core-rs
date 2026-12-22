// Rust translation of naiveproxy-go internal/net/ssl/ssl_client_socket_impl_test.go (e610e492).
//
// Rust-only file name, see ssl_client_socket_impl_native_io.rs. The tests
// share one thread with the network sequence, so an awaited operation takes
// the place of Go's blocking helpers.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::Rc;

use super::reference_test::*;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl::{self as bssl, Error};
use crate::internal::net::base::*;
pub(super) use crate::internal::testutil::{await_rv, settle};
use crate::internal::testutil::{on_sequence, result_cell};

/// Begin the second half of Connect with a preconfigured test SSL.
pub(super) async fn connect_and_wait(c: &Rc<SslClientSocketImpl>) -> i32 {
    await_rv(|callback| {
        *c.connect_callback.borrow_mut() = Some(callback);
        c.with_tls(|tls| tls.set_connect_state());
        c.next_handshake_state.set(HandshakeState::StateHandshake);
        c.on_handshake_io_complete(Ok(()));
        ERR_IO_PENDING
    })
    .await
}

/// These socket tests drive the posted task and each transport callback in
/// a controlled order, just as the Chromium test fixture does.
pub(super) async fn connect_without_automatic_peek(c: &Rc<SslClientSocketImpl>) -> i32 {
    c.disable_post_handshake_peek_for_testing.set(true);
    let rv = connect_and_wait(c).await;
    c.disable_post_handshake_peek_for_testing.set(false);
    rv
}

/// Go: `connectForTest`, which lets the posted peek run as well.
pub(super) async fn connect_for_test(c: &Rc<SslClientSocketImpl>) -> i32 {
    let rv = await_rv(|callback| c.connect(callback)).await;
    settle().await;
    rv
}

pub(super) async fn read(c: &Rc<SslClientSocketImpl>, size: usize) -> i32 {
    await_rv(|callback| c.read_async(IOBuffer::new(size), callback)).await
}

/// Go: `io.ReadFull`.
pub(super) async fn read_full(c: &Rc<SslClientSocketImpl>, size: usize) -> Vec<u8> {
    let buf = IOBuffer::new(size);
    let mut offset = 0;
    while offset < size {
        let rv = await_rv(|callback| c.read_async(buf.slice(offset..), callback)).await;
        assert!(rv > 0, "read failed after {offset} of {size} bytes: {rv}");
        offset += rv as usize;
    }
    buf.to_vec()
}

/// Go: `io.ReadAll`.
pub(super) async fn read_all(c: &Rc<SslClientSocketImpl>) -> Result<Vec<u8>, NetError> {
    let buf = IOBuffer::new(1 << 16);
    let mut out = Vec::new();
    loop {
        match await_rv(|callback| c.read_async(buf.clone(), callback)).await {
            0 => return Ok(out),
            n if n > 0 => out.extend(buf.slice(..n as usize).to_vec()),
            rv => return Err(rv),
        }
    }
}

pub(super) async fn write(c: &Rc<SslClientSocketImpl>, data: &[u8]) -> i32 {
    await_rv(|callback| c.write_async(IOBuffer::from_slice(data), callback)).await
}

pub(super) async fn close_write(c: &Rc<SslClientSocketImpl>) -> i32 {
    await_rv(|callback| c.close_write_async(callback)).await
}

pub(super) fn server_name(host: &str) -> HostPortPair {
    HostPortPair { host: host.to_string(), port: 443 }
}

/// Reproduces the proxy connect-job inputs in socket-level tests.
pub(super) fn test_socket_config(c: &NativeClientContext, require_http11: bool) -> SocketConfig {
    let mut cfg = SocketConfig {
        alpn_protos: vec!["h2".to_string(), "http/1.1".to_string()],
        application_settings: [("h2".to_string(), Vec::new())].into(),
        ..Default::default()
    };
    if require_http11 {
        cfg.alpn_protos = vec!["http/1.1".to_string()];
    }
    if c.should_advertise_trust_anchor_ids() {
        cfg.trust_anchor_ids = c.select_all_trust_anchor_ids();
    }
    cfg
}

/// Retains the exact SSL and SSL_CONFIG produced by Init. Tests may observe
/// verification and tickets before starting the socket handshake.
pub(super) fn tls_config(
    c: &Rc<NativeClientContext>,
    conn: Option<HostConn>,
    host: &str,
    port: u16,
    require_http11: bool,
) -> Rc<SslClientSocketImpl> {
    let conn = conn.map(|conn| HostStream::new(conn, &c.runner) as Rc<dyn TransportSocket>);
    tls_config_with(c, conn, host, port, require_http11)
}

pub(super) fn tls_config_with(
    c: &Rc<NativeClientContext>,
    conn: Option<Rc<dyn TransportSocket>>,
    host: &str,
    port: u16,
    require_http11: bool,
) -> Rc<SslClientSocketImpl> {
    let server = HostPortPair { host: host.to_string(), port };
    let s = SslClientSocketImpl::new(c, conn, server, test_socket_config(c, require_http11));
    s.init(client_ssl_context().unwrap()).unwrap();
    s
}

/// Go: `new(ClientContext)`, which has neither a verifier nor a cache.
pub(super) fn new_socket(
    runner: &Rc<SingleThreadTaskRunner>,
    conn: Option<Rc<dyn TransportSocket>>,
) -> Rc<SslClientSocketImpl> {
    let context = NativeClientContext::new_with(runner, None, None, |c| c.cache = None);
    SslClientSocketImpl::new(&context, conn, HostPortPair::default(), SocketConfig::default())
}

pub(super) struct PendingSocketWrite {
    pub(super) data: IOBuffer,
    pub(super) complete: CompletionOnceCallback,
}

/// Go: scriptedSocket, readyTransport, heldWriteTransport and traceWriter.
///
/// The handshake uses an ordinary stream. Afterwards the test takes complete
/// encrypted records from that same stream and controls when they become
/// synchronously readable. Without a stream the test controls everything.
#[derive(Default)]
pub(super) struct ReadyTransport {
    pub(super) conn: Option<Rc<HostStream>>,
    pub(super) control: Cell<bool>,
    pub(super) eof: Cell<bool>,
    pub(super) data: RefCell<Vec<u8>>,
    pub(super) waiting: RefCell<VecDeque<CompletionOnceCallback>>,
    pub(super) reads: Cell<usize>,

    pub(super) hold_writes: Cell<bool>,
    pub(super) writes: RefCell<VecDeque<PendingSocketWrite>>,
    pub(super) write_err: Cell<Option<NetError>>,
    pub(super) async_write_socket: Cell<bool>,
    pub(super) closes: Cell<usize>,
}

impl ReadyTransport {
    pub(super) fn new(conn: HostConn, runner: &Rc<SingleThreadTaskRunner>) -> Rc<ReadyTransport> {
        Rc::new(ReadyTransport { conn: Some(HostStream::new(conn, runner)), ..Default::default() })
    }

    /// Completes reads and writes only when the test delivers a socket event.
    pub(super) fn scripted() -> Rc<ReadyTransport> {
        let raw = ReadyTransport::default();
        raw.control.set(true);
        raw.hold_writes.set(true);
        Rc::new(raw)
    }

    pub(super) fn set(&self, control: bool, data: &[u8]) {
        self.control.set(control);
        *self.data.borrow_mut() = data.to_vec();
    }

    pub(super) fn finish(&self, data: &[u8]) {
        self.set(true, data);
        self.eof.set(true);
    }

    pub(super) async fn waiting(&self) -> CompletionOnceCallback {
        wait_socket_event(&self.waiting).await
    }

    pub(super) async fn write(&self) -> PendingSocketWrite {
        wait_socket_event(&self.writes).await
    }

    /// Reads one record below TLS.
    pub(super) async fn read_raw_tls_record(&self) -> Vec<u8> {
        let conn = self.conn.as_ref().unwrap();
        let mut record = Vec::new();
        for size in [5, 0] {
            let size = if size == 0 { u16::from_be_bytes([record[3], record[4]]) as usize } else { size };
            let buf = IOBuffer::new(size);
            let mut offset = 0;
            while offset < size {
                let rv = await_rv(|callback| conn.read_async(buf.slice(offset..), callback)).await;
                assert!(rv > 0, "peer record: {rv}");
                offset += rv as usize;
            }
            record.extend(buf.to_vec());
        }
        record
    }

    pub(super) async fn read_tls_record(&self) -> Vec<u8> {
        let record = self.read_raw_tls_record().await;
        assert_eq!(record[0], 23, "expected encrypted TLS 1.3 record");
        record
    }
}

pub(super) async fn wait_socket_event<T>(events: &RefCell<VecDeque<T>>) -> T {
    for _ in 0..200 {
        if let Some(event) = events.borrow_mut().pop_front() {
            return event;
        }
        tokio::task::yield_now().await;
    }
    panic!("socket operation did not start");
}

impl AsyncStream for ReadyTransport {
    fn read_async(&self, _: IOBuffer, _: CompletionOnceCallback) -> i32 {
        unreachable!("the BIO only uses ReadIfReady")
    }

    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if let Some(err) = self.write_err.get() {
            return err;
        }
        if !self.hold_writes.get() {
            return self.conn.as_ref().unwrap().write_async(buf, callback);
        }
        self.writes.borrow_mut().push_back(PendingSocketWrite { data: buf, complete: callback });
        ERR_IO_PENDING
    }

    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        unreachable!("the BIO does not shut the transport down")
    }
}

impl StreamSocket for ReadyTransport {
    fn close(&self) {
        self.closes.set(self.closes.get() + 1);
        if let Some(conn) = &self.conn {
            conn.close();
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.conn.as_ref()?.remote_addr()
    }

    fn is_connected(&self) -> bool {
        !self.eof.get() || !self.data.borrow().is_empty()
    }

    fn is_connected_and_idle(&self) -> bool {
        !self.eof.get() && self.data.borrow().is_empty()
    }
}

impl TransportSocket for ReadyTransport {
    fn read_if_ready(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if !self.control.get() {
            return TransportSocket::read_if_ready(&**self.conn.as_ref().unwrap(), buf, callback);
        }
        self.reads.set(self.reads.get() + 1);
        let mut data = self.data.borrow_mut();
        if data.is_empty() {
            if self.eof.get() {
                return 0;
            }
            self.waiting.borrow_mut().push_back(callback);
            return ERR_IO_PENDING;
        }
        let n = buf.copy_from(&data);
        data.drain(..n);
        n as i32
    }

    fn is_async_write_socket(&self) -> bool {
        self.async_write_socket.get()
    }
}

pub(super) type Raw = Rc<ReadyTransport>;

fn naive_client(runner: &Rc<SingleThreadTaskRunner>) -> Rc<NativeClientContext> {
    NativeClientContext::new(runner, Some(new_naive_config_service()), None)
}

fn init(c: &SslClientSocketImpl) -> Result<(), Error> {
    c.init(client_ssl_context().unwrap())
}

fn requested_trust_anchors(c: &SslClientSocketImpl) -> Option<Vec<u8>> {
    c.with_tls(|tls| tls.config_mut().unwrap().requested_trust_anchors.clone())
}

#[tokio::test]
async fn test_ssl_client_socket_init() {
    on_sequence(|runner| async move {
        let ctx = naive_client(&runner);
        let too_long = "a".repeat(256);
        for name in ["", "proxy\0.test", &too_long] {
            let s = SslClientSocketImpl::new(&ctx, None, server_name(name), test_socket_config(&ctx, false));
            assert_eq!(init(&s), Err(Error::Net(ERR_UNEXPECTED)), "bad SNI {name:?}");
            assert_eq!(ctx.cache.as_ref().unwrap().borrow().lookups_since_flush, 0);
        }
        for (host, sni) in [
            ("proxy.test", "proxy.test"),
            ("%31.2.3.4", "%31.2.3.4"),
            ("127.0.0.1", ""),
            ("127.1", ""),
            ("0x7f000001", ""),
            ("2001:db8::1", ""),
        ] {
            tls_config(&ctx, None, host, 443, false).with_tls(|tls| assert_eq!(tls.server_name(), sni, "{host}"));
        }
        assert_eq!(serialize_next_protos(&test_socket_config(&ctx, true).alpn_protos), b"\x08http/1.1");
        assert_eq!(serialize_next_protos(&test_socket_config(&ctx, false).alpn_protos), b"\x02h2\x08http/1.1");

        let ctx = NativeClientContext::new(&runner, None, None);
        assert_eq!(requested_trust_anchors(&tls_config(&ctx, None, "proxy.test", 443, false)), None);
        let truncated = |c: &mut NativeClientContext| c.ssl_context_config.trust_anchor_ids = vec![2, 9];
        let ctx = NativeClientContext::new_with(&runner, None, None, truncated);
        let s = SslClientSocketImpl::new(&ctx, None, server_name("proxy.test"), test_socket_config(&ctx, false));
        assert_eq!(init(&s), Err(Error::Net(ERR_UNEXPECTED)), "truncated trust anchor IDs");
    })
    .await;
}

#[tokio::test]
async fn test_ssl_client_socket_connection_state() {
    on_sequence(|runner| async move {
        let raw = ReadyTransport::scripted();
        let c = new_socket(&runner, Some(raw.clone()));
        let check = |stage: &str, connected: bool, idle: bool| {
            assert_eq!((c.is_connected(), c.is_connected_and_idle()), (connected, idle), "{stage}");
        };
        check("before handshake", false, false);
        c.completed_connect.set(true);
        check("connected", true, true);
        raw.set(true, &[1, 2]);
        check("readable transport", true, false);
        assert_eq!(c.bio.read(&mut [0]), Ok(1));
        check("unread ciphertext", true, false);
        assert_eq!(c.bio.read(&mut [0]), Ok(1));
        check("drained ciphertext", true, true);
        raw.finish(&[]);
        check("transport disconnected", false, false);
        *c.user_read_buf.borrow_mut() = Some(IOBuffer::new(1));
        check("pending Read", true, false);
        *c.user_read_buf.borrow_mut() = None;
        *c.user_write_buf.borrow_mut() = Some(IOBuffer::new(1));
        check("pending Write", true, false);
        c.close();
        check("disconnected", false, false);
    })
    .await;
}

/// Every transport knows its own state here, so the errors of the BIO, which
/// Go falls back to, do not matter.
#[tokio::test]
async fn test_ssl_client_socket_observed_transport_state() {
    on_sequence(|runner| async move {
        let raw = ReadyTransport::scripted();
        let c = new_socket(&runner, Some(raw.clone()));
        c.completed_connect.set(true);
        assert_eq!(c.bio.write(&[1]), Ok(1));
        let write = raw.write().await;
        assert!(c.is_connected() && c.is_connected_and_idle(), "flushing ciphertext counted as a pending user write");
        (write.complete)(1);
        c.close();

        // The peer sends its close_notify and keeps the stream open. Then it goes away.
        let (a, b) = tokio::io::duplex(64);
        let c = new_socket(&runner, Some(HostStream::new(HostConn::new(a), &runner)));
        c.completed_connect.set(true);
        assert!(c.is_connected() && c.is_connected_and_idle());
        c.pending_read_error.set(Some(0));
        assert!(c.is_connected() && c.is_connected_and_idle(), "close_notify counted as a disconnect");
        drop(b);
        assert!(!c.is_connected() && !c.is_connected_and_idle(), "transport EOF ignored");
        c.close();
    })
    .await;
}

/// A connection to `server` on which the test controls the transport.
pub(super) async fn connect_ready(client: &Rc<NativeClientContext>, server: &TestServer) -> (Raw, Rc<SslClientSocketImpl>) {
    let raw = ReadyTransport::new(server.dial(), &client.runner);
    let c = tls_config_with(client, Some(raw.clone()), HOST, 443, false);
    assert_eq!(connect_without_automatic_peek(&c).await, OK);
    (raw, c)
}

// A failed SSL_write has a negative result in both Write and DoWriteCallback.
// Only the SSL result counts for WasEverUsed. A single record can fit in the
// BIO before a failure surfaces. Go also returns the accepted prefix.
#[tokio::test]
async fn test_first_write_usage_reference() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        let server = launch_server(&keys, &ServerSetup::tls13("h2", "coalesce+no-tickets"));
        for pending in [false, true] {
            for size in [1, 32768] {
                let client = test_client_context(&runner, &keys.cert);
                let (raw, c) = connect_ready(&client, &server).await;
                // Drain both peer records below TLS without counting a user read.
                raw.read_tls_record().await;
                raw.read_tls_record().await;
                raw.set(true, &[]);
                if pending {
                    raw.hold_writes.set(true);
                } else {
                    raw.write_err.set(Some(ERR_CONNECTION_RESET));
                }
                let (done, callback) = result_cell();
                let mut rv = c.write_async(IOBuffer::new(size), callback);
                if pending {
                    (raw.write().await.complete)(ERR_CONNECTION_RESET);
                }
                if rv == ERR_IO_PENDING {
                    rv = done.get().unwrap();
                }
                let want = if size == 1 { (1, true) } else { (ERR_CONNECTION_RESET, false) };
                assert_eq!((rv, c.was_ever_used()), want, "size {size} pending={pending}");
                c.close();
            }
        }
    })
    .await;
}

// RetryAllOperations retries both operations, then invokes the read
// callback first. A disconnect there invalidates the write callback.
#[tokio::test]
async fn test_read_if_ready_on_write_reference() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        let server = launch_server(&keys, &ServerSetup::tls13("h2", "coalesce+no-tickets"));
        for disconnect in [false, true] {
            let client = test_client_context(&runner, &keys.cert);
            let (raw, c) = connect_ready(&client, &server).await;
            read_full(&c, 14).await;
            raw.set(true, &[]);
            raw.hold_writes.set(true);
            let order = Rc::new(RefCell::new(String::new()));
            let (s, o) = (c.clone(), order.clone());
            let ready: CompletionOnceCallback = Box::new(move |rv| {
                o.borrow_mut().push('r');
                assert_eq!(rv, OK);
                assert!(s.user_read_callback.borrow().is_none() && s.user_write_callback.borrow().is_some());
                let rearm = s.read_if_ready(IOBuffer::new(14), Box::new(|_| panic!("canceled callback ran")));
                assert_eq!(rearm, ERR_IO_PENDING);
                if disconnect {
                    s.close();
                }
            });
            assert_eq!(c.read_if_ready(IOBuffer::new(14), ready), ERR_IO_PENDING);
            let wake = raw.waiting().await;
            let (s, o) = (c.clone(), order.clone());
            let on_write: CompletionOnceCallback = Box::new(move |rv| {
                o.borrow_mut().push('w');
                assert_eq!(rv, DEFAULT_OPEN_SSL_BUFFER_SIZE as i32);
                assert!(s.user_write_callback.borrow().is_none());
                assert_eq!(s.write_async(IOBuffer::from_slice(b"a"), Box::new(|_| {})), 1, "reentrant Write");
                s.close();
            });
            assert_eq!(c.write_async(IOBuffer::new(DEFAULT_OPEN_SSL_BUFFER_SIZE), on_write), ERR_IO_PENDING);
            let first = raw.write().await;
            (first.complete)(first.data.len() as i32);
            assert_eq!(*order.borrow(), if disconnect { "r" } else { "rw" });
            (raw.write().await.complete)(ERR_CONNECTION_CLOSED);
            wake(ERR_CONNECTION_CLOSED);
            c.close();
        }
    })
    .await;
}

#[tokio::test]
async fn test_disconnect_pending_tls_reference() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        let server = launch_server(&keys, &ServerSetup::tls13("h2", "coalesce+no-tickets"));
        for timeout in [false, true] {
            let client = test_client_context(&runner, &keys.cert);
            let (raw, c) = connect_ready(&client, &server).await;
            read_full(&c, 14).await;
            raw.set(true, &[]);
            raw.hold_writes.set(true);
            let (read, on_read) = result_cell();
            assert_eq!(c.read_async(IOBuffer::new(14), on_read), ERR_IO_PENDING);
            let wake = raw.waiting().await;
            let input = IOBuffer::from_vec(vec![0x36; 4 * 16384 + 1]);
            let (written, on_write) = result_cell();
            assert_eq!(c.write_async(input.clone(), on_write), ERR_IO_PENDING);
            let first = raw.write().await;
            let snapshot = first.data.to_vec();
            if timeout {
                (first.complete)(ERR_TIMED_OUT);
                assert_eq!((read.get(), written.get()), (Some(ERR_TIMED_OUT), Some(ERR_TIMED_OUT)));
                c.close();
            } else {
                c.close();
                // Plaintext can be reused immediately. The host still owns the sealed record.
                input.with_mut(|input| input.fill(0));
                assert_eq!(snapshot.len(), 16384 + 22);
                assert_eq!(first.data.to_vec(), snapshot, "close invalidated the pending transport write");
                (first.complete)(ERR_CONNECTION_CLOSED);
                assert_eq!((read.get(), written.get()), (None, None));
            }
            wake(ERR_CONNECTION_CLOSED);
            settle().await;
            assert!(raw.writes.borrow().is_empty(), "disconnected socket resubmitted ciphertext");
            assert!(c.bio.write_buffer.borrow().is_none() && c.bio.read_buffer.borrow().is_none());
        }
    })
    .await;
}

/// The peek is a task of its own. It does not run before the callback of
/// Connect has returned.
#[tokio::test]
async fn test_posted_peek_follows_connect_callback() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        let server = launch_server(&keys, &ServerSetup::tls13("http/1.1", "coalesce+no-tickets"));
        let client = test_client_context(&runner, &keys.cert);
        let conn = client.create_ssl_client_socket(server.dial(), server_name(HOST), test_socket_config(&client, false));
        let (seen, c) = (Rc::new(Cell::new(None)), conn.clone());
        let result = seen.clone();
        let on_connect = Box::new(move |rv| result.set(Some((rv, c.peek_complete.get() || c.bio.reading.get()))));
        assert_eq!(conn.connect(on_connect), ERR_IO_PENDING);
        while seen.get().is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(seen.get(), Some((OK, false)), "TLS peek ran before the nested proxy callback");
        settle().await;
        assert!(conn.peek_complete.get() && !conn.was_ever_used());
        assert_eq!(read_full(&conn, 14).await[10..], *b"next");
        conn.close();
    })
    .await;
}

/// Go holds the callback of Connect back while the test reads below TLS, so
/// that the posted peek has to wait as well. Here the test posts it.
#[tokio::test]
async fn test_posted_peek_order_reference() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        let server = launch_server(&keys, &ServerSetup::tls13("http/1.1", "coalesce+no-tickets"));
        for mode in [
            "buffered_first", "ready_first", "pending_read", "pending_ready", "cancel_ready", "posted_first",
            "deferred_eof", "close_pending",
        ] {
            posted_peek_order(&test_client_context(&runner, &keys.cert), &server, mode).await;
        }
    })
    .await;
}

async fn posted_peek_order(client: &Rc<NativeClientContext>, server: &TestServer, mode: &str) {
    let (raw, conn) = connect_ready(client, server).await;
    let released = Cell::new(false);
    let run_posted_peek = || {
        if !released.replace(true) {
            conn.post_handshake_peek();
        }
    };
    assert!(!conn.peek_complete.get() && !conn.bio.reading.get());
    let (first, second) = (raw.read_tls_record().await, raw.read_tls_record().await);
    raw.set(true, &[]);
    let (ready, callback) = result_cell();
    let buf = IOBuffer::new(64);
    let sync_read = mode == "buffered_first" || mode == "ready_first";
    let mut rv = ERR_UNEXPECTED;
    match mode {
        "deferred_eof" => {
            run_posted_peek();
            assert_eq!(close_write(&conn).await, OK);
            let eof = raw.read_tls_record().await;
            raw.set(true, &[first, second, eof].concat());
            raw.waiting().await(OK);
            assert_eq!(read(&conn, 64).await, 14);
            assert_eq!(conn.pending_read_error.get(), Some(0));
            assert_eq!(read(&conn, 64).await, 0);
            assert_eq!(conn.pending_read_error.get(), None);
            conn.close();
            return;
        }
        "buffered_first" => {
            let buf = IOBuffer::new(DEFAULT_OPEN_SSL_BUFFER_SIZE);
            let n = buf.copy_from(&first);
            conn.bio.handle_socket_read_result(buf.to_vec(), DEFAULT_OPEN_SSL_BUFFER_SIZE, n as i32);
        }
        "ready_first" => raw.set(true, &first),
        "posted_first" => {
            raw.set(true, &first);
            run_posted_peek();
        }
        "pending_read" => {
            let (done, on_read) = result_cell();
            assert_eq!(conn.read_async(buf.clone(), on_read), ERR_IO_PENDING);
            let notify = raw.waiting().await;
            run_posted_peek();
            assert!(conn.is_connected() && !conn.is_connected_and_idle(), "Read lost its pending buffer");
            raw.set(true, &first);
            notify(OK);
            rv = done.get().unwrap();
        }
        _ => {
            let scratch = IOBuffer::from_vec(vec![0xfa; 64]);
            let (canceled, on_canceled) = result_cell();
            let mut callback = Some(callback);
            let first_callback = if mode == "cancel_ready" { on_canceled } else { callback.take().unwrap() };
            assert_eq!(conn.read_if_ready(scratch.clone(), first_callback), ERR_IO_PENDING);
            let notify = raw.waiting().await;
            run_posted_peek();
            let idle = conn.is_connected() && conn.is_connected_and_idle();
            assert!(idle, "ReadIfReady callback counted as a pending user buffer");
            if mode == "close_pending" {
                assert_eq!(close_write(&conn).await, OK);
                raw.read_tls_record().await;
                assert!(conn.user_read_callback.borrow().is_some());
                conn.close();
                assert!(!conn.is_connected() && !conn.is_connected_and_idle());
                notify(OK);
                settle().await;
                assert!(conn.user_read_callback.borrow().is_none() && ready.get().is_none());
                return;
            }
            if mode == "cancel_ready" {
                assert_eq!(conn.cancel_read_if_ready(), OK);
                assert_eq!(conn.read_if_ready(scratch.clone(), callback.take().unwrap()), ERR_IO_PENDING, "rearm");
            }
            raw.set(true, &first);
            notify(OK);
            assert_eq!((ready.take(), canceled.get()), (Some(OK), None), "{mode}");
            assert!(raw.waiting.borrow().is_empty(), "repeated the socket read");
            assert_eq!(scratch.to_vec(), [0xfa; 64], "readiness callback retained the caller buffer");
        }
    }
    if mode != "pending_read" {
        rv = conn.read_if_ready(buf.clone(), Box::new(|_| panic!("unexpected readiness callback")));
    }
    assert_eq!(rv, 10, "{mode}: first record");
    check_metadata(&buf.to_vec()[..10], bssl::TLS13, 0x1301, bssl::GROUP_X25519, false);
    assert_eq!(conn.peek_complete.get(), !sync_read, "{mode}: after first read");
    // Returning from the callback only runs the posted task if
    // the first SSL_read never yielded to a pending operation.
    run_posted_peek();
    if sync_read {
        let notify = raw.waiting().await;
        raw.set(true, &second);
        notify(OK);
        assert!(conn.peek_complete.get() && !conn.bio.has_pending_read_data(), "peek did not consume the record");
        assert!(conn.is_connected_and_idle(), "SSL_peek plaintext counted as transport data");
    } else {
        raw.set(true, &second);
        assert!(!conn.is_connected_and_idle(), "socket ignored readable transport");
        conn.observe_idle_transport();
        assert!(!conn.bio.has_pending_read_data() && *raw.data.borrow() == second, "idle probe read");
    }
    assert_eq!(read_full(&conn, 4).await, b"next", "{mode}: lost second plaintext");
    assert_eq!(ready.get(), None);
    raw.set(false, &[]);
    assert_eq!(close_write(&conn).await, OK);
    assert_eq!(read(&conn, 64).await, 0);
    conn.close();
}

#[tokio::test]
async fn test_socket_usage_and_next_proto() {
    for (proto, want) in
        [("", ""), ("h2", "h2"), ("http/1.1", "http/1.1"), ("quic", "quic"), ("hq", "quic"), ("h3", ""), ("H2", "")]
    {
        assert_eq!(next_proto_from_string(proto), want, "{proto:?}");
    }
    on_sequence(|runner| async move {
        for write in [false, true] {
            let c = new_socket(&runner, None);
            *c.user_read_callback.borrow_mut() = Some(Box::new(|_| {}));
            *c.user_write_callback.borrow_mut() = Some(Box::new(|_| {}));
            c.do_read_callback(0);
            c.do_write_callback(ERR_CONNECTION_CLOSED);
            assert!(!c.was_ever_used(), "zero-byte completions counted as traffic");
            if write {
                *c.user_write_callback.borrow_mut() = Some(Box::new(|_| {}));
                c.do_write_callback(5);
            } else {
                *c.user_read_callback.borrow_mut() = Some(Box::new(|_| {}));
                c.do_read_callback(2);
            }
            assert!(c.was_ever_used(), "write={write}: completed data lost");
        }
    })
    .await;
}

#[tokio::test]
async fn test_connect_job_supplies_ssl_config() {
    on_sequence(|runner| async move {
        let c = naive_client(&runner);
        let mut cfg = test_socket_config(&c, false);
        assert!(c.should_advertise_trust_anchor_ids() && !cfg.trust_anchor_ids.is_empty(), "missing trust anchor IDs");
        cfg.trust_anchor_ids[0] ^= 1;
        assert_ne!(c.select_all_trust_anchor_ids(), cfg.trust_anchor_ids, "socket changed the configuration service");
        cfg.trust_anchor_ids.clear();
        let s = SslClientSocketImpl::new(&c, None, server_name("proxy.example"), cfg.clone());
        assert_eq!(init(&s), Ok(()));
        assert_eq!(requested_trust_anchors(&s), None, "socket reselected trust anchors");
        for (min, max, want) in [
            (bssl::TLS13, bssl::TLS13, Ok(())),
            (0x0302, bssl::TLS13, Err(Error::Net(ERR_UNEXPECTED))),
            (bssl::TLS12, 0x7777, Err(Error::Net(ERR_UNEXPECTED))),
        ] {
            let c = NativeClientContext::new_with(&runner, Some(new_naive_config_service()), None, |c| {
                c.ssl_context_config.version_min = min;
                c.ssl_context_config.version_max = max;
            });
            let s = SslClientSocketImpl::new(&c, None, server_name("proxy.example"), cfg.clone());
            assert_eq!(init(&s), want, "versions {min:#x} {max:#x}");
            if want.is_ok() {
                let bounds = s.with_tls(|tls| tls.config_mut().map(|cfg| (cfg.min_version, cfg.max_version)));
                assert_eq!(bounds, Some((min, max)), "ignored version bounds");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn test_tcp_shared_ssl_context() {
    on_sequence(|runner| async move {
        let client = naive_client(&runner);
        let first = tls_config(&client, None, "one.example", 443, false);
        first.with_tls(|tls| {
            tls.enable_false_start = false;
            let cfg = tls.config_mut().unwrap();
            cfg.groups[0] = 0;
            cfg.key_shares.as_mut().unwrap()[0] = 0;
            cfg.verify_sig_algs[0] = 0;
            cfg.requested_trust_anchors.as_mut().unwrap()[0] = 0;
        });
        tls_config(&client, None, "two.example", 443, false).with_tls(|tls| {
            assert_eq!(tls.server_name(), "two.example");
            assert!(tls.enable_false_start);
            let cfg = tls.config_mut().unwrap();
            assert_eq!(cfg.groups[0], bssl::GROUP_X25519_MLKEM768);
            assert_eq!(cfg.key_shares.as_ref().unwrap()[0], bssl::GROUP_X25519_MLKEM768);
            assert_eq!(cfg.verify_sig_algs[0], bssl::SIGN_MLDSA44);
            assert_ne!(cfg.requested_trust_anchors.as_ref().unwrap()[0], 0);
        });
        first.with_tls(|tls| assert_eq!(tls.server_name(), "one.example"));
        let shared = client_ssl_context().unwrap();
        assert_eq!(shared.cert_compression[0].id, bssl::CERT_COMPRESSION_BROTLI);
        assert!(shared.verify_peer.is_none() && !shared.enable_false_start && shared.verify_sig_algs.is_empty());
    })
    .await;
}

/// Closing the socket takes the place of a canceled context.
#[tokio::test]
async fn test_canceled_connect_skips_session_cache() {
    on_sequence(|runner| async move {
        let client = naive_client(&runner);
        let raw = ReadyTransport::scripted();
        let config = test_socket_config(&client, false);
        let conn = SslClientSocketImpl::new(&client, Some(raw.clone()), server_name(HOST), config);
        conn.close();
        assert_eq!(conn.connect(result_cell().1), ERR_ABORTED);
        assert_eq!(client.cache.as_ref().unwrap().borrow().lookups_since_flush, 0);
        assert!(raw.writes.borrow().is_empty() && raw.waiting.borrow().is_empty());
    })
    .await;
}

pub(super) struct TestSslConfigService {
    pub(super) config: RefCell<SslContextConfig>,
    pub(super) last_host: RefCell<String>,
}

impl TestSslConfigService {
    pub(super) fn new() -> Rc<TestSslConfigService> {
        let config = SslContextConfig { trust_anchor_ids: vec![1, 5], ..SslContextConfig::new() };
        Rc::new(TestSslConfigService { config: RefCell::new(config), last_host: RefCell::default() })
    }
}

impl ConfigService for TestSslConfigService {
    fn get_ssl_context_config(&self) -> SslContextConfig {
        self.config.borrow().clone()
    }

    fn get_ech_mode(&self, hostname: &str) -> EchMode {
        *self.last_host.borrow_mut() = hostname.to_string();
        EchMode::EchDisabled
    }
}

#[tokio::test]
async fn test_tcp_config_service() {
    on_sequence(|runner| async move {
        let svc = TestSslConfigService::new();
        let ctx = NativeClientContext::new(&runner, Some(svc.clone()), None);
        svc.config.borrow_mut().trust_anchor_ids = vec![1, 6];
        let tcp = tls_config(&ctx, None, "tcp.example", 443, false);
        assert_eq!(*svc.last_host.borrow(), "tcp.example");
        tcp.with_tls(|tls| {
            let cfg = tls.config_mut().unwrap();
            assert!(!cfg.enable_ech_grease);
            let ids = cfg.requested_trust_anchors.as_mut().unwrap();
            assert_eq!(*ids, [1, 5]);
            ids[0] ^= 1;
        });
        assert_eq!((svc.config.borrow().trust_anchor_ids[0], ctx.select_all_trust_anchor_ids()[0]), (1, 1));
    })
    .await;
}

#[test]
fn test_naive_config_service_returns_copy() {
    let svc = new_naive_config_service();
    let mut cfg = svc.get_ssl_context_config();
    cfg.supported_named_groups[0].group_id = 0;
    cfg.trust_anchor_ids[0] ^= 1;
    let other = svc.get_ssl_context_config();
    assert_ne!(other.supported_named_groups[0].group_id, 0);
    assert_ne!(other.trust_anchor_ids, cfg.trust_anchor_ids, "connection mutated the service config");
}

#[tokio::test]
async fn test_disabled_session_cache() {
    on_sequence(|runner| async move {
        let ctx = NativeClientContext::new_with(&runner, Some(new_naive_config_service()), None, |c| c.cache = None);
        let s = tls_config(&ctx, None, "proxy.test", 443, false);
        assert!(s.with_tls(|tls| tls.config_mut().unwrap().enable_ech_grease));
        assert!(requested_trust_anchors(&s).is_some_and(|ids| !ids.is_empty()));
        s.new_session_callback(Rc::new(bssl::Session::default()));
    })
    .await;
}
