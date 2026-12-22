// Tests for the host TLS binding in ssl_client_socket_impl_io.rs. The Go
// tests of the same name exercise the BoringSSL state machine, which this
// port does not contain; only TestGetSSLInfoBeforePeerCertificate (from
// ssl_connection_status_flags_test.go) carries over as is.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::*;
use crate::internal::base::{SingleThreadTaskExecutor, SingleThreadTaskRunner};
use crate::internal::net::base::*;

struct FakeTls {
    /// What the handshake yields: the far end is kept by the test.
    outcome: RefCell<Option<std::io::Result<HostTlsConn>>>,
    seen_alpn: RefCell<Vec<String>>,
    started: Cell<bool>,
    release: Rc<tokio::sync::Notify>,
}

impl HostTls for FakeTls {
    fn connect(&self, transport: HostConn, _host_and_port: &HostPortPair, config: &SocketConfig) -> HostTlsFuture {
        *self.seen_alpn.borrow_mut() = config.alpn_protos.clone();
        self.started.set(true);
        let outcome = self.outcome.borrow_mut().take().unwrap();
        let release = self.release.clone();
        Box::pin(async move {
            release.notified().await;
            drop(transport);
            outcome
        })
    }
}

fn fake(outcome: std::io::Result<HostTlsConn>) -> Rc<FakeTls> {
    Rc::new(FakeTls {
        outcome: RefCell::new(Some(outcome)),
        seen_alpn: RefCell::new(Vec::new()),
        started: Cell::new(false),
        release: Rc::new(tokio::sync::Notify::new()),
    })
}

fn tls_conn(version: u16, cipher_suite: u16, alps: Option<Vec<u8>>) -> (HostTlsConn, DuplexStream) {
    let (ours, theirs) = tokio::io::duplex(1024);
    let conn = HostTlsConn {
        conn: HostConn::new(ours),
        negotiated_protocol: "h2".to_string(),
        peer_application_settings: alps,
        version,
        cipher_suite,
    };
    (conn, theirs)
}

async fn on_sequence<F, Fut>(f: F)
where
    F: FnOnce(Rc<SingleThreadTaskRunner>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let executor = SingleThreadTaskExecutor::new();
            let runner = executor.task_runner();
            let join = tokio::task::spawn_local(async move { executor.run().await });
            f(runner.clone()).await;
            runner.stop();
            join.await.unwrap();
        })
        .await;
}

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

fn result_cell() -> (Rc<Cell<Option<i32>>>, CompletionOnceCallback) {
    let cell = Rc::new(Cell::new(None));
    let c = cell.clone();
    (cell, Box::new(move |rv| c.set(Some(rv))))
}

fn new_socket(runner: &Rc<SingleThreadTaskRunner>, host: Rc<FakeTls>) -> Rc<Conn> {
    let (transport, _peer) = tokio::io::duplex(16);
    let context = ClientContext::new(runner, host);
    let config = SocketConfig { alpn_protos: vec!["h2".to_string(), "http/1.1".to_string()], ..Default::default() };
    context.create_ssl_client_socket(HostConn::new(transport), HostPortPair::default(), config)
}

#[tokio::test]
async fn test_get_ssl_info_before_peer_certificate() {
    on_sequence(|runner| async move {
        let (tls, _far) = tls_conn(0x0304, 0x1301, None);
        let c = new_socket(&runner, fake(Ok(tls)));
        let mut info = Info { connection_status: -1 };
        assert!(
            !c.get_ssl_info(&mut info) && info.connection_status == 0,
            "GetSSLInfo must reset its result and report no certificate"
        );
        assert!(!c.is_connected() && !c.is_connected_and_idle());
    })
    .await;
}

#[tokio::test]
async fn test_connect_wraps_host_stream() {
    on_sequence(|runner| async move {
        let (tls, mut far) = tls_conn(0x0304, 0x1303, Some(Vec::new()));
        let host = fake(Ok(tls));
        let c = new_socket(&runner, host.clone());
        let (got, cb) = result_cell();
        assert_eq!(c.connect(cb), ERR_IO_PENDING);
        settle().await;
        assert!(host.started.get() && got.get().is_none());
        assert_eq!(*host.seen_alpn.borrow(), vec!["h2".to_string(), "http/1.1".to_string()]);
        host.release.notify_one();
        settle().await;
        assert_eq!(got.get(), Some(OK));
        assert!(c.is_connected() && c.is_connected_and_idle());
        assert_eq!(c.negotiated_protocol(), "h2");
        // An empty ALPS extension is present, not absent.
        assert_eq!(c.peer_application_settings(), Some(Vec::new()));
        let mut info = Info::default();
        assert!(c.get_ssl_info(&mut info));
        assert_eq!(connection_status_to_version(info.connection_status), CONNECTION_VERSION_TLS13);
        assert_eq!(connection_status_to_cipher_suite(info.connection_status), 0x1303);

        let (_g, cb) = result_cell();
        assert_eq!(c.write_async(IOBuffer::from_slice(b"ping"), cb), 4);
        let mut received = [0u8; 4];
        far.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"ping");
        far.write_all(b"pong").await.unwrap();
        let buf = IOBuffer::new(8);
        let (_g, cb) = result_cell();
        assert_eq!(c.read_if_ready(buf.clone(), cb), 4);
        assert_eq!(buf.slice(..4).to_vec(), b"pong");
        let (_g, cb) = result_cell();
        assert_eq!(c.read_if_ready(IOBuffer::default(), cb), ERR_INVALID_ARGUMENT);

        c.close();
        assert!(!c.is_connected());
        let (_g, cb) = result_cell();
        assert_eq!(c.read_async(buf, cb), ERR_SOCKET_NOT_CONNECTED);
        let (_g, cb) = result_cell();
        assert_eq!(c.connect(cb), ERR_ABORTED);
    })
    .await;
}

#[tokio::test]
async fn test_connect_maps_host_errors() {
    on_sequence(|runner| async move {
        let cases = [
            (std::io::Error::new(std::io::ErrorKind::InvalidData, "bad record"), ERR_SSL_PROTOCOL_ERROR),
            (std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"), ERR_CONNECTION_CLOSED),
            (net_error_to_io_error(ERR_CERT_AUTHORITY_INVALID), ERR_CERT_AUTHORITY_INVALID),
            (std::io::Error::other("something else"), ERR_SSL_PROTOCOL_ERROR),
        ];
        for (err, want) in cases {
            let host = fake(Err(err));
            let c = new_socket(&runner, host.clone());
            let (got, cb) = result_cell();
            assert_eq!(c.connect(cb), ERR_IO_PENDING);
            host.release.notify_one();
            settle().await;
            assert_eq!(got.get(), Some(want), "{:?}", c.handshake_error());
            assert_eq!(map_handshake_error(want), want);
            assert!(c.handshake_error().is_some() && !c.is_connected());
            let mut info = Info { connection_status: -1 };
            assert!(!c.get_ssl_info(&mut info));
        }
    })
    .await;
}

#[tokio::test]
async fn test_close_during_handshake_drops_callback() {
    on_sequence(|runner| async move {
        let (tls, _far) = tls_conn(0x0303, 0xc02f, None);
        let host = fake(Ok(tls));
        let c = new_socket(&runner, host.clone());
        let (got, cb) = result_cell();
        assert_eq!(c.connect(cb), ERR_IO_PENDING);
        settle().await;
        // DisconnectForRetry releases the attempt, then reports back.
        let done = Rc::new(Cell::new(false));
        let d = done.clone();
        assert_eq!(c.disconnect_for_retry(Box::new(move || d.set(true))), ERR_IO_PENDING);
        assert!(!done.get());
        host.release.notify_one();
        settle().await;
        assert!(done.get() && got.get().is_none(), "a closed socket completed its handshake");
        assert_eq!(c.disconnect_for_retry(Box::new(|| panic!("closed twice"))), OK);
    })
    .await;
}
