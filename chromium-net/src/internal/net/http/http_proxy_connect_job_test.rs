// Rust translation of naiveproxy-go e610e492 internal/net/http/http_proxy_connect_job_test.go.
//
// Go steps through a job by calling its Do* functions, which are private to
// the module here. The jobs run by themselves instead, and the fake transport
// holds their TLS connections back. Go's context is replaced by the handle of
// a job: dropping it cancels the job.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::proxy_client_socket_test::{endpoint, write_now, TestDelegate};
use super::*;
use crate::internal::base::{SingleThreadTaskRunner, TimeDelta};
use crate::internal::net::base::{
    self, AsyncStream, CompletionOnceCallback, HostConn, HostPortPair, IOBuffer, StreamSocket,
};
use crate::internal::net::{socket, ssl};
use crate::internal::quiche::http2::CONNECTION_HEADER_PREFIX;
use crate::internal::testutil::{on_sequence, settle, SSLClientSocket};
use crate::internal::url;

pub(super) fn test_chain(scheme: base::ProxyScheme, port: u16) -> base::ProxyChain {
    base::ProxyChain::new(Some(&[base::ProxyServer::new(
        scheme,
        HostPortPair {
            host: "proxy.test".to_string(),
            port,
        },
    )]))
}

/// The TLS client of a session whose transport factory is a fake.
struct UnexpectedTls;

impl ssl::HostTls for UnexpectedTls {
    fn connect(&self, _: HostConn, _: &HostPortPair, _: &ssl::SocketConfig) -> ssl::HostTlsFuture {
        panic!("unexpected TLS handshake");
    }
}

/// Go: a nil ClientSocketFactory.
pub(super) struct UnexpectedFactory;

impl ClientSocketFactory for UnexpectedFactory {
    fn connect_tcp(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<SingleThreadTaskRunner>,
        _: TcpConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        panic!("unexpected host network access");
    }
    fn connect_ssl(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<ssl::ClientContext>,
        _: socket::SSLSocketParams,
        _: SslConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        panic!("unexpected host network access");
    }
}

pub(super) fn test_context(
    runner: &Rc<SingleThreadTaskRunner>,
    chain: base::ProxyChain,
    client_socket_factory: Rc<dyn ClientSocketFactory>,
) -> NetworkSessionContext {
    NetworkSessionContext {
        runner: runner.clone(),
        client_socket_factory,
        proxy_delegate: None,
        chain,
        host_tls: Some(Rc::new(UnexpectedTls)),
    }
}

/// Go: testNetwork.
pub(super) struct TestNetwork {
    pub(super) session: Rc<NetworkSession>,
    pub(super) network_anonymization_key: base::NetworkAnonymizationKey,
}

pub(super) fn new_test_network(context: NetworkSessionContext) -> TestNetwork {
    TestNetwork {
        session: NetworkSession::new(socket::PoolLimits::default(), context),
        network_anonymization_key: base::create_transient(),
    }
}

/// A TLS connection which has been asked for. `released` tells that the job
/// has dropped the handle of the attempt.
struct PendingTls {
    params: socket::SSLSocketParams,
    done: RefCell<Option<SslConnectCallback>>,
    released: Rc<Cell<bool>>,
}

impl PendingTls {
    fn complete(&self, conn: Option<Rc<NegotiatedSocket>>, rv: i32) {
        let done = self.done.take().expect("completed twice");
        done(conn.map(|conn| conn as Rc<dyn ssl::ClientSocket>), rv);
    }
}

struct SetOnDrop(Rc<Cell<bool>>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

/// Go: jobTransport and pendingTLSJob. The test completes the connections.
#[derive(Default)]
struct PendingTlsFactory {
    started: RefCell<Vec<Rc<PendingTls>>>,
}

impl PendingTlsFactory {
    fn job(&self, i: usize) -> Rc<PendingTls> {
        self.started.borrow()[i].clone()
    }
}

impl ClientSocketFactory for PendingTlsFactory {
    fn connect_tcp(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<SingleThreadTaskRunner>,
        _: TcpConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        panic!("TCP connection to an HTTPS proxy");
    }
    fn connect_ssl(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<ssl::ClientContext>,
        params: socket::SSLSocketParams,
        done: SslConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        let released = Rc::new(Cell::new(false));
        self.started.borrow_mut().push(Rc::new(PendingTls {
            params,
            done: RefCell::new(Some(done)),
            released: released.clone(),
        }));
        Some(Rc::new(SetOnDrop(released)))
    }
}

/// Completes a connection inside ConnectSSL.
struct InlineTlsFactory(RefCell<Option<(Rc<NegotiatedSocket>, i32)>>);

impl ClientSocketFactory for InlineTlsFactory {
    fn connect_tcp(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<SingleThreadTaskRunner>,
        _: TcpConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        panic!("TCP connection to an HTTPS proxy");
    }
    fn connect_ssl(
        &self,
        _: &Rc<socket::ConnectState>,
        _: &Rc<ssl::ClientContext>,
        _: socket::SSLSocketParams,
        done: SslConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        let (conn, rv) = self.0.take().expect("second TLS connection");
        done(Some(conn), rv);
        None
    }
}

struct NegotiatedSocket {
    protocol: &'static str,
    ssl: Rc<SSLClientSocket>,
    closed: Cell<i32>,
    prefaces: Cell<i32>,
}

impl NegotiatedSocket {
    fn new(
        protocol: &'static str,
        runner: &Rc<SingleThreadTaskRunner>,
    ) -> (Rc<NegotiatedSocket>, DuplexStream) {
        let (client, peer) = tokio::io::duplex(64 << 10);
        let socket = Rc::new(NegotiatedSocket {
            protocol,
            ssl: SSLClientSocket::new(HostConn::new(client), None, runner),
            closed: Cell::new(0),
            prefaces: Cell::new(0),
        });
        (socket, peer)
    }
}

impl AsyncStream for NegotiatedSocket {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.ssl.read_async(buf, callback)
    }
    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if buf.with(|buf| buf.starts_with(CONNECTION_HEADER_PREFIX)) {
            self.prefaces.set(self.prefaces.get() + 1);
        }
        self.ssl.write_async(buf, callback)
    }
    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        self.ssl.close_write_async(callback)
    }
}

impl StreamSocket for NegotiatedSocket {
    fn close(&self) {
        self.closed.set(self.closed.get() + 1);
        self.ssl.close();
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn is_connected(&self) -> bool {
        self.ssl.is_connected()
    }
}

impl ssl::ClientSocket for NegotiatedSocket {
    fn read_if_ready(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.ssl.read_if_ready(buf, callback)
    }
    fn cancel_read_if_ready(&self) -> i32 {
        self.ssl.cancel_read_if_ready()
    }
    fn negotiated_protocol(&self) -> String {
        self.protocol.to_string()
    }
    fn peer_application_settings(&self) -> Option<Vec<u8>> {
        self.ssl.peer_application_settings()
    }
    fn get_ssl_info(&self, info: &mut ssl::Info) -> bool {
        self.ssl.get_ssl_info(info)
    }
}

/// Go: acquired. One tunnel requested with startConnect.
struct Tunnel {
    job: Option<Rc<dyn Any>>,
    result: Rc<RefCell<Option<(Option<Rc<dyn StreamSocket>>, i32)>>>,
}

impl Tunnel {
    fn start(s: &Rc<NetworkSession>, host: &str, key: &base::NetworkAnonymizationKey) -> Tunnel {
        let endpoint = url::SchemeHostPort {
            scheme: "http".to_string(),
            host: host.to_string(),
            port: 443,
        };
        let result = Rc::new(RefCell::new(None));
        let r = result.clone();
        let job = s.start_connect(
            &endpoint,
            key,
            socket::ConnectState::new(),
            Box::new(move |conn, rv| {
                let old = r.borrow_mut().replace((conn, rv));
                assert!(old.is_none(), "second result of a job");
            }),
        );
        Tunnel { job, result }
    }

    fn is_pending(&self) -> bool {
        self.result.borrow().is_none()
    }

    /// The error of a job that must have failed.
    fn error(&self) -> i32 {
        let result = self.result.borrow();
        let (conn, rv) = result.as_ref().expect("the job is still pending");
        assert!(conn.is_none(), "a failed job passed a socket");
        *rv
    }

    fn socket(&self) -> Rc<dyn StreamSocket> {
        let result = self.result.borrow();
        let (conn, rv) = result.as_ref().expect("the job is still pending");
        assert_eq!(*rv, base::OK);
        conn.clone().expect("no socket")
    }
}

#[tokio::test]
async fn test_nested_ssl_socket_on_transport_error() {
    on_sequence(|runner| async move {
        let (sock, _peer) = NegotiatedSocket::new("h2", &runner);
        let transport = Rc::new(InlineTlsFactory(RefCell::new(Some((
            sock.clone(),
            base::ERR_CERT_AUTHORITY_INVALID,
        )))));
        let p = new_test_network(test_context(
            &runner,
            test_chain(base::ProxyScheme::SchemeHTTPS, 443),
            transport,
        ));
        let tunnel = Tunnel::start(&p.session, "target.test", &p.network_anonymization_key);
        assert!(tunnel.job.is_none());
        assert_eq!(tunnel.error(), base::ERR_PROXY_CERTIFICATE_INVALID);
        assert_eq!(
            (sock.closed.get(), sock.prefaces.get()),
            (1, 0),
            "failed transport"
        );
        p.session.close();
    })
    .await;
}

// Hold each job between its first lookup and the ALPN completion so the two
// handshakes can be delivered in either order.
#[tokio::test]
async fn test_parallel_tls_jobs() {
    for protocol in ["http/1.1", "h2"] {
        on_sequence(|runner| async move {
            let transport = Rc::new(PendingTlsFactory::default());
            let mut context = test_context(
                &runner,
                test_chain(base::ProxyScheme::SchemeHTTPS, 443),
                transport.clone(),
            );
            // An HTTP/2 tunnel is ready as soon as its stream has sent the
            // request.
            context.proxy_delegate = Some(TestDelegate::fast_open());
            let pool = new_test_network(context);
            let ((s0, mut peer0), (s1, mut peer1)) = (
                NegotiatedSocket::new(protocol, &runner),
                NegotiatedSocket::new(protocol, &runner),
            );
            let key = &pool.network_anonymization_key;
            let slow = Tunnel::start(&pool.session, "slow.test", key);
            let fast = Tunnel::start(&pool.session, "fast.test", key);
            assert_eq!(transport.started.borrow().len(), 2);
            transport.job(1).complete(Some(s1.clone()), base::OK);
            transport.job(0).complete(Some(s0.clone()), base::OK);
            settle().await;
            assert_eq!(transport.started.borrow().len(), 2, "handshakes");
            if protocol == "http/1.1" {
                for (peer, tunnel, host) in [
                    (&mut peer0, &slow, "slow.test"),
                    (&mut peer1, &fast, "fast.test"),
                ] {
                    let mut request = [0; 256];
                    let n = peer.read(&mut request).await.unwrap();
                    assert!(
                        request[..n]
                            .starts_with(format!("CONNECT {host}:443 HTTP/1.1\r\n").as_bytes()),
                        "exclusive sockets were interchanged"
                    );
                    assert!(tunnel.is_pending());
                    peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                    settle().await;
                    assert_eq!(
                        write_now(&*tunnel.socket(), host.as_bytes()),
                        host.len() as i32
                    );
                    let n = peer.read(&mut request).await.unwrap();
                    assert_eq!(&request[..n], host.as_bytes());
                }
                assert_eq!((s0.closed.get(), s1.closed.get()), (0, 0));
                fast.socket().close();
                assert_eq!((s0.closed.get(), s1.closed.get()), (0, 1));
                slow.socket().close();
                assert_eq!((s0.closed.get(), s1.closed.get()), (1, 1));
                assert_eq!((s0.prefaces.get(), s1.prefaces.get()), (0, 0));
                pool.session.close();
                return;
            }
            let (first, stream) = (slow.socket(), fast.socket());
            assert!(
                !Rc::ptr_eq(&first, &stream),
                "expected two independent streams"
            );
            assert_eq!(
                (s0.closed.get(), s1.closed.get()),
                (1, 0),
                "wrong TLS connection discarded after second pool check"
            );
            first.close();
            pool.session.close_idle_connections();
            settle().await;
            assert_eq!(s1.closed.get(), 0, "session still has a created stream");
            assert!(stream.is_connected());
            stream.close();
            pool.session.close_idle_connections();
            settle().await;
            assert_eq!(s1.closed.get(), 1, "lost idle session");
            assert_eq!(
                (s0.prefaces.get(), s1.prefaces.get()),
                (0, 1),
                "negotiated redundant session sent a second HTTP/2 preface"
            );
            pool.session.close();
        })
        .await;
    }
}

// The job tells its delegate, which Go's test does not set. The timer must not
// fire after a fixed proxy's authentication failure.
#[tokio::test(start_paused = true)]
async fn test_auth_challenge_stops_connect_timer() {
    on_sequence(|runner| async move {
        let p = new_test_network(test_context(
            &runner,
            test_chain(base::ProxyScheme::SchemeHTTPS, 443),
            Rc::new(UnexpectedFactory),
        ));
        let params = p
            .session
            .create_proxy_params(endpoint(), 0, &p.network_anonymization_key);
        let j = HttpProxyConnectJob::new(
            &p.session,
            params,
            socket::ConnectState::new(),
            Box::new(|_, rv| panic!("the job completed with {rv}")),
        );
        let results = Rc::new(RefCell::new(Vec::new()));
        let r = results.clone();
        j.connect_job
            .delegate
            .replace(Some(Box::new(move |rv| r.borrow_mut().push(rv))));
        j.connect_job.reset_timer(TimeDelta::from_minutes(1));
        assert!(j.connect_job.timer_is_running());
        j.next_state
            .set(HttpProxyConnectState::HttpProxyConnectComplete);
        j.on_io_complete(base::ERR_PROXY_AUTH_REQUESTED);
        assert_eq!(*results.borrow(), [base::ERR_PROXY_AUTH_REQUESTED]);
        assert!(
            !j.connect_job.timer_is_running(),
            "timer retained on fixed proxy authentication failure"
        );
        tokio::time::sleep(TimeDelta::from_minutes(2).to_std()).await;
        assert_eq!(results.borrow().len(), 1);
        j.callback.take();
        p.session.close();
    })
    .await;
}

#[tokio::test]
async fn test_network_key_rotation_during_tls_job() {
    on_sequence(|runner| async move {
        let transport = Rc::new(PendingTlsFactory::default());
        let s = NetworkSession::new(
            socket::PoolLimits::default(),
            test_context(
                &runner,
                test_chain(base::ProxyScheme::SchemeHTTPS, 443),
                transport.clone(),
            ),
        );
        let (old, new_key) = (base::create_transient(), base::create_transient());
        let mut tunnels = Vec::new();
        for (i, key) in [&old, &new_key].into_iter().enumerate() {
            tunnels.push(Tunnel::start(&s, "example.test", key));
            assert_eq!(transport.started.borrow().len(), i + 1);
            assert!(
                transport.job(i).params.network_anonymization_key == *key,
                "TLS job used another request's network key"
            );
            s.close_idle_connections();
            settle().await;
            assert!(
                tunnels.iter().all(Tunnel::is_pending),
                "pending TLS job ended during rotation"
            );
        }
        for (i, tunnel) in tunnels.iter().enumerate() {
            assert!(!transport.job(i).released.get());
            transport.job(i).complete(None, base::ERR_CONNECTION_FAILED);
            // Go joins the cause ERR_CONNECTION_FAILED to this error.
            assert_eq!(tunnel.error(), base::ERR_PROXY_CONNECTION_FAILED);
            assert!(transport.job(i).released.get());
        }
        s.close();
        let late = Tunnel::start(&s, "example.test", &old);
        // Go: net.ErrClosed.
        assert_eq!(
            late.error(),
            base::ERR_ABORTED,
            "late TLS job accepted after shutdown"
        );
        assert_eq!(transport.started.borrow().len(), 2);
    })
    .await;
}

// Not in the Go file: what its contexts do is the job's handle here. The job
// is canceled during the TLS connection, an HTTP/1.1 CONNECT and an HTTP/2
// one.
#[tokio::test]
async fn test_dropped_job_is_canceled() {
    on_sequence(|runner| async move {
        let transport = Rc::new(PendingTlsFactory::default());
        let p = new_test_network(test_context(
            &runner,
            test_chain(base::ProxyScheme::SchemeHTTPS, 443),
            transport.clone(),
        ));
        let start = || Tunnel::start(&p.session, "target.test", &p.network_anonymization_key);

        let mut tunnel = start();
        assert!(!transport.job(0).released.get());
        drop(tunnel.job.take().expect("a pending job has a handle"));
        assert!(transport.job(0).released.get());
        // A connection which completes nevertheless is not leaked.
        let (late, _peer) = NegotiatedSocket::new("h2", &runner);
        transport.job(0).complete(Some(late.clone()), base::OK);
        settle().await;
        assert!(tunnel.is_pending());
        assert_eq!((late.closed.get(), late.prefaces.get()), (1, 0));

        let mut tunnel = start();
        let (h1, mut peer) = NegotiatedSocket::new("http/1.1", &runner);
        transport.job(1).complete(Some(h1.clone()), base::OK);
        assert_ne!(peer.read(&mut [0; 256]).await.unwrap(), 0);
        drop(tunnel.job.take());
        assert_eq!(h1.closed.get(), 1);
        let _ = peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        settle().await;
        assert!(tunnel.is_pending());

        // Only the stream goes away with an HTTP/2 tunnel.
        let mut tunnel = start();
        let (h2, _peer) = NegotiatedSocket::new("h2", &runner);
        transport.job(2).complete(Some(h2.clone()), base::OK);
        settle().await;
        p.session.close_idle_connections();
        settle().await;
        assert_eq!(
            h2.closed.get(),
            0,
            "session with a pending CONNECT was idle"
        );
        drop(tunnel.job.take());
        settle().await;
        assert_eq!(h2.closed.get(), 0, "the session was closed with a tunnel");
        assert!(tunnel.is_pending());
        p.session.close_idle_connections();
        settle().await;
        assert_eq!(h2.closed.get(), 1, "canceled CONNECT kept its stream");
        p.session.close();
    })
    .await;
}

// Not in the Go file. The tunnel timer covers a CONNECT without an answer and
// starts when the transport is ready.
#[tokio::test(start_paused = true)]
async fn test_tunnel_timeout() {
    on_sequence(|runner| async move {
        let transport = Rc::new(PendingTlsFactory::default());
        let p = new_test_network(test_context(
            &runner,
            test_chain(base::ProxyScheme::SchemeHTTPS, 443),
            transport.clone(),
        ));
        let timeout = http_proxy_connect_job_tunnel_timeout().to_std();
        let tick = std::time::Duration::from_millis(10);
        let tunnel = Tunnel::start(&p.session, "target.test", &p.network_anonymization_key);
        // Only mobile platforms limit the nested connection, by the same time.
        tokio::time::sleep(if MOBILE {
            timeout - tick
        } else {
            timeout + tick
        })
        .await;
        assert!(tunnel.is_pending());
        let (h1, _peer) = NegotiatedSocket::new("http/1.1", &runner);
        transport.job(0).complete(Some(h1.clone()), base::OK);
        tokio::time::sleep(timeout - tick).await;
        assert!(tunnel.is_pending() && h1.closed.get() == 0);
        tokio::time::sleep(2 * tick).await;
        assert_eq!(tunnel.error(), base::ERR_TIMED_OUT);
        assert_eq!(h1.closed.get(), 1);
        p.session.close();
    })
    .await;
}
