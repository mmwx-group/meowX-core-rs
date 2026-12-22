// Rust translation of internal/net/http3/quic_session_attempt_test.go (naiveproxy-go e610e492).
//
// TestSessionAttemptErrorWithSocket has no counterpart: a dialer cannot return
// both a socket and an error. TestSessionAttemptCancelBeforeActivation needs
// the peer of http3_interop_test and is skipped without it.

use std::cell::Cell;
use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use super::http3_interop_test::{open_socket, with_peer, SECOND};
use super::quic_session_pool_test::*;
use super::*;
use crate::internal::net::base::{
    EchMode, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_CONNECTION_REFUSED, ERR_IO_PENDING, ERR_QUIC_HANDSHAKE_FAILED,
    ERR_STRICT_ECH_REQUIRED, OK,
};
use crate::internal::net::socket::ServiceEndpoint;
use crate::internal::net::ssl;
use crate::internal::quiche::quic::core::{self as quic_core, HostDatagram, HostDatagramConn};
use crate::internal::testutil::{await_rv, result_cell, settle};

pub(super) fn proxy_endpoint() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 443))
}

pub(super) struct TestAttempt {
    pub(super) pool: TestPool,
    pub(super) job: Rc<DirectJob>,
    pub(super) a: Rc<SessionAttempt>,
}

impl TestAttempt {
    pub(super) fn new<F>(
        pool: &TestPool,
        endpoint: SocketAddr,
        config: Option<&Rc<ssl::QUICCryptoConfig>>,
        dial: impl Fn(SocketAddr) -> F + 'static,
    ) -> TestAttempt
    where
        F: Future<Output = Result<HostDatagramConn, i32>> + 'static,
    {
        pool.network.set_dial(dial);
        let key = test_session_alias_key(endpoint.port());
        if let Some(config) = config {
            pool.seed_config(&key, config);
        }
        let handle = pool.create_crypto_config_handle(QuicCryptoClientConfigKey::new(&key.session_key));
        let job = DirectJob::new(Rc::downgrade(&pool.pool), key, handle);
        let a = SessionAttempt::new(&job, ServiceEndpoint { addr: Some(endpoint), ..ServiceEndpoint::default() });
        TestAttempt { pool: pool.clone(), job, a }
    }

    /// Drive the actual sequence while the test awaits the result.
    async fn run(&self) -> i32 {
        await_rv(|done| self.a.start(done)).await
    }

    /// Stop between creation and StartReading to exercise the close paths.
    pub(super) async fn create_session(&self) {
        self.a.next_state.set(SessionAttemptState::CreateSessionComplete);
        let (tx, rx) = oneshot::channel();
        let _dial = self.pool.create_session_async(
            self.job.key.clone(),
            self.a.was_alternative_service_recently_broken,
            ServiceEndpoint { addr: Some(self.pool_endpoint()), ..ServiceEndpoint::default() },
            Box::new(move |session| {
                let _ = tx.send(session);
            }),
        );
        self.a.session.replace(Some(rx.await.unwrap().unwrap()));
    }

    fn pool_endpoint(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.job.key.session_key.server_id.port))
    }

    #[track_caller]
    pub(super) fn check_closed(&self) {
        let state = self.a.next_state.get();
        assert!(
            state == SessionAttemptState::None && self.a.session.borrow().is_none(),
            "attempt leaked state={state:?} session={}",
            self.a.session.borrow().is_some()
        );
    }
}

/// net.Pipe with a reader at the far end.
struct PipedDatagram(mpsc::UnboundedSender<Vec<u8>>);

impl HostDatagram for PipedDatagram {
    fn poll_send(&mut self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        let _ = self.0.send(packet.to_vec());
        Poll::Ready(Ok(packet.len()))
    }
    fn poll_recv(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
}

/// The packets that the client sent. `recv` returns None once the client has closed its socket.
type Remote = mpsc::UnboundedReceiver<Vec<u8>>;

fn datagram_pipe() -> (Cell<Option<HostDatagramConn>>, Remote) {
    let (tx, rx) = mpsc::unbounded_channel();
    let conn = HostDatagramConn { io: Box::new(PipedDatagram(tx)), local_addr: None, remote_addr: None };
    (Cell::new(Some(conn)), rx)
}

/// Returns the number of packets sent before the socket was closed.
async fn wait_closed(remote: &mut Remote) -> usize {
    let mut packets = 0;
    let closed = async {
        while remote.recv().await.is_some() {
            packets += 1;
        }
    };
    tokio::time::timeout(Duration::from_secs(1), closed).await.expect("retained UDP transport");
    packets
}

#[tokio::test]
async fn test_session_attempt_creation_failure() {
    with_pool(|pool| async move {
        let calls = Rc::new(Cell::new(0));
        let count = calls.clone();
        let dial = move |endpoint| {
            count.set(count.get() + 1);
            assert_eq!(endpoint, proxy_endpoint());
            async { Err(ERR_CONNECTION_REFUSED) }
        };
        let a = TestAttempt::new(&pool, proxy_endpoint(), None, dial.clone());
        assert_eq!((a.run().await, calls.get()), (ERR_CONNECTION_REFUSED, 1));
        a.check_closed();
        // Canceled before the dialer runs.
        let a = TestAttempt::new(&pool, proxy_endpoint(), None, dial);
        let (result, callback) = result_cell();
        assert_eq!(a.a.start(callback), ERR_IO_PENDING);
        a.a.cancel();
        assert_eq!((result.get(), calls.get()), (Some(ERR_ABORTED), 1));
        settle().await;
        assert_eq!(calls.get(), 1);
        a.check_closed();
    })
    .await;
}

#[tokio::test]
async fn test_session_attempt_strict_ech_before_crypto_connect() {
    with_pool(|pool| async move {
        let (udp, mut remote) = datagram_pipe();
        let service = ssl::new_naive_config_service_with_ech_mode(EchMode::EchStrict);
        let client = ssl::NativeClientContext::new(&pool.runner, Some(service), None);
        let config = Rc::new(client.new_quic_crypto_config(HashSet::new()));
        let a = TestAttempt::new(&pool, proxy_endpoint(), Some(&config), move |_| {
            let udp = udp.take().unwrap();
            async { Ok(udp) }
        });
        assert_eq!(a.run().await, ERR_STRICT_ECH_REQUIRED);
        a.check_closed();
        assert_eq!(wait_closed(&mut remote).await, 0, "ClientHello reached an endpoint with missing ECH metadata");
    })
    .await;
}

#[tokio::test]
async fn test_session_attempt_cancel_during_dial() {
    with_pool(|pool| async move {
        let (udp, mut remote) = datagram_pipe();
        let attempt: Rc<Cell<Option<Rc<SessionAttempt>>>> = Rc::default();
        let (canceled, p) = (attempt.clone(), Rc::downgrade(&pool.pool));
        let a = TestAttempt::new(&pool, proxy_endpoint(), None, move |_| {
            let (udp, a, p) = (udp.take().unwrap(), canceled.take().unwrap(), p.upgrade().unwrap());
            async move {
                p.closed.set(true);
                a.cancel();
                Ok(udp)
            }
        });
        attempt.set(Some(a.a.clone()));
        assert_eq!(a.run().await, ERR_ABORTED);
        a.check_closed();
        assert_eq!(wait_closed(&mut remote).await, 0);
        assert!(pool.all_sessions.borrow().is_empty());
    })
    .await;
}

#[tokio::test]
async fn test_session_attempt_cancel_during_crypto_connect() {
    with_pool(|pool| async move {
        let (udp, mut remote) = datagram_pipe();
        let a = TestAttempt::new(&pool, proxy_endpoint(), None, move |_| {
            let udp = udp.take().unwrap();
            async { Ok(udp) }
        });
        let (result, callback) = result_cell();
        assert_eq!(a.a.start(callback), ERR_IO_PENDING);
        let first = tokio::time::timeout(Duration::from_secs(5), remote.recv()).await.expect("initial flight").unwrap();
        assert!(first.len() >= 1200, "initial flight: {}", first.len());
        let refs = pool.active_crypto_config_map.borrow().values().next().unwrap().num_refs.get();
        assert_eq!(
            (pool.all_sessions.borrow().len(), pool.active_sessions.borrow().len(), refs),
            (1, 0, 2),
            "handshake started before registering the session and its configuration"
        );
        assert_eq!(result.get(), None);
        a.a.cancel();
        settle().await;
        assert_eq!(result.get(), Some(ERR_ABORTED), "handshake ignored cancellation");
        a.check_closed();
        wait_closed(&mut remote).await;
        assert!(!pool.was_quic_recently_broken(&a.job.key.session_key), "marked unactivated attempt broken");
    })
    .await;
}

#[tokio::test]
async fn test_session_attempt_close_before_crypto_connect() {
    for (start_reader, want) in [(false, ERR_CONNECTION_CLOSED), (true, ERR_QUIC_HANDSHAKE_FAILED)] {
        with_pool(|pool| async move {
            let (udp, mut remote) = datagram_pipe();
            let a = TestAttempt::new(&pool, proxy_endpoint(), None, move |_| {
                let udp = udp.take().unwrap();
                async { Ok(udp) }
            });
            a.create_session().await;
            if start_reader {
                a.a.next_state.set(SessionAttemptState::None);
                assert_eq!(a.a.do_create_session_complete(OK), OK);
            }
            let session = a.a.session.borrow().clone().unwrap();
            session.conn.close_with_quic_error(quic_core::QUIC_PROOF_INVALID, "invalid proof").await;
            assert_eq!(a.a.do_loop(OK), want);
            a.check_closed();
            wait_closed(&mut remote).await;
        })
        .await;
    }
}

#[tokio::test]
async fn test_session_attempt_cancel_before_activation() {
    with_peer("accept", |p| async move {
        let pool = TestPool::new(&p.runner);
        let a = TestAttempt::new(&pool, p.endpoint(), Some(&p.client), |endpoint| async move {
            Ok(open_socket(endpoint))
        });
        a.create_session().await;
        assert_eq!(a.a.next_state.get(), SessionAttemptState::CreateSessionComplete);
        let session = a.a.session.borrow().clone().unwrap();
        assert_eq!(a.a.do_create_session_complete(OK), OK);
        assert_eq!(a.a.next_state.get(), SessionAttemptState::CryptoConnect);
        session.crypto_connect_and_wait().await.unwrap();
        // Closing the pool is what cancels the context of a Go attempt.
        pool.pool.shut_down();
        a.a.next_state.set(SessionAttemptState::ConfirmConnection);
        assert_eq!(a.a.do_loop(OK), ERR_ABORTED);
        a.check_closed();
        tokio::time::timeout(SECOND, session.done.wait()).await.expect("attempt did not finish HTTP/3 cleanup");
        pool.close().await;
    })
    .await;
}
