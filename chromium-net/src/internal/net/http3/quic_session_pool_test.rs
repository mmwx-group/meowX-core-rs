// Rust translation of internal/net/http3/quic_session_pool_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::future::Future;
use std::net::SocketAddr;
use std::ops::Deref;
use std::rc::Rc;
use std::time::Duration;

use tokio::sync::oneshot;

use super::quic_chromium_client_stream_io_test::TestStream;
use super::quic_chromium_client_stream_test::*;
use super::quic_session_attempt_test::proxy_endpoint;
use super::*;
use crate::internal::base::{SingleThreadTaskRunner, TimeDelta, TimeTicks};
use crate::internal::net::base::{
    create_transient, direct_proxy_chain, proxy_chain_for_ip_protection, CompletionOnceCallback, HostPortPair,
    ProxyScheme, ProxyServer, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_IO_PENDING, ERR_NAME_NOT_RESOLVED, ERR_UNEXPECTED,
    ERR_QUIC_PROTOCOL_ERROR, OK,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::quic::{SessionAliasKey, SessionKey};
use crate::internal::net::socket::{ResolveFuture, ServiceEndpoint};
use crate::internal::net::spdy::QUICClientStream;
use crate::internal::net::ssl;
use crate::internal::quiche::quic::core::{self as quic_core, HostDatagramConn};
use crate::internal::testutil::{on_sequence, result_cell, settle};
use crate::internal::url::{checked_https_origin, SchemeHostPort, GURL};

type Resolve = Rc<dyn Fn() -> ResolveFuture>;
type Dial = Rc<dyn Fn(SocketAddr) -> DatagramFuture>;

/// The host callbacks that a test may replace on a live pool.
pub(super) struct TestNetwork {
    resolve: RefCell<Resolve>,
    dial: RefCell<Dial>,
}

impl TestNetwork {
    pub(super) fn new() -> Rc<TestNetwork> {
        Rc::new(TestNetwork {
            resolve: RefCell::new(Rc::new(|| panic!("unexpected host resolution"))),
            dial: RefCell::new(Rc::new(|addr| panic!("unexpected QUIC dial {addr}"))),
        })
    }

    pub(super) fn network(self: &Rc<Self>) -> Network {
        let (resolver, dialer) = (self.clone(), self.clone());
        Network {
            resolve: Rc::new(move || {
                let resolve = resolver.resolve.borrow().clone();
                resolve()
            }),
            dial: Rc::new(move |addr| {
                let dial = dialer.dial.borrow().clone();
                dial(addr)
            }),
        }
    }

    pub(super) fn set_resolve<F>(&self, resolve: impl Fn() -> F + 'static)
    where
        F: Future<Output = Result<ServiceEndpoint, i32>> + 'static,
    {
        self.resolve.replace(Rc::new(move || Box::pin(resolve())));
    }

    pub(super) fn set_dial<F>(&self, dial: impl Fn(SocketAddr) -> F + 'static)
    where
        F: Future<Output = Result<HostDatagramConn, i32>> + 'static,
    {
        self.dial.replace(Rc::new(move |addr| Box::pin(dial(addr))));
    }

    fn fail_resolution(&self) {
        self.set_resolve(|| async { Err(ERR_NAME_NOT_RESOLVED) });
    }
}

#[derive(Clone)]
pub(super) struct TestPool {
    pub(super) pool: Rc<SessionPool>,
    pub(super) network: Rc<TestNetwork>,
}

impl Deref for TestPool {
    type Target = Rc<SessionPool>;
    fn deref(&self) -> &Rc<SessionPool> {
        &self.pool
    }
}

impl TestPool {
    pub(super) fn new(runner: &Rc<SingleThreadTaskRunner>) -> TestPool {
        let network = TestNetwork::new();
        let client = ssl::NativeClientContext::new(runner, Some(ssl::new_naive_config_service()), None);
        let pool = SessionPool::new(runner, network.network(), &client, &ServerProperties::new(), &HashSet::new());
        TestPool { pool, network }
    }

    /// Installs the configuration that the next handle for this key gets.
    pub(super) fn seed_config(&self, key: &SessionAliasKey, config: &Rc<ssl::QUICCryptoConfig>) {
        let key = QuicCryptoClientConfigKey::new(&key.session_key);
        let owner = Rc::new(QuicCryptoClientConfigOwner {
            key: key.clone(),
            num_refs: Cell::new(0),
            config: config.clone(),
            pool: Rc::downgrade(&self.pool),
        });
        self.recent_crypto_config_map.borrow_mut().put(key, owner);
    }

    fn sizes(&self) -> [usize; 4] {
        [
            self.all_sessions.borrow().len(),
            self.active_sessions.borrow().len(),
            self.active_crypto_config_map.borrow().len(),
            self.recent_crypto_config_map.borrow().size(),
        ]
    }
}

/// testSessionPool, closed at the end of the test.
pub(super) async fn with_pool<F: Future<Output = ()>>(test: impl FnOnce(TestPool) -> F) {
    on_sequence(|runner| async move {
        let pool = TestPool::new(&runner);
        test(pool.clone()).await;
        pool.close().await;
    })
    .await;
}

pub(super) fn test_session_alias_key(port: u16) -> SessionAliasKey {
    let server = HostPortPair { host: "proxy.example".into(), port };
    let chain = proxy_chain_for_ip_protection(Some(&[ProxyServer::new(ProxyScheme::SchemeQUIC, server.clone())]));
    SessionAliasKey {
        session_key: SessionKey::new(&server, chain.prefix(0), create_transient()),
        destination: checked_https_origin(&server.host, server.port),
    }
}

impl Session {
    pub(super) fn unavailable_error(&self) -> i32 {
        if self.err.get() != OK {
            return self.err.get();
        }
        if self.h3.go_away_received.get() {
            return ERR_CONNECTION_CLOSED;
        }
        if self.conn.error().is_some() {
            return ERR_QUIC_PROTOCOL_ERROR;
        }
        OK
    }

    pub(super) fn can_open_stream(&self) -> bool {
        self.unavailable_error() == OK
    }

    /// Observe an already attached handle. New handles detach after GOAWAY.
    pub(super) fn is_connected(&self) -> bool {
        !self.conn.handles_closed()
    }

    /// Close is also used to abandon a session that was never activated.
    pub(super) async fn close(&self) {
        self.close_session_on_error(ERR_ABORTED, quic_core::QUIC_CONNECTION_CANCELLED);
        self.done.wait().await;
        self.conn.done().await;
    }

    /// Tests that send requests without HttpProxyConnectJob still use a fresh
    /// session handle for each RequestStream/ReleaseStream pair.
    pub(super) async fn request_stream(&self, on_queued: impl FnOnce()) -> Result<TestStream, i32> {
        let handle = self.create_handle();
        match handle.request_stream_and_wait(on_queued).await {
            OK => {}
            rv => return Err(rv),
        }
        let stream = handle.release_stream();
        if !stream.is_open() {
            return Err(stream.handle_err.get());
        }
        Ok(TestStream::new(stream))
    }
}

impl SessionHandle {
    /// Dropping the future cancels the request, as its context does in Go.
    pub(super) async fn request_stream_and_wait(&self, on_queued: impl FnOnce()) -> i32 {
        let (tx, rx) = oneshot::channel();
        let rv = self.request_stream(Box::new(move |rv| {
            let _ = tx.send(rv);
        }));
        if rv != ERR_IO_PENDING {
            return rv;
        }
        on_queued();
        rx.await.unwrap_or(ERR_ABORTED)
    }
}

/// A connected datagram socket is enough to test registration, aliasing
/// and shutdown independently of TLS. Peer tests run the full handshake.
fn register_session(p: &SessionPool, key: &SessionAliasKey) -> Rc<Session> {
    p.create_session_helper(key, false, blocked_datagram(), &[]).unwrap()
}

fn activate_test_session(p: &SessionPool, key: &SessionAliasKey) -> Rc<Session> {
    let s = register_session(p, key);
    p.activate_session(key, &s).unwrap();
    s
}

fn start_request(
    request: &SessionRequest,
    key: &SessionAliasKey,
    destination: &SchemeHostPort,
    callback: CompletionOnceCallback,
) -> i32 {
    let k = key.session_key.clone();
    let u = GURL::new(key.destination.serialize().as_bytes());
    request.request(destination.clone(), k.proxy_chain, k.network_anonymization_key, &u, callback)
}

/// The interop harness waits outside the client's network sequence.
/// Dropping the future cancels the request.
async fn request_and_wait(
    request: &SessionRequest,
    key: &SessionAliasKey,
    destination: &SchemeHostPort,
    on_queued: impl FnOnce(),
) -> i32 {
    let (tx, rx) = oneshot::channel();
    let rv = start_request(
        request,
        key,
        destination,
        Box::new(move |rv| {
            let _ = tx.send(rv);
        }),
    );
    if rv != ERR_IO_PENDING {
        return rv;
    }
    on_queued();
    rx.await.unwrap_or(ERR_ABORTED)
}

fn release(request: &SessionRequest) -> Result<Rc<Session>, i32> {
    let handle = request.release_session_handle().ok_or(ERR_CONNECTION_CLOSED)?;
    Ok(handle.session.clone().unwrap())
}

pub(super) async fn acquire(p: &Rc<SessionPool>, key: &SessionAliasKey) -> Result<Rc<Session>, i32> {
    let request = SessionRequest::new(p);
    let wait = request_and_wait(&request, key, &key.destination, || {});
    match tokio::time::timeout(Duration::from_secs(6), wait).await.expect("QUIC session request") {
        OK => release(&request),
        rv => Err(rv),
    }
}

#[track_caller]
fn check_session(got: Result<Rc<Session>, i32>, want: &Rc<Session>) {
    let got = got.expect("QUIC session");
    assert!(Rc::ptr_eq(&got, want), "wrong QUIC session");
}

fn same(a: &Option<Rc<Session>>, b: &Rc<Session>) -> bool {
    a.as_ref().is_some_and(|a| Rc::ptr_eq(a, b))
}

fn owner(s: &Session) -> Rc<QuicCryptoClientConfigOwner> {
    s.crypto_config_handle.borrow().as_ref().expect("configuration handle").owner.clone()
}

#[test]
fn test_quic_clock_skew_detector() {
    let mut ticks = TimeTicks::now();
    let mut wall = crate::internal::base::time_now();
    let d = QuicClockSkewDetector::new(ticks, wall);
    let second = TimeDelta::from_seconds(1);
    for (offset, want) in [
        (TimeDelta::default(), false),
        (second - TimeDelta::from_microseconds(1), false),
        (second, true),
        (TimeDelta::from_seconds(-5), false),
        (TimeDelta::from_seconds(2), true),
        (TimeDelta::default(), false),
    ] {
        ticks += TimeDelta::from_seconds(3);
        wall = wall + (TimeDelta::from_seconds(3) + offset);
        assert_eq!(d.clock_skew_detected(ticks, wall), want, "offset {offset:?}");
    }
}

#[tokio::test]
async fn test_quic_session_key_includes_proxy_and_chain() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(8443);
        let session = activate_test_session(&pool, &key);
        let k = &key.session_key;
        assert!(same(&pool.find_existing_session(k), &session), "missing QUIC session");
        let server = |host: &str| HostPortPair { host: host.into(), port: 8443 };
        let nak = &k.network_anonymization_key;
        let direct = SessionKey::new(&server("proxy.example"), direct_proxy_chain(), nak.clone());
        assert!(!pool.has_active_session(&direct), "QUIC session reused across proxy chains");
        let other = SessionKey::new(&server("other.test"), k.proxy_chain.clone(), nak.clone());
        assert!(!pool.has_active_session(&other), "QUIC session reused across hosts");
    })
    .await;
}

/// Go also passes a nil socket. Here the host cannot return one, and nothing
/// else makes the constructor fail before it registers the session.
#[tokio::test]
async fn test_session_construction() {
    with_pool(|pool| async move {
        let s = register_session(&pool, &test_session_alias_key(443));
        assert!(
            s.h3.send_control_stream.borrow().is_some()
                && s.h3.qpack_encoder_send_stream.borrow().is_some()
                && s.h3.qpack_decoder_send_stream.borrow().is_some()
                && s.h3.max_inbound_header_list_size.get() == QUIC_MAX_HEADER_LIST_SIZE,
            "session returned before initializing HTTP/3"
        );
        s.close().await;
        assert_eq!(pool.sizes(), [0, 0, 0, 1], "closed session retained a configuration handle");
    })
    .await;
}

#[tokio::test]
async fn test_quic_closed_before_activation() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(8443);
        let session = register_session(&pool, &key);
        assert_eq!(pool.sizes(), [1, 0, 1, 0], "unconfirmed session must be registered without an alias");
        session.h3.on_http3_go_away(0);
        assert_eq!(pool.activate_session(&key, &session), Err(ERR_CONNECTION_CLOSED));
        session.close().await;
        assert_eq!(pool.sizes(), [0, 0, 0, 1], "failed handoff retained a session or configuration");
    })
    .await;
}

#[tokio::test]
async fn test_close_all_sessions_keeps_pool() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(443);
        let retired = activate_test_session(&pool, &key);
        retired.h3.on_http3_go_away(4);
        let active = activate_test_session(&pool, &key);
        let config = owner(&active);
        for s in pool.close_all_sessions(ERR_CONNECTION_CLOSED, quic_core::QUIC_CONNECTION_CANCELLED) {
            s.done.wait().await;
        }
        assert_eq!((active.err.get(), retired.err.get()), (ERR_CONNECTION_CLOSED, ERR_CONNECTION_CLOSED));
        assert_eq!(pool.sizes(), [0, 0, 0, 1], "retained a session or an active configuration");
        let next = activate_test_session(&pool, &key);
        assert!(Rc::ptr_eq(&owner(&next), &config), "closing sessions discarded the pool's cached configuration");
        pool.close().await;
        assert_eq!(pool.sizes(), [0; 4], "pool destruction retained cached configurations");
    })
    .await;
}

#[tokio::test]
async fn test_session_pool_cancellation() {
    with_pool(|pool| async move {
        let active = activate_test_session(&pool, &test_session_alias_key(443));
        let unconfirmed = register_session(&pool, &test_session_alias_key(8443));
        pool.close().await;
        for s in [active, unconfirmed] {
            assert_eq!(s.err.get(), ERR_ABORTED);
            let err = s.conn.error().unwrap();
            let frame = err.connection().unwrap();
            assert!(
                !frame.application
                    && frame.code == 0
                    && frame.internal_code() == 70
                    && frame.reason == b"net error"
                    && frame.frame_type == 0,
                "{frame:?}"
            );
        }
    })
    .await;
}

/// A late OnConnectionClosed must not unmap a replacement session.
/// Delay the notification itself without blocking the shared sequence.
#[tokio::test]
async fn test_quic_session_closed_before_pool_notification() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(443);
        let old = activate_test_session(&pool, &key);
        pool.network.fail_resolution();
        let posted = Rc::new(Cell::new(false));
        let on_closed = posted.clone();
        old.conn.set_on_closed(Rc::new(move || on_closed.set(true)));
        old.conn.close_with_quic_error(quic_core::QUIC_CONNECTION_CANCELLED, "close transport").await;
        let result = acquire(&pool, &key).await;
        assert_eq!(result.err(), Some(ERR_NAME_NOT_RESOLVED), "request did not start a new job after transport close");
        let current = activate_test_session(&pool, &key);
        assert!(posted.get());
        let late = old.clone();
        pool.runner.post_task(Box::new(move || late.on_connection_closed()));
        old.done.wait().await;
        check_session(acquire(&pool, &key).await, &current);
    })
    .await;
}

/// Use a real pending header callback so close ordering covers the handle
/// and its stream, including detachment before the posted notification.
fn on_stream_close(s: &Rc<Session>, done: impl FnOnce() + 'static) {
    let st = new_test_client_stream(s);
    activate_test_stream(s, &st);
    let (_, rv) = st.read_initial_headers(Box::new(move |_, rv| {
        assert_eq!(rv, ERR_ABORTED, "read headers on close");
        done();
    }));
    assert_eq!(rv, ERR_IO_PENDING);
}

#[tokio::test]
async fn test_quic_session_unmaps_before_close_callbacks() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(443);
        let s = activate_test_session(&pool, &key);
        let called = Rc::new(Cell::new(false));
        let (seen, p, session) = (called.clone(), pool.clone(), s.clone());
        on_stream_close(&s, move || {
            seen.set(true);
            assert!(!p.has_active_session(&key.session_key), "alias still active in close callback");
            let all = p.all_sessions.borrow();
            assert!(all.iter().any(|s| Rc::ptr_eq(s, &session)), "session destroyed before close callback");
        });
        s.close().await;
        assert!(called.get(), "missing close callback");
    })
    .await;
}

#[tokio::test]
async fn test_session_unmap_after_replacement() {
    for shutdown in [false, true] {
        with_pool(|pool| async move {
            let key = test_session_alias_key(443);
            let old = activate_test_session(&pool, &key);
            let attached = old.create_handle();
            old.h3.on_http3_go_away(4);
            assert!(
                !pool.has_active_session(&key.session_key) && attached.is_connected(),
                "GOAWAY must only unmap the alias"
            );
            let late = old.create_handle();
            assert!(!late.is_connected() && late.session.is_none(), "GOAWAY accepted a new session handle");
            let rv = attached.request_stream_and_wait(|| {}).await;
            assert_eq!(rv, ERR_CONNECTION_CLOSED, "attached handle started a new request after GOAWAY");
            let current = activate_test_session(&pool, &key);
            if !shutdown {
                old.close().await;
                check_session(acquire(&pool, &key).await, &current);
            }
            pool.close().await;
            assert!(
                !old.is_connected() && !current.is_connected() && pool.sizes()[..2] == [0, 0],
                "session survived shutdown"
            );
        })
        .await;
    }
}

#[tokio::test]
async fn test_network_session_keys_and_clock_skew() {
    with_pool(|pool| async move {
        let (a, b) = (test_session_alias_key(443), test_session_alias_key(443));
        let old_a = activate_test_session(&pool, &a);
        let old_b = activate_test_session(&pool, &b);
        let (owner_a, owner_b) = (owner(&old_a), owner(&old_b));
        assert!(!Rc::ptr_eq(&owner_a.config, &owner_b.config), "configurations crossed network keys");
        let pending = SessionRequest::new(&pool);
        pending.pool.take();
        pending.set_session(old_a.create_handle());
        let last_wall_time = &pool.clock_skew_detector.last_wall_time;
        last_wall_time.set(last_wall_time.get() + TimeDelta::from_seconds(-2));
        pool.network.fail_resolution();
        assert_eq!(acquire(&pool, &a).await.err(), Some(ERR_NAME_NOT_RESOLVED), "no new attempt after clock skew");
        check_session(release(&pending), &old_a);
        assert!(
            old_a.is_connected() && old_b.is_connected() && pool.sizes()[..2] == [2, 0],
            "clock skew detached a live handle or left an active alias"
        );
        let current = activate_test_session(&pool, &a);
        assert!(
            Rc::ptr_eq(&owner(&current).config, &owner_a.config)
                && owner_a.num_refs.get() == 2
                && owner_b.num_refs.get() == 1
                && pool.sizes()[2..] == [2, 0],
            "incorrect configuration lifetime after clock skew"
        );
        old_b.close().await;
        assert!(
            pool.sizes()[2..] == [1, 1] && owner_b.num_refs.get() == 0,
            "connection did not release its configuration on close"
        );
        old_a.close().await;
        assert!(
            owner_a.num_refs.get() == 1 && same(&pool.find_existing_session(&a.session_key), &current),
            "old session released its replacement"
        );
        pool.close().await;
        assert!(
            !current.is_connected() && pool.sizes() == [0; 4],
            "shutdown left sessions or crypto configurations"
        );
        assert_eq!(acquire(&pool, &a).await.err(), Some(ERR_ABORTED));
    })
    .await;
}

#[tokio::test]
async fn test_quic_request_handle_before_notification() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(8443);
        let config = pool.create_crypto_config_handle(QuicCryptoClientConfigKey::new(&key.session_key));
        let config_owner = config.owner.clone();
        let job = DirectJob::new(Rc::downgrade(&pool.pool), key.clone(), config);
        let requests = [(); 3].map(|()| SessionRequest::new(&pool));
        let [first, second, removed] = &requests;
        pool.active_jobs.borrow_mut().insert(key.session_key.clone(), job.clone());
        let results = requests.each_ref().map(|r| {
            r.session_key.replace(Some(key.session_key.clone()));
            let (result, callback) = result_cell();
            r.callback.replace(Some(callback));
            job.add_request(r);
            result
        });
        removed.reset();
        let session = register_session(&pool, &key);
        assert!(
            config_owner.num_refs.get() == 2 && !pool.has_active_session(&key.session_key),
            "job and unconfirmed session must own independent handles"
        );
        pool.activate_session(&key, &session).unwrap();
        pool.on_job_complete(&job, OK);
        assert_eq!(results.each_ref().map(|r| r.get()), [Some(OK), Some(OK), None]);
        assert_eq!(config_owner.num_refs.get(), 1, "job did not release its handle");
        assert!(
            removed.was_removed_from_job.get()
                && removed.session.borrow().is_none()
                && removed.callback.borrow().is_none(),
            "cancelled request received a handle"
        );
        {
            let (a, b) = (first.session.borrow(), second.session.borrow());
            let (a, b) = (a.as_ref().unwrap(), b.as_ref().unwrap());
            assert!(
                same(&a.session, &session)
                    && same(&b.session, &session)
                    && !Rc::ptr_eq(a, b)
                    && first.pool.borrow().is_none()
                    && second.pool.borrow().is_none(),
                "completion did not publish both handles"
            );
        }
        assert!(
            first.callback.borrow().is_none() && second.callback.borrow().is_none(),
            "retained completed callback"
        );
        session.h3.on_http3_go_away(4);
        assert!(
            !session.can_open_stream() && !pool.has_active_session(&key.session_key),
            "GOAWAY did not remove stream eligibility"
        );
        let handle = first.release_session_handle().expect("live handle not transferred");
        assert!(same(&handle.session, &session) && first.session.borrow().is_none(), "live handle not transferred");
        assert_eq!(handle.request_stream_and_wait(|| {}).await, ERR_CONNECTION_CLOSED, "GOAWAY allowed a new stream");
        second.reset();
        assert!(
            second.session.borrow().is_none() && session.is_connected() && pool.sizes()[0] == 1,
            "releasing handles disposed a going-away session"
        );
        session.close().await;
        assert!(
            pool.sizes() == [0, 0, 0, 1] && config_owner.num_refs.get() == 0,
            "closed session retained its configuration"
        );
    })
    .await;
}

#[tokio::test]
async fn test_session_handles_closed_before_posted_callbacks() {
    with_pool(|pool| async move {
        let session = activate_test_session(&pool, &test_session_alias_key(443));
        let handle = session.create_handle();
        let pending = SessionRequest::new(&pool);
        pending.set_session(session.create_handle());
        let called = Rc::new(Cell::new(false));
        let seen = called.clone();
        on_stream_close(&session, move || {
            seen.set(true);
            assert!(
                !handle.is_connected() && pending.release_session_handle().is_none(),
                "close task observed a live session handle"
            );
        });
        session.close().await;
        assert!(called.get(), "close task did not run");
    })
    .await;
}

#[tokio::test]
async fn test_quic_detached_handle() {
    with_pool(|pool| async move {
        let session = register_session(&pool, &test_session_alias_key(443));
        let r = SessionRequest::new(&pool);
        r.set_session(session.create_handle());
        session.close().await;
        assert!(r.release_session_handle().is_none() && r.session.borrow().is_some(), "released detached handle");
        r.reset();
        assert!(r.session.borrow().is_none(), "detached handle not released");
    })
    .await;
}

/// Once the completion has run, a caller that wakes up with both signals
/// ready must see its result. No completed callback remains on the request.
#[tokio::test]
async fn test_quic_session_completion_before_cancellation() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(443);
        pool.network.fail_resolution();
        for _ in 0..16 {
            let request = SessionRequest::new(&pool);
            let (result, callback) = result_cell();
            assert_eq!(start_request(&request, &key, &key.destination, callback), ERR_IO_PENDING);
            // Observe the published job on its sequence before canceling.
            let job = pool.active_jobs.borrow().get(&key.session_key).cloned().unwrap();
            job.done.wait().await;
            pool.cancel_request(&request);
            assert_eq!(result.get(), Some(ERR_NAME_NOT_RESOLVED), "lost completed result");
            assert!(
                request.pool.borrow().is_none()
                    && request.callback.borrow().is_none()
                    && request.session.borrow().is_none(),
                "completed request retained its callback"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn test_quic_request_retry_cancels_sibling() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(443);
        pool.network.fail_resolution();
        let requests = Rc::new([SessionRequest::new(&pool), SessionRequest::new(&pool)]);
        let next = SessionRequest::new(&pool);
        let (retry, on_retry) = result_cell();
        let on_retry = Rc::new(Cell::new(Some(on_retry)));
        let calls = Rc::new(Cell::new(0));
        for i in 0..2 {
            let (pool, key, siblings) = (pool.clone(), key.clone(), requests.clone());
            let (calls, next, on_retry) = (calls.clone(), next.clone(), on_retry.clone());
            let destination = key.destination.clone();
            let callback_key = key.clone();
            let rv = start_request(
                &requests[i],
                &key,
                &destination,
                Box::new(move |rv| {
                    calls.set(calls.get() + 1);
                    assert!(rv == ERR_NAME_NOT_RESOLVED && calls.get() == 1, "original callback {}: {rv}", calls.get());
                    // Either waiter can run first. The new job has the same key
                    // but must never detach a waiter from the completed job.
                    let rv = start_request(&next, &callback_key, &callback_key.destination, on_retry.take().unwrap());
                    assert_eq!(rv, ERR_IO_PENDING);
                    pool.cancel_request(&siblings[1 - i]);
                }),
            );
            assert_eq!(rv, ERR_IO_PENDING);
        }
        settle().await;
        assert_eq!((retry.get(), calls.get()), (Some(ERR_NAME_NOT_RESOLVED), 1));
    })
    .await;
}

#[tokio::test]
async fn test_direct_job_start_result() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(8443);
        let resolved = Rc::new(Cell::new(0));
        let count = resolved.clone();
        pool.network.set_resolve(move || {
            count.set(count.get() + 1);
            async { Err(ERR_NAME_NOT_RESOLVED) }
        });
        for pending in [false, true] {
            let destination = if pending { key.destination.clone() } else { SchemeHostPort::default() };
            let want = i32::from(pending);
            let mut queued = 0;
            let request = SessionRequest::new(&pool);
            let rv = request_and_wait(&request, &key, &destination, || queued += 1).await;
            assert_eq!(
                (rv, queued, resolved.get(), request.was_added_to_job.get()),
                (ERR_NAME_NOT_RESOLVED, want, want, pending),
                "pending={pending}"
            );
            assert!(
                request.callback.borrow().is_none()
                    && request.pool.borrow().is_none()
                    && pool.active_jobs.borrow().is_empty()
                    && pool.sizes()[2] == 0,
                "completed request retained an active job, callback or configuration"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn test_direct_job_requires_final_host_result() {
    for resolve in [true, false] {
        with_pool(|pool| async move {
            pool.network.set_resolve(move || async move {
                if resolve {
                    return Err(ERR_IO_PENDING);
                }
                Ok(ServiceEndpoint { addr: Some(proxy_endpoint()), ..ServiceEndpoint::default() })
            });
            pool.network.set_dial(|_| async { Err(ERR_IO_PENDING) });
            let result = acquire(&pool, &test_session_alias_key(443)).await;
            assert_eq!(result.err(), Some(ERR_UNEXPECTED), "resolve={resolve}");
        })
        .await;
    }
}

/// A request in flight. Dropping it, or cancel_request, is Go's context cancellation.
struct Pending {
    request: Rc<SessionRequest>,
    result: Rc<Cell<Option<i32>>>,
}

impl Pending {
    fn start(pool: &Rc<SessionPool>, key: &SessionAliasKey) -> Pending {
        let request = SessionRequest::new(pool);
        let (result, callback) = result_cell();
        assert_eq!(start_request(&request, key, &key.destination, callback), ERR_IO_PENDING);
        Pending { request, result }
    }

    #[track_caller]
    fn session(&self) -> Result<Rc<Session>, i32> {
        match self.result.get().expect("request still pending") {
            OK => release(&self.request),
            rv => Err(rv),
        }
    }
}

#[tokio::test]
async fn test_quic_job_completion() {
    for mode in ["success", "failure", "cancel-first", "cancel-last", "pool-close", "no-waiters", "shutdown"] {
        with_pool(|pool| async move {
            let key = test_session_alias_key(8443);
            let (release_tx, release_rx) = oneshot::channel::<()>();
            let (calls, release_rx) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(Some(release_rx))));
            let count = calls.clone();
            pool.network.set_resolve(move || {
                count.set(count.get() + 1);
                let released = release_rx.take().expect("duplicate DNS request");
                async move {
                    let _ = released.await;
                    if mode == "failure" {
                        return Err(ERR_QUIC_PROTOCOL_ERROR);
                    }
                    Ok(ServiceEndpoint { addr: Some(proxy_endpoint()), ..ServiceEndpoint::default() })
                }
            });
            let one = Pending::start(&pool, &key);
            settle().await;
            assert_eq!(calls.get(), 1, "{mode}: resolver not started");
            let job = pool.active_jobs.borrow().get(&key.session_key).cloned().unwrap();
            assert!(job.key == key, "{mode}: wrong QUIC destination or key");
            if ["cancel-last", "no-waiters", "shutdown"].contains(&mode) {
                pool.cancel_request(&one.request);
                assert!(
                    pool.active_jobs.borrow().get(&key.session_key).is_some_and(|j| Rc::ptr_eq(j, &job))
                        && job.requests.borrow().is_empty()
                        && pool.active_sessions.borrow().is_empty(),
                    "{mode}: CancelRequest stopped the shared connection attempt"
                );
            }
            if mode == "shutdown" {
                pool.close().await;
                assert!(job.done.is_closed(), "shutdown did not wait for the resolver");
                assert!(
                    pool.active_jobs.borrow().is_empty() && pool.active_sessions.borrow().is_empty(),
                    "job or session survived shutdown"
                );
                return;
            }
            let two = (mode != "no-waiters").then(|| Pending::start(&pool, &key));
            if mode == "cancel-first" {
                pool.cancel_request(&one.request);
            }
            let mut active = None;
            if mode == "pool-close" {
                pool.close().await;
            } else if mode != "failure" {
                // An alias that appeared during resolution completes the same job
                // without opening a second datagram socket.
                active = Some(activate_test_session(&pool, &key));
            }
            let _ = release_tx.send(());
            job.done.wait().await;
            assert_eq!(calls.get(), 1, "{mode}: attempts");
            if mode == "failure" || mode == "pool-close" {
                let want = Some(if mode == "failure" { ERR_QUIC_PROTOCOL_ERROR } else { ERR_ABORTED });
                assert_eq!((one.session().err(), two.unwrap().session().err()), (want, want), "{mode}");
                let recent = usize::from(mode == "failure");
                assert_eq!(pool.sizes()[2..], [0, recent], "{mode}: failed job leaked or lost its crypto handle");
                return;
            }
            let active = active.unwrap();
            match two {
                None => check_session(acquire(&pool, &key).await, &active),
                Some(two) => check_session(two.session(), &active),
            }
            if mode == "success" {
                check_session(one.session(), &active);
            } else {
                assert_eq!(one.result.get(), None, "{mode}: canceled request completed");
            }
            assert!(
                pool.sizes()[0] == 1 && owner(&active).num_refs.get() == 1,
                "{mode}: session must retain the only remaining crypto handle"
            );
            pool.close().await;
            assert!(!active.is_connected(), "{mode}: lost QUIC connection");
        })
        .await;
    }
}

/// Rust only: a dropped request leaves its job, and a session that has closed
/// is not kept alive by its own transport.
#[tokio::test]
async fn test_quic_released_after_close() {
    with_pool(|pool| async move {
        let key = test_session_alias_key(443);
        pool.network.set_resolve(|| std::future::pending());
        let request = Pending::start(&pool, &key);
        let job = pool.active_jobs.borrow().get(&key.session_key).cloned().unwrap();
        drop(request);
        assert!(job.requests.borrow().is_empty(), "dropped request still in its job");
        let session = Rc::downgrade(&register_session(&pool, &key));
        session.upgrade().unwrap().close().await;
        settle().await;
        assert!(session.upgrade().is_none(), "closed session is still referenced");
    })
    .await;
}
