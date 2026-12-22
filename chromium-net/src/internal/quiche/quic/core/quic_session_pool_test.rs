// Rust translation of internal/quiche/quic/core/quic_session_pool_test.go (naiveproxy-go e610e492).

use std::collections::HashSet;
use std::io;
use std::rc::Rc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use super::quic_connection_alarms_test::*;
use super::quic_chromium_packet_writer_test::net_cause;
use super::quic_interop_test::*;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::net::base::{
    create_transient, direct_proxy_chain, net_error_to_io_error, HostPortPair, ERR_ABORTED, ERR_CONNECTION_CLOSED,
    ERR_IO_PENDING,
};
use crate::internal::net::http::serverproperties::{ServerNetworkStats, ServerProperties};
use crate::internal::net::quic::SessionKey;
use crate::internal::net::ssl;
use crate::internal::testutil::on_sequence;
use crate::internal::url::{checked_https_origin, SchemeHostPort};

pub(super) fn test_client_config() -> crypto::ClientConfig {
    let hosts = HashSet::from(["proxy.example".to_string()]);
    let runner = stopped_task_runner();
    ssl::NativeClientContext::new(&runner, Some(ssl::new_naive_config_service()), None)
        .new_quic_crypto_config(hosts)
        .for_server("proxy.example", 443)
        .expect("QUIC SSL_CTX")
}

pub(super) fn new_session(
    udp: HostDatagramConn,
    pool: Option<&Rc<QuicSessionPool>>,
    key: SessionKey,
    require_confirmation: bool,
    cfg: &crypto::ClientConfig,
) -> Result<Rc<Session>, QuicError> {
    let s = QuicSessionPool::new_client_session(pool, udp, key, require_confirmation, Some(cfg))?;
    if s.alarm_factory.borrow().task_runner.is_none() {
        *s.alarm_factory.borrow_mut() = test_alarm_factory();
    }
    s.initialize(None)?;
    Ok(s)
}

/// Transport-only tests reserve the same three IDs without installing
/// an HTTP/3 decoder. The echo peer sends raw unidirectional streams.
pub(super) fn initialize_test_streams(s: &Session) {
    for typ in [0, 3, 2] {
        assert!(s.open_static_stream(typ).is_some(), "missing static stream credit");
    }
}

pub(super) fn test_static_streams(s: &Session) -> [Rc<Stream>; 3] {
    [2, 6, 10].map(|id| s.stream(id).expect("static stream"))
}

pub(super) fn new_test_session_pool() -> Rc<QuicSessionPool> {
    QuicSessionPool::new(ServerProperties::new())
}

/// The network sequence of the pool is the LocalSet of the test.
pub(super) fn new_running_session_pool(runner: &Rc<SingleThreadTaskRunner>) -> Rc<QuicSessionPool> {
    let pool = new_test_session_pool();
    *pool.runner.borrow_mut() = Some(runner.clone());
    pool
}

/// NewSession with the static streams.
pub(super) trait NewTestTransport {
    fn new_test_transport(
        &self,
        udp: HostDatagramConn,
        key: SessionKey,
        require_confirmation: bool,
        cfg: &crypto::ClientConfig,
    ) -> Result<Rc<Session>, QuicError>;
}

impl NewTestTransport for Rc<QuicSessionPool> {
    fn new_test_transport(
        &self,
        udp: HostDatagramConn,
        key: SessionKey,
        require_confirmation: bool,
        cfg: &crypto::ClientConfig,
    ) -> Result<Rc<Session>, QuicError> {
        let s = new_session(udp, Some(self), key, require_confirmation, cfg)?;
        initialize_test_streams(&s);
        Ok(s)
    }
}

pub(super) fn test_proxy_key(port: u16) -> SessionKey {
    let server = HostPortPair { host: "proxy.example".into(), port };
    SessionKey::new(&server, direct_proxy_chain(), create_transient())
}

fn test_origin(key: &SessionKey) -> SchemeHostPort {
    checked_https_origin(&key.server_id.host, key.server_id.port)
}

impl Session {
    /// The attempt that waited for the handshake activates the session.
    pub(super) fn confirm_connection(&self) -> Result<(), QuicError> {
        if self.require_confirmation && !self.one_rtt_keys_available() {
            return Err(QuicError::new("activation before handshake confirmation"));
        }
        self.activate()
    }

    /// s.fail(err, silent) followed by s.tearDownLocalConnectionState()
    fn fail_and_tear_down(&self, err: impl Into<QuicError>, silent: bool) {
        self.fail(err.into(), silent);
        self.tear_down_local_connection_state();
    }

    fn before_handshake(&self) {
        self.crypto_stream.state.set(HandshakeState::HandshakeStart);
        self.sent.handshake_finished.set(false);
    }
}

impl QuicSessionPool {
    fn cached_rtt(&self, key: &SessionKey) -> i64 {
        self.get_server_network_stats_smoothed_rtt(key).in_microseconds()
    }

    fn cache_rtt(&self, key: &SessionKey, srtt: TimeDelta) {
        let stats = ServerNetworkStats { srtt, ..Default::default() };
        self.http_server_properties.set_server_network_stats(
            &test_origin(key),
            &key.network_anonymization_key,
            stats,
        );
    }
}

#[test]
fn test_server_network_stats() {
    for (srtt, initial) in [(0, INITIAL_RTT), (7, ms(10)), (129000, ms(129)), (3000000, sec(1))] {
        let (pool, key) = (new_test_session_pool(), test_proxy_key(443));
        pool.cache_rtt(&key, TimeDelta::from_microseconds(srtt));
        let s = active_test_session_in(Some(&pool), key.clone());
        s.sent.set_from_config(&s.config());
        let b = s.crypto_stream.set_transport_parameters().unwrap();
        let p = parse_transport_parameters(&b, false).unwrap();
        assert_eq!(p.initial_round_trip_time_us.value, srtt as u64, "initial_round_trip_time");
        assert_eq!(s.sent.rtt.borrow().smoothed_or_initial_rtt(), initial, "sender RTT");
        assert_eq!(s.sent.probe_timeout_delay(PacketNumberSpace::InitialData), initial * 3, "first PTO");
        // 1-RTT keys installed, HANDSHAKE_DONE outstanding
        s.sent.handshake_finished.set(false);
        s.notify_session_going_away();
        assert_eq!(pool.cached_rtt(&key), initial.in_microseconds(), "cached by GOAWAY");
        s.sent.rtt.borrow_mut().update_rtt(ms(51), TimeDelta::ZERO, TimeTicks::now());
        s.fail_and_tear_down(QuicError::new("close"), false);
        assert_eq!(pool.cached_rtt(&key), 51000, "cached by close");
        let early = active_test_session_in(Some(&pool), key.clone());
        early.crypto_stream.state.set(HandshakeState::HandshakeStart);
        early.fail_and_tear_down(QuicError::new("0-RTT connection failed"), true);
        assert_eq!(pool.cached_rtt(&key), 0, "failed handshake left cached RTT");
    }
}

/// Go also calls ConfirmConnection with a canceled context. The attempt does
/// not wait here, so it has nothing to cancel.
#[test]
fn test_confirm_connection_policy() {
    let (pool, key) = (new_test_session_pool(), test_proxy_key(443));
    let broken = || pool.was_quic_recently_broken(&key);
    let attempt = || {
        let s = active_test_session_in(Some(&pool), key.clone());
        s.before_handshake();
        s
    };
    let complete = |s: &Session| {
        s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
        s.on_crypto_handshake_complete();
    };
    let cold = attempt();
    assert!(cold.require_confirmation, "fresh pool did not require confirmation");
    assert!(cold.confirm_connection().is_err(), "activated before 1-RTT");
    complete(&cold);
    cold.confirm_connection().unwrap();
    assert!(cold.pool_active.get(), "1-RTT not activated");
    cold.notify_session_going_away();
    assert!(!cold.pool_active.get() && pool.ever_worked.get() && !broken(), "wrong state after GOAWAY");

    let inactive = attempt();
    assert!(!inactive.require_confirmation, "warm pool unexpectedly required confirmation");
    inactive.fail_and_tear_down(QuicError::Closed, true);
    assert!(!broken() && pool.cached_rtt(&key) == 0, "inactive failure marked recently broken or retained RTT");

    let active = attempt();
    active.confirm_connection().unwrap();
    active.fail_and_tear_down(QuicError::Closed, true);
    assert!(broken(), "active failure did not mark recently broken");
    let retry = attempt();
    assert!(retry.require_confirmation, "recent failure not honored");
    let never_active = attempt();
    never_active.fail_and_tear_down(QuicError::Closed, true);
    assert!(broken(), "inactive failure cleared earlier failure");
    complete(&retry);
    assert!(broken(), "handshake completion cleared recently broken too early");
    retry.confirm_connection().unwrap();
    assert!(retry.pool_active.get(), "activation should not require HANDSHAKE_DONE");
    let overlapping = attempt();
    retry.fail_and_tear_down(QuicError::Closed, true);
    assert!(
        !broken() && !attempt().require_confirmation && overlapping.require_confirmation,
        "confirmation applies only to future attempts"
    );
}

#[test]
fn test_pool_going_away_keeps_stream_requests() {
    let (pool, key) = (new_test_session_pool(), test_proxy_key(443));
    let s = active_test_session_in(Some(&pool), key.clone());
    pool.cache_rtt(&key, ms(17));
    s.on_session_going_away();
    assert_eq!(pool.cached_rtt(&key), 17000, "inactive alias changed pool RTT");
    s.confirm_connection().unwrap();
    let measure = |rtt, at| s.sent.rtt.borrow_mut().update_rtt(rtt, TimeDelta::ZERO, at);
    measure(ms(38), s.start());
    let queue = || {
        let request = Rc::new(TestStreamRequest::default());
        let result = s.try_create_stream(request.clone()).map(drop);
        (request, result)
    };
    let pending = Err(QuicError::Net(ERR_IO_PENDING));
    let (request, result) = queue();
    assert!(result == pending && s.num_pending_stream_requests() == 1, "request not queued");
    s.on_session_going_away();
    assert!(
        pool.cached_rtt(&key) == 38000
            && !s.pool_active.get()
            && !s.going_away.get()
            && s.num_pending_stream_requests() == 1,
        "clock rotation cancelled pending work or kept the alias"
    );
    measure(ms(80), s.start() + sec(1));
    s.on_session_going_away();
    assert_eq!(pool.cached_rtt(&key), 38000, "rotated the same alias twice");
    let grant = |streams| {
        s.ietf_stream_id_manager.borrow().bidirectional.outgoing_max_streams.set(streams);
        s.on_can_create_new_outgoing_stream(false);
    };
    grant(1);
    assert!(matches!(*request.result.borrow(), Some(Ok(_))), "queued request did not receive credit");
    let (next, result) = queue();
    assert!(result == pending && s.num_pending_stream_requests() == 1, "second request not queued");
    s.notify_session_going_away();
    grant(2);
    assert!(queue().1 == Err(QuicError::Closed) && s.going_away.get(), "new stream opened after GOAWAY");
    assert!(
        s.create_incoming_stream(1).is_ok_and(|incoming| incoming.is_none()),
        "checked stream direction after GOAWAY"
    );
    assert!(next.result.borrow().is_none(), "GOAWAY completed an existing stream request");
    s.fail_and_tear_down(QuicError::Closed, true);
    let result = next.result.borrow();
    let err = result.as_ref().expect("connection close left request pending").as_ref().err();
    assert_eq!(err, Some(&QuicError::Net(ERR_CONNECTION_CLOSED)), "connection close did not cancel queued request");
}

#[test]
fn test_pool_ping_timeout_after_blackhole() {
    for (name, code, complete, active, reduced, want) in [
        ("defaults", Q_TOO_MANY_RTOS, true, false, REDUCED_PING_TIMEOUT, PING_TIMEOUT),
        ("retransmissions", Q_TOO_MANY_RTOS, true, false, sec(4), sec(4)),
        ("active-idle", Q_NETWORK_IDLE_TIMEOUT, true, true, sec(3), sec(3)),
        ("inactive-idle", Q_NETWORK_IDLE_TIMEOUT, true, false, sec(3), PING_TIMEOUT),
        ("unconfirmed", Q_TOO_MANY_RTOS, false, true, sec(3), PING_TIMEOUT),
        ("longer", Q_TOO_MANY_RTOS, true, true, sec(60), PING_TIMEOUT),
        ("other-close", Q_PACKET_WRITE_ERROR, true, true, sec(1), PING_TIMEOUT),
    ] {
        let (pool, key) = (new_test_session_pool(), test_proxy_key(443));
        let session = || active_test_session_in(Some(&pool), key.clone());
        let s = session();
        assert!(
            pool.ping_timeout.get() == PING_TIMEOUT && pool.reduced_ping_timeout.get() == REDUCED_PING_TIMEOUT,
            "wrong default PING interval"
        );
        pool.reduced_ping_timeout.set(reduced);
        s.before_handshake();
        if complete {
            s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
        }
        s.pending_stream_map.borrow_mut().insert(3, PendingStream::new(3, &s));
        if active {
            s.create_stream(0);
        }
        let in_flight = session();
        s.fail_and_tear_down(new_connection_close_frame(code, 0, "test", 0), true);
        assert!(
            pool.ping_timeout.get() == want && in_flight.ping_manager.keep_alive_timeout.get() == PING_TIMEOUT,
            "{name}: pool {:?}, existing {:?}",
            pool.ping_timeout.get(),
            in_flight.ping_manager.keep_alive_timeout.get()
        );
        let next = session();
        next.create_stream(0);
        next.set_ping_alarm(next.start());
        assert_eq!(next.ping_manager.alarm.get() - next.start(), want, "{name}: new ping interval");
    }
}

#[test]
fn test_session_pool_shares_network_state_across_keys() {
    let p = new_test_session_pool();
    let (a, b) = (test_proxy_key(443), test_proxy_key(443));
    let attempt = |p: &Rc<QuicSessionPool>, key: &SessionKey| active_test_session_in(Some(p), key.clone());
    let (first, pending) = (attempt(&p, &a), attempt(&p, &b));
    assert!(first.require_confirmation && pending.require_confirmation, "new pool allowed early activation");
    first.on_crypto_handshake_complete();
    assert!(
        pending.require_confirmation && !attempt(&p, &b).require_confirmation,
        "handshake completion must affect future attempts only"
    );
    assert!(attempt(&new_test_session_pool(), &a).require_confirmation, "unrelated pool's network state changed");
    first.sent.rtt.borrow_mut().update_rtt(ms(37), TimeDelta::ZERO, first.start());
    p.reduced_ping_timeout.set(sec(4));
    first.fail_and_tear_down(new_connection_close_frame(Q_TOO_MANY_RTOS, 0, "blackhole", 0), true);
    let stats = |key: &SessionKey| {
        p.http_server_properties.get_server_network_stats(&test_origin(key), &key.network_anonymization_key)
    };
    assert!(
        stats(&a).is_some_and(|stats| stats.srtt == ms(37) && stats.bandwidth_estimate != 0) && stats(&b).is_none(),
        "RTT or bandwidth estimate crossed anonymization keys"
    );
    let next = attempt(&p, &b);
    assert!(
        next.ping_manager.keep_alive_timeout.get() == sec(4)
            && pending.ping_manager.keep_alive_timeout.get() == PING_TIMEOUT,
        "PING change not confined to subsequent connections"
    );
    next.confirm_connection().unwrap();
    next.crypto_stream.state.set(HandshakeState::HandshakeStart);
    next.fail_and_tear_down(QuicError::Closed, true);
    assert!(
        p.was_quic_recently_broken(&b)
            && !p.was_quic_recently_broken(&a)
            && attempt(&p, &b).require_confirmation
            && !attempt(&p, &a).require_confirmation,
        "recently broken service crossed anonymization keys"
    );
    p.set_has_quic_ever_worked_on_current_network(false);
    assert!(attempt(&p, &a).require_confirmation, "new network did not require confirmation");
    p.set_has_quic_ever_worked_on_current_network(true);
    assert!(
        !attempt(&p, &a).require_confirmation && attempt(&p, &b).require_confirmation,
        "job completion reset per-key failure state"
    );
}

#[tokio::test]
async fn test_create_session_and_cancel_before_crypto_connect() {
    on_sequence(|runner| async move {
        let p = new_running_session_pool(&runner);
        p.set_has_quic_ever_worked_on_current_network(true);
        let key = test_proxy_key(443);
        let service = HostPortPair { host: key.server_id.host.clone(), port: key.server_id.port };
        let properties = &p.http_server_properties;
        properties.mark_alternative_service_recently_broken(&service, &key.network_anonymization_key);
        let snapshot = p.was_quic_recently_broken(&key);
        properties.confirm_alternative_service(&service, &key.network_anonymization_key);
        let socket = || hook_datagram(|packet| Poll::Ready(Ok(packet.len())));
        let limit = Duration::from_secs(2);
        for start in [false, true] {
            let (a, peer) = socket();
            let s = p.new_test_transport(a, key.clone(), snapshot, &test_client_config()).unwrap();
            let reader = s.reader().expect("no reader");
            assert!(
                s.require_confirmation && !reader.started.get() && !reader.read_pending.get() && peer.closes() == 0,
                "lost per-attempt snapshot or read too early"
            );
            if start {
                s.start_reading();
                s.start_reading();
                assert!(
                    same_object(s.reader().as_ref(), Some(&reader)) && reader.read_pending.get(),
                    "StartReading posted duplicate reads"
                );
            }
            let result = s.start_crypto_connect();
            s.cancel_crypto_connect(QuicError::Canceled);
            assert_eq!(result.await.unwrap(), Err(QuicError::Canceled));
            let closes = async { tokio::join!(s.close(), s.close()) };
            tokio::time::timeout(limit, closes).await.expect("Close before CryptoConnect blocked");
            assert!(
                s.reader().is_none()
                    && s.activate().is_err()
                    && s.crypto_stream.conn.borrow().is_none()
                    && s.crypto_stream.configured.get(),
                "pending session survived shutdown"
            );
        }
        let (a, peer) = socket();
        let cfg = test_client_config();
        let s = QuicSessionPool::new_client_session(Some(&p), a, key.clone(), false, Some(&cfg)).unwrap();
        let h = &s.crypto_stream;
        assert!(
            s.connection.visitor.borrow().upgrade().is_none()
                && s.sent.unacked.packets.borrow().capacity() == 0
                && same_object(h.session.as_ref().and_then(|s| s.upgrade()).as_ref(), Some(&s)),
            "transport initialized before the application registered its session"
        );
        assert!(
            h.conn.borrow().is_some() && h.session_cache.borrow().is_some(),
            "missing crypto stream or SSL before Initialize"
        );
        assert!(!h.configured.get(), "CryptoConnect setup ran during session construction");
        tokio::time::timeout(limit, s.close()).await.expect("Close before Initialize blocked");
        assert!(
            h.conn.borrow().is_none()
                && h.configured.get()
                && h.session_cache.borrow().is_none()
                && h.proof_verifier.borrow().is_none(),
            "closing a session before Initialize retained TLS state"
        );
        assert_eq!(peer.closes(), 1, "discarded constructor did not close UDP");
    })
    .await;
}

#[tokio::test]
async fn test_session_initialization_failure() {
    on_sequence(|_| async move {
        let pool = new_test_session_pool();
        let (client, peer) = hook_datagram(|packet| Poll::Ready(Ok(packet.len())));
        let cfg = test_client_config();
        let s = QuicSessionPool::new_client_session(Some(&pool), client, test_proxy_key(443), false, Some(&cfg)).unwrap();
        // The first application of the local config normally has no peer
        // parameters. Supply an incomplete negotiated config to fail after
        // the visitor and unacked map have been installed.
        s.config_mut().negotiated = true;
        assert!(s.initialize(None).is_err(), "accepted missing connection IDs");
        let capacity = || s.sent.unacked.packets.borrow().capacity();
        assert!(
            same_object(s.connection.visitor.borrow().upgrade().as_ref(), Some(&s)) && capacity() != 0,
            "did not enter Initialize"
        );
        tokio::time::timeout(Duration::from_secs(2), s.close()).await.expect("Close blocked");
        assert!(
            capacity() == 0 && s.reader().is_none() && s.crypto_stream.conn.borrow().is_none(),
            "connection retained transport resources"
        );
        assert_eq!(peer.closes(), 1, "datagram socket remained open");
    })
    .await;
}

/// Withholds every reply until it is released. Go closes this socket from the
/// test; here the session owns it, so stopping it fails its reads.
struct GatedHandshake {
    early: EarlyGate,
    release: Gate,
    stop: Gate,
}

/// The controls of one gated attempt.
struct Gated {
    early: Gate,
    release: Gate,
    stop: Gate,
}

impl HostDatagram for GatedHandshake {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.early.poll_send(cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if self.stop.poll(cx).is_ready() {
            return Poll::Ready(Err(net_error_to_io_error(ERR_ABORTED)));
        }
        ready!(self.release.poll(cx));
        self.early.conn.poll_recv(cx, buf)
    }
}

fn gated(udp: HostDatagramConn) -> (HostDatagramConn, Gated) {
    let gate = Gated { early: Gate::default(), release: Gate::default(), stop: Gate::default() };
    let early = gate.early.clone();
    let (release, stop) = (gate.release.clone(), gate.stop.clone());
    let udp = wrap(udp, |conn| GatedHandshake { early: EarlyGate::new(conn, early, false), release, stop });
    (udp, gate)
}

fn start_gated(p: &InteropServer) -> (Rc<Session>, Gated, ConnectResult) {
    let (udp, gate) = gated(dial_udp(p.port));
    let s = p.new_transport(udp);
    let result = s.start_crypto_connect();
    assert!(s.early_application_state().is_some(), "missing cached state");
    (s, gate, result)
}

#[tokio::test]
async fn test_quic_interop_confirm_after_interrupted_early_data() {
    for mode in ["complete", "cancel", "disconnect"] {
        on_sequence(|runner| async move {
            let Some(p) = echo_server(&runner, &["two-tickets"]) else { return };
            let first = p.dial().await;
            first.confirm_connection().unwrap();
            first.set_application_state(b"settings");
            p.echo(&first, b"two tickets").await;
            first.close().await;

            // A session activated with the first ticket disappears before
            // any 1-RTT response reaches the client.
            let (old, cut, first_result) = start_gated(&p);
            assert!(!old.require_confirmation, "warm session should activate immediately");
            within(4 * SECOND, "early activation", first_result).await.unwrap().unwrap();
            old.confirm_connection().unwrap();
            let st = old.open_stream().await.unwrap();
            st.write_or_buffer_data(b"early request", false).unwrap();
            within(4 * SECOND, "0-RTT request", cut.early.wait()).await;
            cut.stop.open();
            within(4 * SECOND, "early disconnect", old.done()).await;
            assert!(p.recently_broken(), "early disconnect was not recorded");

            // The second ticket still permits 0-RTT SETTINGS. Application
            // requests must wait until the new TLS handshake completes.
            let (s, gate, mut result) = start_gated(&p);
            assert!(s.require_confirmation, "second ticket did not require confirmation");
            test_static_streams(&s)[0].write_or_buffer_data(&[0, 4, 0], false).unwrap();
            within(4 * SECOND, "0-RTT SETTINGS", gate.early.wait()).await;
            assert!(result.try_recv().is_err(), "returned before peer response");
            let want = match mode {
                "complete" => {
                    gate.release.open();
                    Ok(())
                }
                "cancel" => {
                    s.cancel_crypto_connect(QuicError::Canceled);
                    Err(QuicError::Canceled)
                }
                _ => {
                    gate.stop.open();
                    Err(QuicError::Net(ERR_ABORTED))
                }
            };
            let result = within(4 * SECOND, "hung confirmation", result).await.unwrap();
            let result = result.map_err(|err| net_cause(&err).map_or(err, QuicError::Net));
            assert_eq!(result, want, "confirmation ({mode})");
            if mode != "complete" {
                s.close().await;
                assert!(!s.pool_active.get() && p.recently_broken(), "failed activation cleared previous failure");
                return;
            }
            s.confirm_connection().unwrap();
            assert!(
                s.early_data_accepted() && p.recently_broken(),
                "expected accepted 0-RTT and deferred service confirmation"
            );
            s.set_application_state(b"settings");
            p.echo(&s, b"confirmed request").await;
            s.notify_session_going_away();
            assert!(!p.recently_broken(), "GOAWAY did not confirm recovered session");
            let (next, last, last_result) = start_gated(&p);
            assert!(!next.require_confirmation, "subsequent session still waiting for 1-RTT");
            within(4 * SECOND, "early activation", last_result).await.unwrap().unwrap();
            next.confirm_connection().unwrap();
            last.release.open();
            p.echo(&next, b"resumed").await;
            next.close().await;
            s.close().await;
        })
        .await;
    }
}

#[tokio::test]
async fn test_quic_interop_create_session_attempt() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &["accept"]) else { return };
        let first = p.dial().await;
        first.confirm_connection().unwrap();
        first.set_application_state(b"settings");
        p.echo(&first, b"ticket").await;
        first.close().await;

        let (udp, gate) = gated(dial_udp(p.port));
        let s = p.pool.new_test_transport(udp, p.key.clone(), true, &p.config()).unwrap();
        s.start_reading();
        let mut result = s.start_crypto_connect();
        assert!(s.early_application_state().is_some(), "missing 0-RTT state");
        test_static_streams(&s)[0].write_or_buffer_data(&[0, 4, 0], false).unwrap();
        within(4 * SECOND, "0-RTT SETTINGS", gate.early.wait()).await;
        assert!(result.try_recv().is_err(), "0-RTT finished a confirmation-required attempt");
        gate.release.open();
        within(4 * SECOND, "handshake", result).await.unwrap().unwrap();
        assert!(!s.pool_active.get() && s.early_data_accepted(), "wrong activation or early data state");
        s.activate().unwrap();
        p.echo(&s, b"request").await;
        s.close().await;
    })
    .await;
}
