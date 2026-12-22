// Rust translation of internal/quiche/quic/core/tls_handshaker_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::quic_connection_alarms_test::*;
use super::quic_interop_test::*;
use super::quic_session_pool_test::*;
use super::quic_session_test::*;
use super::*;
use crate::internal::base::time_now;
use crate::internal::boringssl::ssl as bssl;
use crate::internal::net::base::ERR_QUIC_HANDSHAKE_FAILED;
use crate::internal::testutil::on_sequence;

/// The session and its handshaker. The pool's pump does not run.
pub(super) fn initial_test_handshaker() -> Rc<Session> {
    test_handshaker_for(&test_client_config())
}

pub(super) fn test_handshaker_for(cfg: &crypto::ClientConfig) -> Rc<Session> {
    let pool = new_test_session_pool();
    *pool.runner.borrow_mut() = Some(stopped_task_runner());
    new_session(blocked_datagram(), Some(&pool), empty_session_key(), false, cfg).unwrap()
}

/// h.QUICConn != nil and h.GetSession() != nil
pub(super) fn connection_and_ticket(h: &TLSClientHandshaker) -> (bool, bool) {
    let conn = h.conn.borrow();
    (conn.is_some(), conn.as_ref().is_some_and(|conn| conn.get_session().is_some()))
}

#[test]
fn test_tls_client_config_order() {
    let mut cfg = test_client_config();
    cfg.server_id.host = "s".repeat(256);
    cfg.ssl_config.trust_anchor_ids = Some(vec![3, 1]);
    let shares_cache = |h: &TLSClientHandshaker, cfg: &crypto::ClientConfig| {
        Rc::ptr_eq(h.session_cache.borrow().as_ref().unwrap(), cfg.session_cache.as_ref().unwrap())
    };
    let s = test_handshaker_for(&cfg);
    let h = &s.crypto_stream;
    assert_eq!(h.crypto_connect(), Err(QuicError::Net(ERR_QUIC_HANDSHAKE_FAILED)), "early SNI failure");
    assert!(
        cfg.server_id.host.len() == 256 && shares_cache(h, &cfg) && connection_and_ticket(h) == (true, false),
        "SNI failure must follow SSL_new and leave the caller configuration intact"
    );

    cfg.server_id.host = "proxy.example".into();
    let s = test_handshaker_for(&cfg);
    let h = &s.crypto_stream;
    // Changing the caller's settings after construction cannot change this SSL.
    cfg.ssl_config.trust_anchor_ids.as_mut().unwrap()[0] = 1;
    let err = h.crypto_connect().unwrap_err();
    let e = err.connection().expect("invalid anchor list");
    assert!(
        e.internal == Q_HANDSHAKE_FAILED && e.reason == b"Client failed to set TLS Trust Anchor IDs",
        "invalid anchor list: {e:?}"
    );
    let has_callback = h.conn.borrow().as_ref().is_some_and(|conn| conn.new_session.is_some());
    let tls = cfg.tls.as_ref().unwrap();
    assert!(
        shares_cache(h, &cfg) && has_callback && tls.verify_peer.is_none() && tls.client_cert_requested.is_none(),
        "anchor validation must follow SSL_new without mutating the context"
    );
}

fn started_test_handshaker() -> Rc<Session> {
    let s = initial_test_handshaker();
    s.crypto_stream.crypto_connect().unwrap();
    s
}

#[track_caller]
pub(super) fn check_unexpected_handshake_message(result: Result<(), QuicError>) -> ConnectionError {
    let err = result.unwrap_err();
    let e = err.connection().expect("unexpected Finished at Initial level").clone();
    let prefix = "TLS handshake failure (ENCRYPTION_INITIAL) 10: unexpected_message. SSLErrorStack:";
    assert!(
        e.internal == Q_HANDSHAKE_FAILED
            && e.code == 0x100 + bssl::SSL_AD_UNEXPECTED_MESSAGE as u64
            && e.reason.starts_with(prefix.as_bytes())
            && e.cause().is_some(),
        "unexpected Finished at Initial level: {err}"
    );
    e
}

#[test]
fn test_tls_process_input_wrong_level() {
    let s = started_test_handshaker();
    let h = &s.crypto_stream;
    let result = h.handle_data(bssl::EncryptionLevel::EncryptionHandshake, &[1]);
    let err = result.clone().unwrap_err();
    let e = err.connection().expect("wrong level");
    assert!(
        e.internal == Q_INVALID_CRYPTO_MESSAGE_TYPE
            && e.reason == b"TLS stack failed to receive data"
            && e.cause().is_some()
            && h.last_tls_alert.get().is_none(),
        "wrong level: {e:?}"
    );
    assert_eq!(h.handle_data(bssl::EncryptionLevel::EncryptionInitial, &[]), result, "parser error lost");
}

#[test]
fn test_tls_process_input_wrong_message() {
    let s = started_test_handshaker();
    let h = &s.crypto_stream;
    h.handle_data(bssl::EncryptionLevel::EncryptionInitial, &[20, 0]).unwrap();
    assert!(
        !h.one_rtt_keys_available() && h.last_tls_alert.get().is_none() && h.parser_error.borrow().is_none(),
        "partial message handled as complete"
    );
    check_unexpected_handshake_message(h.handle_data(bssl::EncryptionLevel::EncryptionInitial, &[0, 0]));
}

#[test]
fn test_tls_process_input_crypto_frame() {
    let s = started_test_handshaker();
    s.last_received_packet_info.set(ReceivedPacketInfo {
        decrypted: true,
        decrypted_level: EncryptionLevel::Initial,
        packet_number: 1,
        receipt_time: s.start(),
        now: s.start(),
        ..Default::default()
    });
    // PING followed by a CRYPTO frame carrying a premature Finished.
    let data = [F_PING as u8, F_CRYPTO as u8, 0, 4, 20, 0, 0, 0];
    let mut r = QuicDataReader::new(&data);
    let header = PacketHeader {
        form: PacketHeaderFormat::IetfLongHeaderPacket,
        long_packet_type: QuicLongHeaderType::InitialPacket,
        ..Default::default()
    };
    let result = s.framer.process_ietf_frame_data(&mut r, &header, EncryptionLevel::Initial, &*s.connection);
    let e = check_unexpected_handshake_message(result);
    assert_eq!(e.frame_type, F_CRYPTO, "TLS alert recorded the wrong frame");
}

fn new_cache(server_id: &crypto::ServerID, state: &crypto::ResumptionState) -> Rc<RefCell<crypto::ClientSessionCache>> {
    let mut cache = crypto::ClientSessionCache::default();
    let session = state.tls_session.clone().unwrap();
    let params = state.transport_params.clone().unwrap();
    cache.insert(server_id, session, &*params, state.application_state.as_deref());
    Rc::new(RefCell::new(cache))
}

fn lookup(cfg: &crypto::ClientConfig, server_id: &crypto::ServerID) -> Option<crypto::ResumptionState> {
    cfg.session_cache.as_ref().unwrap().borrow_mut().lookup(server_id, time_now().unix() as u64)
}

#[tokio::test]
async fn test_quic_interop_ticket_lookup_order() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &["accept"]) else { return };
        let first = p.dial().await;
        first.set_application_state(b"encoded settings");
        p.echo(&first, b"ticket").await;
        first.close().await;

        let mut cfg = p.config();
        let server_id = cfg.server_id.clone();
        let state = lookup(&cfg, &server_id).expect("expected a session ticket");
        let same_ticket = |kept: Option<crypto::ResumptionState>| {
            kept.is_some_and(|kept| same_object(kept.tls_session.as_ref(), state.tls_session.as_ref()))
        };
        // A synchronous verifier in the SSL context cannot replace the required
        // proof verifier. Configuration failure precedes ticket lookup.
        let mut missing = cfg.clone();
        missing.verify_peer_async = None;
        missing.session_cache = Some(new_cache(&server_id, &state));
        let mut tls = (**cfg.tls.as_ref().unwrap()).clone();
        tls.verify_peer = Some(Rc::new(|_, _, _, _| Ok(())));
        missing.tls = Some(Rc::new(tls));
        let (counted, peer) = hook_datagram(|packet| std::task::Poll::Ready(Ok(packet.len())));
        let result = QuicSessionPool::new_client_session(None, counted, p.key.clone(), false, Some(&missing));
        assert_eq!(result.err(), Some(QuicError::Net(ERR_QUIC_HANDSHAKE_FAILED)), "missing verifier");
        assert_eq!(peer.closes(), 1, "constructor failure and the socket");
        assert!(same_ticket(lookup(&missing, &server_id)), "missing verifier consumed the ticket");

        // SNI is set before Lookup, so invalid SNI must leave the ticket usable.
        cfg.server_id = crypto::ServerID::new("s".repeat(256), p.port);
        cfg.session_cache = Some(new_cache(&cfg.server_id, &state));
        let s = test_handshaker_for(&cfg);
        let h = &s.crypto_stream;
        assert_eq!(h.crypto_connect(), Err(QuicError::Net(ERR_QUIC_HANDSHAKE_FAILED)), "invalid SNI");
        assert_eq!(connection_and_ticket(h), (true, false), "unexpected session on SNI failure");
        assert!(same_ticket(lookup(&cfg, &cfg.server_id)), "SNI failure consumed the ticket");

        // Trust anchor IDs are set after SSL_set_session, which consumes the ticket.
        cfg.server_id = server_id.clone();
        cfg.session_cache = Some(new_cache(&server_id, &state));
        cfg.ssl_config.trust_anchor_ids = Some(vec![3, 1]);
        let s = test_handshaker_for(&cfg);
        let h = &s.crypto_stream;
        // Changing the caller's settings after construction cannot change this SSL.
        cfg.ssl_config.trust_anchor_ids.as_mut().unwrap()[0] = 1;
        let err = h.crypto_connect().unwrap_err();
        let e = err.connection().expect("invalid anchor list");
        assert_eq!(e.reason, b"Client failed to set TLS Trust Anchor IDs", "invalid anchor list");
        assert!(
            h.configured.get() && h.ssl_config.borrow().trust_anchor_ids.is_none(),
            "handshaker retained configuration after setup"
        );
        let used = {
            let conn = h.conn.borrow();
            let session = conn.as_ref().and_then(|conn| conn.get_session()).map(|session| session as *const _);
            session == state.tls_session.as_deref().map(|session| session as *const _)
        };
        assert!(used && lookup(&cfg, &server_id).is_none(), "anchor validation preceded session lookup");
    })
    .await;
}

#[tokio::test]
async fn test_quic_interop_early_data_consumes_queued_message() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &["accept"]) else { return };
        let first = p.dial().await;
        let h1 = &first.crypto_stream;
        let params1 = h1.crypto_negotiated_params.borrow().clone();
        let zero_limit = h1.buffer_size_limit_for_level(EncryptionLevel::Handshake);
        let post_limit = h1.buffer_size_limit_for_level(EncryptionLevel::Application);
        assert!(
            params1.cipher_suite != 0
                && params1.key_exchange_group != 0
                && params1.peer_signature_algorithm != 0
                && !params1.encrypted_client_hello
                && zero_limit == 0
                && post_limit != 0,
            "initial negotiation: {params1:?} / {zero_limit}, {post_limit}"
        );
        first.set_application_state(b"encoded settings");
        p.echo(&first, b"ticket").await;
        first.close().await;

        let s = test_handshaker_for(&p.config());
        let h = &s.crypto_stream;
        let cached = h.configure_ssl(None).unwrap();
        assert!(cached.is_some() && connection_and_ticket(h) == (true, true), "ticket was not installed");
        h.with_conn(|conn| conn.init()).unwrap();
        // Queue a complete, unexpected Finished before the first SSL_do_handshake.
        // An early return must not strand it until another datagram arrives.
        let initial = bssl::EncryptionLevel::EncryptionInitial;
        h.with_conn(|conn| conn.provide_quic_data(initial, &[20, 0, 0, 0])).unwrap();
        let result = h.advance_handshake();
        let cipher_suite = h.crypto_negotiated_params.borrow().cipher_suite;
        assert_eq!(cipher_suite, params1.cipher_suite, "did not restore the early cipher");
        assert!(
            s.attempted_zero_rtt.get() && h.early_state.borrow().as_deref() == Some(&b"encoded settings"[..]),
            "early state not restored: {result:?}"
        );
        check_unexpected_handshake_message(result);
    })
    .await;
}

struct Verification {
    canceled: Gate,
    finish: crypto::VerifyPeerCallback,
}

/// Delays the proof reply without blocking the network sequence.
fn delayed_verifier(
    verify: crypto::VerifyPeerAsync,
    started: Rc<RefCell<Vec<Verification>>>,
) -> crypto::VerifyPeerAsync {
    Rc::new(move |params, finish| {
        let canceled = Gate::default();
        let (started, gate, finish) = (started.clone(), canceled.clone(), Cell::new(Some(finish)));
        let verified = Rc::new(move |result: Result<(), bssl::Error>| {
            let finish = finish.take().expect("a second verification result");
            match result {
                Ok(()) => started.borrow_mut().push(Verification { canceled: gate.clone(), finish }),
                Err(err) => finish(Err(err)),
            }
        });
        let callback = verified.clone();
        let abort = match verify(params, Box::new(move |result| callback(result))) {
            crypto::VerifyPeerStatus::Complete(Ok(())) => {
                verified(Ok(()));
                None
            }
            crypto::VerifyPeerStatus::Pending(abort) => Some(abort),
            rejected => return rejected,
        };
        crypto::VerifyPeerStatus::Pending(Box::new(move || {
            if let Some(abort) = abort {
                abort();
            }
            canceled.open();
        }))
    })
}

#[tokio::test]
async fn test_quic_interop_async_verify() {
    for mode in ["async", "wait", "reject", "close"] {
        on_sequence(|runner| async move {
            let Some(p) = echo_server(&runner, &[]) else { return };
            let mut cfg = p.config();
            cfg.session_cache = None;
            let started = Rc::new(RefCell::new(Vec::new()));
            if mode != "async" {
                cfg.verify_peer_async = cfg.verify_peer_async.map(|verify| delayed_verifier(verify, started.clone()));
            }
            let pool = new_running_session_pool(&runner);
            let s = pool.new_test_transport(dial_udp(p.port), test_proxy_key(443), false, &cfg).unwrap();
            let result = s.start_crypto_connect();
            if mode != "async" {
                wait_until("the verifier", || !started.borrow().is_empty() || s.has_error()).await;
                s.assert_no_error();
                let verifier = started.borrow_mut().pop().unwrap();
                let h = &s.crypto_stream;
                let pending = h.proof_verify_callback.borrow().clone();
                // A second SSL_do_handshake must keep the outstanding request.
                h.advance_handshake().unwrap();
                assert!(
                    pending.is_some()
                        && same_object(h.proof_verify_callback.borrow().as_ref(), pending.as_ref())
                        && h.expected_ssl_error.get() == bssl::SslError::ErrWantCertificateVerify
                        && !h.one_rtt_keys_available()
                        && started.borrow().is_empty(),
                    "pending verification was restarted"
                );
                if mode == "close" {
                    s.close().await;
                    assert!(verifier.canceled.is_open(), "closing session did not cancel proof verification");
                    (verifier.finish)(Ok(()));
                    return;
                }
                if mode == "reject" {
                    let rejected = "asynchronous verifier rejected certificate";
                    (verifier.finish)(Err(bssl::Error::new(rejected)));
                    within(8 * SECOND, "rejection", s.done()).await;
                    let err = s.error().unwrap();
                    let cause = err.connection().and_then(|e| e.cause()).map(ToString::to_string);
                    assert!(cause.is_some_and(|cause| cause.contains(rejected)), "certificate rejection lost: {err}");
                    return;
                }
                (verifier.finish)(Ok(()));
            }
            within(8 * SECOND, "handshake", result).await.unwrap().unwrap();
            p.echo(&s, b"asynchronous certificate verified").await;
            s.close().await;
        })
        .await;
    }
}
