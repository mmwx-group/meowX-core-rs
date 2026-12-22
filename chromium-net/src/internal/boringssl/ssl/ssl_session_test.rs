// Rust translation of internal/boringssl/ssl/ssl_session_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::mem;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::extensions_test::{
    alpn_for_test, ext_for_test, ext_handshake, handshake_message, prefixed16, u16_bytes,
};
use super::parse_reference_test::{test_server_hello, ParseTransport};
use super::ssl_lib_test::{
    new_test_client, new_test_client_with_options, test_client_connection, TestOptions,
};
use super::ssl_nonblocking_test::BoundedBio;
use super::tls_record_test::{expect_alert, message_for_test};
use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;
use crate::internal::boringssl::crypto::fipsmodule::sha;

pub(super) fn ticket_for_test(timeout: u32, ticket: &[u8], exts: &[&[u8]]) -> Vec<u8> {
    let (timeout, age_add) = (timeout.to_be_bytes(), 123u32.to_be_bytes());
    [&timeout[..], &age_add, &[2, 1, 2], &prefixed16(&[ticket]), &prefixed16(exts)].concat()
}

pub(super) fn test_psk() -> Session {
    Session {
        version: TLS13,
        is_quic: true,
        suite: get_cipher_by_value(0x1301),
        secret: vec![7; 32].into(),
        ticket: vec![1, 2],
        ticket_age_add: 123,
        ticket_age_add_valid: true,
        created: 1000,
        timeout: 600,
        auth_timeout: 700,
        certs: Rc::new(vec![vec![1]]),
        ocsp: vec![2],
        scts: vec![3],
        ticket_max_early_data: 0xffffffff,
        early_alpn: "h3".to_string(),
        has_application_settings: true,
        local_application_settings: vec![0],
        peer_application_settings: vec![3, 4],
        ..Default::default()
    }
}

#[derive(Default)]
pub(super) struct QuicTestCallbacks {
    pub(super) got_read: RefCell<Vec<EncryptionLevel>>,
    pub(super) got_write: RefCell<Vec<EncryptionLevel>>,
    pub(super) alerts: RefCell<Vec<u8>>,
    pub(super) flight: RefCell<Vec<u8>>,
    pub(super) flushed: RefCell<Vec<usize>>,
    /// Go's `failingQUICCallbacks`: returned by `add_handshake_data`, `flush_flight` and
    /// `send_alert` instead of recording the call.
    pub(super) err: Option<Error>,
}

impl QuicTestCallbacks {
    fn result(&self) -> Result<(), Error> {
        self.err.clone().map_or(Ok(()), Err)
    }
}

impl QUICMethod for QuicTestCallbacks {
    fn set_read_secret(&self, level: EncryptionLevel, _: u16, _: &[u8]) -> Result<(), Error> {
        self.got_read.borrow_mut().push(level);
        Ok(())
    }

    fn set_write_secret(&self, level: EncryptionLevel, _: u16, _: &[u8]) -> Result<(), Error> {
        self.got_write.borrow_mut().push(level);
        Ok(())
    }

    fn add_handshake_data(&self, _: EncryptionLevel, b: &[u8]) -> Result<(), Error> {
        self.result()?;
        self.flight.borrow_mut().extend_from_slice(b);
        Ok(())
    }

    fn flush_flight(&self) -> Result<(), Error> {
        self.result()?;
        self.flushed.borrow_mut().push(self.flight.borrow().len());
        Ok(())
    }

    fn send_alert(&self, _: EncryptionLevel, code: u8) -> Result<(), Error> {
        self.result()?;
        self.alerts.borrow_mut().push(code);
        Ok(())
    }
}

pub(super) fn early_config() -> TestOptions {
    let mut config = TestOptions {
        enable_early_data: true,
        reverify_on_resume: true,
        now: Some(Rc::new(|| UNIX_EPOCH + Duration::from_secs(1100))),
        config: Config { verify_peer: Some(Rc::new(|_, _, _, _| Ok(()))), ..Default::default() },
        ..Default::default()
    };
    assert_eq!(config.set_alpn_protos(b"\x02h3"), 0);
    assert!(config.add_application_settings("h3", &[0]));
    config
}

/// As in Go, invalid options are reported by the first use of the connection.
pub(super) fn new_test_quic_client(
    config: &TestOptions,
    local_params: &[u8],
    callbacks: Rc<dyn QUICMethod>,
) -> QUICConn {
    let mut c = match new_test_client_with_options(config, Some(callbacks)) {
        Ok(c) => c,
        Err(err) => {
            let connection = Connection { read_err: Some(err), ..Default::default() };
            return QUICConn { connection, started: false };
        }
    };
    c.set_connect_state();
    c.config_mut().unwrap().set_quic_transport_params(local_params);
    QUICConn { connection: c.0, started: false }
}

fn conn_at(now: SystemTime) -> Conn {
    test_client_connection(&TestOptions { now: Some(Rc::new(move || now)), ..Default::default() }, None, None)
}

/// Runs `get_new_session` on the connection's handshake.
fn new_session_for_test(c: &mut Conn) -> Session {
    let mut h = c.hs.take().unwrap();
    h.get_new_session(c);
    let session = h.new_session.take().unwrap();
    c.hs = Some(h);
    session
}

#[test]
fn test_session_clock_edges() {
    // SSL_SESSION_get_time and SSL_SESSION_get_timeout preserve the
    // full unsigned ranges of the clock and timeout fields.
    let session = Session { created: u64::MAX, timeout: u32::MAX, ..Default::default() };
    assert_eq!((session.time(), session.timeout()), (u64::MAX, u32::MAX));
    let mut c = conn_at(UNIX_EPOCH - Duration::from_nanos(1));
    c.version = TLS13;
    assert_eq!((c.now(), new_session_for_test(&mut c).time()), (UNIX_EPOCH, 0), "negative clock");
    let mut s = test_psk();
    let now = s.created + (1 << 32) + 1;
    assert!(!s.time_valid(now), "elapsed seconds truncated to u32");
    s.rebase_time(now);
    assert_eq!((s.created, s.timeout, s.auth_timeout), (now, 0, 0), "session lifetime wrapped after rebasing");
}

#[test]
fn test_session_clock_precision() {
    let mut c = conn_at(UNIX_EPOCH + Duration::new(123, 456789999));
    assert_eq!(c.now(), UNIX_EPOCH + Duration::new(123, 456789000));
    Rc::get_mut(c.ctx.as_mut().unwrap()).unwrap().now = None;
    assert_eq!(c.now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos() % 1000, 0);
}

#[test]
fn test_session_lifetime() {
    let options = TestOptions {
        session_timeout: 400,
        now: Some(Rc::new(|| UNIX_EPOCH + Duration::from_secs(1000))),
        ..Default::default()
    };
    let mut c = test_client_connection(&options, None, None);
    c.version = TLS12;
    let mut s = new_session_for_test(&mut c);
    assert_eq!((s.time(), s.timeout(), s.auth_timeout), (1000, 400, 400), "invalid TLS 1.2 session defaults");
    assert!(!s.should_be_single_use() && s.session_type() == SessionNotResumable);
    assert_eq!([999, 1000, 1399, 1400].map(|now| s.time_valid(now)), [false, true, true, false]);
    s.not_resumable = false;
    s.session_id = vec![1];
    assert_eq!(s.session_type(), SessionID);
    s.ticket = vec![2];
    assert_eq!(s.session_type(), SessionTicket, "ticket should override ID");
    c.version = TLS13;
    let mut s = new_session_for_test(&mut c);
    assert_eq!((s.timeout(), s.auth_timeout), (DEFAULT_PSK_TIMEOUT, DEFAULT_AUTH_TIMEOUT));
    assert!(s.should_be_single_use());
    s.not_resumable = false;
    s.session_id = vec![1];
    assert_eq!(s.session_type(), SessionNotResumable, "TLS 1.3 resumption without ticket");
    s.ticket = vec![2];
    assert_eq!(s.session_type(), SessionPSK);
    s.rebase_time(1111);
    let lifetime = (DEFAULT_PSK_TIMEOUT - 111, DEFAULT_AUTH_TIMEOUT - 111);
    assert_eq!((s.timeout(), s.auth_timeout), lifetime, "ticket extended authentication lifetime");
    s.renew_timeout(1111, 1);
    assert_eq!(s.timeout(), DEFAULT_PSK_TIMEOUT - 111, "renewal must not shorten lifetime");
    s.renew_timeout(1112, DEFAULT_PSK_TIMEOUT);
    let lifetime = (DEFAULT_PSK_TIMEOUT, DEFAULT_AUTH_TIMEOUT - 112);
    assert_eq!((s.timeout(), s.auth_timeout), lifetime, "renewal changed auth timeout");
    s.renew_timeout(1114, DEFAULT_AUTH_TIMEOUT);
    assert_eq!(s.timeout(), DEFAULT_AUTH_TIMEOUT - 114, "renewed beyond authentication lifetime");
    s.renew_timeout(1000, DEFAULT_AUTH_TIMEOUT);
    assert_eq!((s.timeout(), s.auth_timeout), (0, 0), "retained session after clock rollback");
    assert!(!s.time_valid(1000));
}

// Go also checks which slices are copies. Here only the certificates are shared.
#[test]
fn test_session_dup_flags() {
    for flags in [SESSION_DUP_AUTH_ONLY, SESSION_INCLUDE_NON_AUTH, SESSION_INCLUDE_TICKET, SESSION_DUP_ALL] {
        let s = Session {
            session_id: vec![4],
            group_id: 29,
            original_handshake_hash: vec![5],
            peer_signature_algorithm: SIGN_RSA_PSS_RSAE_SHA256,
            ticket_lifetime_hint: 300,
            extended_master_secret: true,
            resumable_across_names: true,
            verify_result: X509_V_ERR_APPLICATION_VERIFICATION,
            ..test_psk()
        };
        let n = s.duplicate(flags);
        assert!(n.not_resumable && !n.ticket_age_add_valid && !n.resumable_across_names, "flags={flags}");
        assert!(n.secret[..] == s.secret[..] && peer_certificates_equal(&n, &s) && Rc::ptr_eq(&n.certs, &s.certs));
        // Compare everything through the `Debug` output of the expected session.
        let mut want = Session {
            version: s.version,
            is_quic: true,
            suite: s.suite,
            secret: s.secret.clone(),
            certs: s.certs.clone(),
            verify_result: s.verify_result,
            ocsp: s.ocsp.clone(),
            scts: s.scts.clone(),
            peer_signature_algorithm: s.peer_signature_algorithm,
            created: s.created,
            timeout: s.timeout,
            auth_timeout: s.auth_timeout,
            not_resumable: true,
            ..Default::default()
        };
        if flags & SESSION_INCLUDE_NON_AUTH != 0 {
            want = Session {
                session_id: vec![4],
                group_id: 29,
                original_handshake_hash: vec![5],
                ticket_lifetime_hint: 300,
                ticket_age_add: s.ticket_age_add,
                ticket_max_early_data: s.ticket_max_early_data,
                extended_master_secret: true,
                has_application_settings: true,
                early_alpn: s.early_alpn.clone(),
                local_application_settings: s.local_application_settings.clone(),
                peer_application_settings: s.peer_application_settings.clone(),
                ..want
            };
        }
        if flags & SESSION_INCLUDE_TICKET != 0 {
            want.ticket = s.ticket.clone();
        }
        assert_eq!(format!("{n:?}"), format!("{want:?}"), "flags={flags}");
    }
}

#[test]
fn test_session_verify_result() {
    let (mut c, mut h) = ext_handshake(TLS13);
    assert_eq!(h.new_session().verify_result, X509_V_ERR_INVALID_CALL, "new session has a verification result");
    h.new_session_mut().certs = Rc::new(vec![vec![1]]);
    expect_alert(&h.verify_peer_cert(&mut c).unwrap_err(), SSL_AD_CERTIFICATE_UNKNOWN);
    assert_eq!(h.new_session().verify_result, X509_V_ERR_APPLICATION_VERIFICATION);
    c.config_mut().unwrap().verify_peer = Some(Rc::new(|_, _, _, _| Ok(())));
    assert_eq!(h.verify_peer_cert(&mut c), Ok(()));
    assert_eq!(h.new_session().verify_result, X509_V_OK);
    c.config_mut().unwrap().verify_peer = None;
    assert!(h.reverify_peer_cert(&mut c, false).is_err());
    assert_eq!(h.new_session().verify_result, X509_V_OK, "reverification modified a verified session");
    c.established = h.new_session.take().map(Rc::new);
    h.get_new_session(&mut c);
    h.new_session_mut().certs = Rc::new(vec![vec![1]]);
    assert_eq!(h.verify_peer_cert(&mut c), Ok(()));
    assert_eq!(h.new_session().verify_result, X509_V_OK, "lost verification result on renegotiation");
}

/// Rust-only: the verifier gets the ECH public name, and only after a rejection.
#[test]
fn test_verify_peer_ech_name_override() {
    let names = Rc::new(RefCell::new(Vec::new()));
    let seen = names.clone();
    let (mut c, mut h) = ext_handshake(TLS13);
    c.config_mut().unwrap().verify_peer = Some(Rc::new(move |_, _, _, name| {
        seen.borrow_mut().push(name.map(str::to_string));
        Ok(())
    }));
    h.new_session_mut().certs = Rc::new(vec![vec![1]]);
    h.selected_ech_config = Some(EchConfig { public_name: "public.example".to_string(), ..Default::default() });
    for status in [EchNone, EchAccepted, EchRejected] {
        c.ech_status = status;
        assert_eq!(h.verify_peer_cert(&mut c), Ok(()));
    }
    assert_eq!(*names.borrow(), [None, None, Some("public.example".to_string())]);
}

#[test]
fn test_session_ticket_after_shedding_handshake_config() {
    let got = Rc::new(RefCell::new(None));
    let saved = got.clone();
    let cfg = TestOptions {
        now: Some(Rc::new(|| UNIX_EPOCH + Duration::from_secs(1010))),
        new_session: Some(Rc::new(move |s| *saved.borrow_mut() = Some(s))),
        ..Default::default()
    };
    let mut c = test_client_connection(&cfg, None, Some(Rc::new(QuicTestCallbacks::default())));
    c.set_shed_handshake_config(true);
    let initial = Rc::new(test_psk());
    c.set_session(Some(initial.clone()));
    c.established = Some(Rc::new(test_psk()));
    c.hs = None;
    c.maybe_shed_handshake_config();
    drop(cfg);
    assert!(
        c.config.is_none() && Rc::ptr_eq(c.session.as_ref().unwrap(), &initial),
        "handshake config or original session had the wrong lifetime"
    );
    let ticket = [12, 34, 56];
    let msg = message_for_test(MT_NEW_SESSION_TICKET, &ticket_for_test(90, &ticket, &[]));
    assert_eq!(c.process_new_session_ticket(&msg), Ok(()));
    let got = got.borrow_mut().take().expect("post-handshake ticket lost the session callback");
    assert_eq!((got.time(), got.timeout(), got.auth_timeout), (1010, 90, 690), "lost the context clock");
    assert_eq!(got.ticket, ticket);
}

#[test]
fn test_derive_session_psk() {
    for (id, empty, longest) in [
        (
            0x1301,
            "1c03f488255c51422aa74d7bc0531e386825197580fa7889b6e3379e85944a6e",
            "f78212309746e0e8dabe5ebc93cd1386e906a5a2cd7e0cfeef31efed51be243b",
        ),
        (
            0x1302,
            "6e1b8f2f4db8556a2e3221a427d2d83bc658985e1c7f23a2a3b26c40c7ce6d27\
             0b118ae5286c6e9d05cda0bfb884606b",
            "f074953330bd3a226cf4fdb89cd9e6a96897f03e9f8d4887b1a60586d6838f84\
             e7bb208ff8c90006abca2e6a83427479",
        ),
    ] {
        let mut s = test_psk();
        s.suite = get_cipher_by_value(id);
        let nonce: Vec<u8> = (0..256).map(|i| (i * 3 + 5) as u8).collect();
        let secret = vec![7; empty.len() / 2];
        for (n, want) in [(0, empty), (255, longest)] {
            s.secret = secret.clone().into();
            assert!(s.derive_session_psk(&nonce[..n]));
            let got: String = s.secret.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(got, want, "suite={id:04x} nonce length={n}");
        }
        s.secret = secret.clone().into();
        assert!(!s.derive_session_psk(&nonce));
        assert!(s.secret[..] == secret, "suite={id:04x}: invalid context replaced the session secret");
    }
}

#[test]
fn test_new_session_ticket() {
    let options = TestOptions {
        now: Some(Rc::new(|| UNIX_EPOCH + Duration::from_secs(1010))),
        ..Default::default()
    };
    let mut c = test_client_connection(&options, None, Some(Rc::new(QuicTestCallbacks::default())));
    let established = Rc::new(Session { not_resumable: true, ticket_max_early_data: 0, ..test_psk() });
    c.established = Some(established.clone());
    let ticket = [12, 34, 56];
    let early = ext_for_test(EXT_EARLY_DATA, &[&[255; 4]]);
    let flags = ext_for_test(EXT_TLS_FLAGS, &[&[2, 0, 1]]);
    let input = ticket_for_test(90, &ticket, &[&early, &flags, &ext_for_test(0x9999, &[])]);
    let s = c.create_session_with_ticket(CBS::new(&input)).unwrap();
    assert_eq!((s.time(), s.timeout(), s.auth_timeout), (1010, 90, 690));
    assert_eq!((&s.ticket[..], &s.session_id[..]), (&ticket[..], &sha::sha256(&ticket)[..]));
    assert_eq!((s.ticket_age_add_valid, s.ticket_age_add), (true, 123));
    assert!(s.ticket_max_early_data == 0xffffffff && s.resumable_across_names);
    assert_eq!(s.session_type(), SessionPSK);
    assert!(s.secret[..] != established.secret[..] && peer_certificates_equal(&s, &established));
    let without = s.copy_without_early_data();
    assert!(!Rc::ptr_eq(&without, &s) && without.ticket_max_early_data == 0);
    assert!(!without.ticket_age_add_valid && !without.resumable_across_names);
    assert!(Rc::ptr_eq(&without.copy_without_early_data(), &without));
    assert!(without.session_type() == SessionPSK && s.ticket_max_early_data != 0);
    assert!(without.ticket == s.ticket && without.secret[..] == s.secret[..]);
    for age in [0, 1, 589, 590, 591, 0xffffffff] {
        let s = c.create_session_with_ticket(CBS::new(&ticket_for_test(age, &ticket, &[]))).unwrap();
        let want = age.min(590);
        assert_eq!((s.timeout(), s.time_valid(1010)), (want, want > 0), "age={age}");
    }
    let bad_early = ext_for_test(EXT_EARLY_DATA, &[&[1]]);
    let quic_size = ext_for_test(EXT_EARLY_DATA, &[&[0, 0, 0, 1]]);
    let malformed = ext_for_test(EXT_TLS_FLAGS, &[&[0]]);
    let non_minimal = ext_for_test(EXT_TLS_FLAGS, &[&[2, 1, 0]]);
    for (name, input, alert) in [
        ("truncated", vec![1, 2], SSL_AD_DECODE_ERROR),
        ("empty-ticket", ticket_for_test(8, &[], &[]), SSL_AD_DECODE_ERROR),
        ("duplicate", ticket_for_test(8, &ticket, &[&early, &early]), SSL_AD_ILLEGAL_PARAMETER),
        ("bad-early-data", ticket_for_test(8, &ticket, &[&bad_early]), SSL_AD_DECODE_ERROR),
        ("wrong-quic-size", ticket_for_test(8, &ticket, &[&quic_size]), SSL_AD_ILLEGAL_PARAMETER),
        ("malformed-flags", ticket_for_test(8, &ticket, &[&malformed]), SSL_AD_DECODE_ERROR),
        ("non-minimal-flags", ticket_for_test(8, &ticket, &[&non_minimal]), SSL_AD_ILLEGAL_PARAMETER),
        ("trailing-data", [ticket_for_test(8, &ticket, &[]), vec![0]].concat(), SSL_AD_DECODE_ERROR),
    ] {
        println!("{name}");
        expect_alert(&c.create_session_with_ticket(CBS::new(&input)).unwrap_err(), alert);
    }
    c.write_shutdown = SHUTDOWN_ERROR;
    let msg = message_for_test(MT_NEW_SESSION_TICKET, &[1]);
    assert_eq!(c.process_new_session_ticket(&msg), Ok(()), "parsed ticket after close");
}

#[test]
fn test_quic_callback_reasons() {
    let rejected = Error::new("QUIC write failed");
    let callbacks = QuicTestCallbacks { err: Some(rejected.clone()), ..Default::default() };
    let mut c = test_client_connection(&TestOptions::default(), None, Some(Rc::new(callbacks)));
    c.pending_hs_data = vec![1];
    let alert = |c: &mut Conn| c.send_alert_impl(ALERT_FATAL, SSL_AD_DECODE_ERROR);
    for result in [c.flush_pending_hs_data(), c.flush(), alert(&mut c)] {
        let err = result.unwrap_err();
        assert!(err.is(&rejected) && err.is(SSL_R_QUIC_INTERNAL_ERROR), "callback error: {err:?}");
    }
    assert!(c.alert_dispatch && c.pending_hs_data.is_empty(), "wrong pending data after callback failures");
    assert_eq!(c.flush(), Err(SSL_R_PROTOCOL_IS_SHUTDOWN.into()));
    assert_eq!(alert(&mut c), Err(SSL_R_PROTOCOL_IS_SHUTDOWN.into()));
    assert_eq!(c.write_app_data(&[]), Err(SSL_R_PROTOCOL_IS_SHUTDOWN.into()));
}

fn hs(c: &Connection) -> &Handshake {
    c.hs.as_ref().unwrap()
}

#[test]
fn test_quic_verify_before_early_data() {
    type Set = fn(&mut TestOptions, &mut Session);
    let cases: [(&str, Set, bool, bool); 10] = [
        ("valid", |_, _| {}, true, true),
        ("disabled", |c, _| c.enable_early_data = false, true, false),
        ("expired", |_, s| s.timeout = 100, false, false),
        ("rolled-back", |_, s| s.created = 1200, false, false),
        ("tcp", |_, s| s.is_quic = false, false, false),
        ("not-resumable", |_, s| s.not_resumable = true, false, false),
        (
            "without-early-data",
            |_, s| *s = Rc::try_unwrap(Rc::new(mem::take(s)).copy_without_early_data()).unwrap(),
            true,
            false,
        ),
        ("different-protocol", |_, s| s.early_alpn = "h2".to_string(), true, false),
        ("settings-absent", |c, _| c.alps_configs = Vec::new(), true, false),
        ("settings-changed", |c, _| c.alps_configs[0].settings = vec![1], true, false),
    ];
    for (name, set, want_psk, want_early) in cases {
        let (mut cfg, mut session) = (early_config(), test_psk());
        set(&mut cfg, &mut session);
        let session = Rc::new(session);
        let rec = Rc::new(QuicTestCallbacks::default());
        let mut q = new_test_quic_client(&cfg, &[1], rec.clone());
        q.set_session(Some(session.clone()));
        assert_eq!(q.start(), Ok(()), "{name}");
        let owned = q.session.as_ref().map(|s| Rc::ptr_eq(s, &session));
        assert_eq!(owned, want_psk.then_some(true), "{name}: invalid ownership of the supplied session");
        assert_eq!(!hs(&q).pre_shared_keys.is_empty(), want_psk, "{name}");
        assert_eq!(q.in_early_data(), want_early, "{name}");
        assert_eq!(!rec.got_write.borrow().is_empty(), want_early, "{name}");
        assert!(rec.got_read.borrow().is_empty(), "{name}");
        if want_early {
            assert_eq!((q.cipher_suite(), q.negotiated_protocol()), (0x1301, "h3"));
            assert_eq!(q.peer_application_settings(), [3, 4]);
            assert_eq!(rec.got_write.borrow()[0], EncryptionEarlyData);
        }
    }
    let rejected = Error::new("revoked");
    let mut cfg = early_config();
    let result = rejected.clone();
    cfg.verify_peer = Some(Rc::new(move |_, _, _, _| Err(result.clone())));
    let rec = Rc::new(QuicTestCallbacks::default());
    let mut q = new_test_quic_client(&cfg, &[1], rec.clone());
    q.set_session(Some(Rc::new(test_psk())));
    let err = q.start().unwrap_err();
    assert!(err.is(&rejected) && err.is(SSL_R_CERTIFICATE_VERIFY_FAILED), "{err:?}");
    assert!(rec.got_write.borrow().is_empty() && rec.alerts.borrow().is_empty() && !q.in_early_data());
    let err = q.handle_data(EncryptionInitial, &[]).unwrap_err();
    assert!(err.is(&rejected) && err.is(SSL_R_CERTIFICATE_VERIFY_FAILED), "lost verification error: {err:?}");
}

// Go also starts a client with a context that is already cancelled. There is no context here.
#[test]
fn test_quic_handshake_boundaries() {
    let cfg = early_config();
    let callbacks = || Rc::new(QuicTestCallbacks::default());
    // Go's clients without a config, without callbacks and without transport parameters.
    let without_callbacks = test_client_connection(&cfg, None, None).0;
    for mut q in [
        QUICConn { connection: Connection::default(), started: false },
        QUICConn { connection: without_callbacks, started: false },
        new_test_quic_client(&cfg, &[], callbacks()),
    ] {
        assert!(q.start().is_err(), "started invalid QUIC client");
        assert!(!q.in_early_data(), "early state on invalid client");
        q.close();
    }
    for (level, n) in [(EncryptionHandshake, 1), (EncryptionInitial, 16385), (EncryptionApplication, 1)] {
        let mut q = new_test_quic_client(&cfg, &[1], callbacks());
        assert!(q.handle_data(EncryptionInitial, &[]).is_err(), "accepted data before start");
        assert_eq!(q.start(), Ok(()));
        assert!(q.start().is_err(), "duplicate start");
        let err = q.handle_data(level, &vec![0; n]);
        assert!(err.is_err(), "level {level:?} n={n}");
        assert_eq!(q.handle_data(EncryptionInitial, &[]), err, "level {level:?} n={n}");
        q.close();
    }
    let rec = callbacks();
    let mut q = new_test_quic_client(&cfg, &[1], rec.clone());
    assert_eq!(q.start(), Ok(()));
    assert_eq!(q.handle_data(EncryptionInitial, &[MT_FINISHED, 0]), Ok(()));
    let err = q.handle_data(EncryptionInitial, &[0, 0]).unwrap_err();
    expect_alert(&err, SSL_AD_UNEXPECTED_MESSAGE);
    assert_eq!(*rec.alerts.borrow(), [SSL_AD_UNEXPECTED_MESSAGE]);
    q.close();
}

/// Handles the data and acknowledges an early data rejection. `stage` counts the steps.
fn handle_data_and_reject(
    q: &mut QUICConn,
    stage: &mut i32,
    reason: EarlyDataReason,
    level: EncryptionLevel,
    data: &[u8],
) -> Result<(), Error> {
    let result = q.handle_data(level, data);
    if result != Err(ErrEarlyDataRejected.into()) {
        return result;
    }
    assert!(
        *stage == 0
            && q.in_early_data()
            && !q.can_write()
            && hs(q).early_session.is_some()
            && hs(q).wait == HsEarlyDataRejected
            && q.early_data_reason == reason,
        "transport must see rejection before early session reset"
    );
    *stage += 1;
    q.reset_early_data_reject();
    assert!(
        !q.in_early_data()
            && hs(q).early_session.is_none()
            && hs(q).wait == HsOK
            && q.pending_write.len() == 0
            && q.unreported_bytes_written == 0,
        "SSL_reset_early_data_reject did not discard the early state"
    );
    *stage += 1;
    q.advance_handshake()
}

#[test]
fn test_quic_zero_rtt_reject_order() {
    for reason in
        [EarlyDataHelloRetryRequest, EarlyDataPeerDeclined, EarlyDataSessionNotResumed, EarlyDataAccepted]
    {
        let mut cfg = early_config();
        cfg.key_shares = Some(vec![GROUP_X25519]);
        let callbacks = Rc::new(QuicTestCallbacks::default());
        let mut q = new_test_quic_client(&cfg, &[1], callbacks.clone());
        q.set_session(Some(Rc::new(test_psk())));
        let mut stage = 0;
        assert_eq!(q.start(), Ok(()));
        assert!(q.in_early_data() && q.can_write(), "failed to enter early data");
        assert_eq!(q.early_data_reason, EarlyDataUnknown);
        let versions = ext_for_test(EXT_SUPPORTED_VERSIONS, &[&u16_bytes(TLS13)]);
        if reason == EarlyDataHelloRetryRequest {
            let cookie = ext_for_test(EXT_COOKIE, &[&prefixed16(&[&[1]])]);
            let first_flight = callbacks.flight.borrow().len();
            let retry = test_server_hello(&HELLO_RETRY_REQUEST, &[], 0x1302, &[&versions, &cookie]);
            let result = handle_data_and_reject(&mut q, &mut stage, reason, EncryptionInitial, &retry);
            assert_eq!(result, Ok(()));
            assert!(
                callbacks.flight.borrow().len() > first_flight && hs(&q).pre_shared_keys.is_empty(),
                "expected a second ClientHello without the SHA-256 ticket"
            );
        } else {
            let mut peer = [0; 32];
            peer[0] = 9;
            let share = ext_for_test(EXT_KEY_SHARE, &[&u16_bytes(GROUP_X25519), &prefixed16(&[&peer])]);
            let mut psk = Vec::new();
            if reason != EarlyDataSessionNotResumed {
                psk = ext_for_test(EXT_PRE_SHARED_KEY, &[&u16_bytes(0)]);
            }
            let hello = test_server_hello(&[1; 32], &[], 0x1301, &[&versions, &share, &psk]);
            let result = handle_data_and_reject(&mut q, &mut stage, reason, EncryptionInitial, &hello);
            assert_eq!(result, Ok(()), "{reason:?}");
            assert_eq!(stage, 0, "premature rejection before EncryptedExtensions");
            let mut early = Vec::new();
            if reason == EarlyDataAccepted {
                early = ext_for_test(EXT_EARLY_DATA, &[]);
            }
            let params = ext_for_test(EXT_QUIC_TRANSPORT_PARAMETERS, &[&[1]]);
            let extensions = prefixed16(&[&alpn_for_test("h3"), &params, &early]);
            let msg = handshake_message(MT_ENCRYPTED_EXTENSIONS, &[&extensions]);
            let result = handle_data_and_reject(&mut q, &mut stage, reason, EncryptionHandshake, &msg);
            assert_eq!(result, Ok(()), "{reason:?}");
        }
        assert_eq!(q.early_data_reason, reason);
        if reason == EarlyDataAccepted {
            assert!(stage == 0 && q.early_data_accepted(), "accepted early data triggered rejection");
        } else {
            assert!(stage == 2 && !q.in_early_data(), "{reason:?}: missing early rejection notification");
        }
    }
}

#[test]
fn test_quic_separated_handshake_operations() {
    for early in [false, true] {
        let rec = Rc::new(QuicTestCallbacks::default());
        let mut q = new_test_quic_client(&early_config(), &[1], rec.clone());
        if early {
            q.set_session(Some(Rc::new(test_psk())));
        }
        assert_eq!((q.init(), rec.flight.borrow().len()), (Ok(()), 0), "initialization");
        let want = if early { Ok(()) } else { Err(ErrWantRead.into()) };
        assert_eq!(q.do_handshake(), want, "first handshake step");
        assert!(!rec.flight.borrow().is_empty());
        assert_eq!((q.in_early_data(), q.did_resume()), (early, early));
        assert_eq!((q.do_handshake(), &q.read_err), (Err(ErrWantRead.into()), &None), "initial retry");
        assert_eq!(*rec.flushed.borrow(), [rec.flight.borrow().len()]);
        let result = q.process_quic_post_handshake();
        assert_eq!(result, Err(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED.into()), "during handshake");
        for (level, data, reason) in [
            (EncryptionInitial, vec![0; 16385], SSL_R_EXCESSIVE_MESSAGE_SIZE),
            (EncryptionHandshake, vec![1], SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED),
        ] {
            assert_eq!(q.provide_quic_data(level, &data), Err(reason.into()));
            assert!(q.read_err.is_none() && rec.alerts.borrow().is_empty(), "{reason} is for the transport");
        }
        assert_eq!(q.provide_quic_data(EncryptionInitial, &[MT_FINISHED, 0]), Ok(()));
        assert_eq!(q.do_handshake(), Err(ErrWantRead.into()), "partial input");
        assert_eq!(q.provide_quic_data(EncryptionInitial, &[0, 0]), Ok(()));
        assert!(rec.alerts.borrow().is_empty(), "input processed too early");
        let err = q.do_handshake().unwrap_err();
        expect_alert(&err, SSL_AD_UNEXPECTED_MESSAGE);
        assert_eq!(q.do_handshake(), Err(err), "failure not preserved");
        assert_eq!(*rec.alerts.borrow(), [SSL_AD_UNEXPECTED_MESSAGE]);
        q.close();
    }
}

#[test]
fn test_set_session_before_handshake_only() {
    for state in ["started", "complete", "released"] {
        let mut c = test_client_connection(&TestOptions::default(), None, None);
        let ticket = Rc::new(test_psk());
        c.set_session(Some(ticket.clone()));
        assert!(Rc::ptr_eq(c.session.as_ref().unwrap(), &ticket));
        match state {
            "started" => c.hs.as_mut().unwrap().state = StateReadServerHello,
            "complete" => c.handshake_complete = true,
            _ => c.hs = None,
        }
        let result = catch_unwind(AssertUnwindSafe(|| c.set_session(None)));
        assert!(result.is_err(), "{state}: invalid session replacement succeeded");
        assert!(Rc::ptr_eq(c.session.as_ref().unwrap(), &ticket), "{state}");
    }
}

/// The session `get_session` returns, for comparison by address.
fn session_ptr(c: &Connection) -> *const Session {
    c.get_session().unwrap()
}

#[test]
fn test_tcp_session_visibility() {
    let ticket = Rc::new(Session { is_quic: false, ..test_psk() });
    let mut c = test_client_connection(&early_config(), None, None);
    c.set_session(Some(ticket.clone()));
    c.set_shed_handshake_config(true);
    assert!(ptr::eq(session_ptr(&c), &*ticket), "initial session was not visible");
    assert_eq!((c.get_current_cipher(), c.cipher_suite()), (ticket.get0_cipher(), 0x1301));
    assert!(c.has_application_settings() && !c.did_resume());
    c.version = TLS13;
    let mut h = c.hs.take().unwrap();
    h.get_new_session(&mut c);
    c.hs = Some(h);
    assert!(ptr::eq(session_ptr(&c), hs(&c).new_session()), "stale session after rejecting a ticket");
    assert_eq!((c.get_current_cipher(), c.cipher_suite()), (None, 0));
    assert!(!c.has_application_settings() && c.peer_application_settings().is_empty());
    let new_session = c.hs.as_mut().unwrap().new_session_mut();
    new_session.suite = get_cipher_by_value(0x1302);
    new_session.has_application_settings = true;
    new_session.peer_application_settings = vec![9];
    assert!(c.cipher_suite() == 0x1302 && c.has_application_settings(), "new session metadata not visible");
    let mut h = c.hs.take().unwrap();
    assert_eq!(h.do_finish_client_handshake(&mut c), Ok(HsOK));
    c.hs = Some(h);
    assert!(!c.in_init() && hs(&c).handshake_finalized, "completion still depends on releasing hs");
    c.hs = None;
    c.maybe_shed_handshake_config();
    assert!(ptr::eq(session_ptr(&c), &**c.established.as_ref().unwrap()));
    assert_eq!((c.cipher_suite(), c.peer_application_settings()), (0x1302, vec![9]));
}

#[test]
fn test_connection_owns_handshake_config() {
    let mut cfg = early_config();
    cfg.groups = vec![GROUP_X25519, GROUP_P256];
    cfg.key_shares = Some(vec![GROUP_X25519]);
    cfg.verify_sig_algs = vec![SIGN_ECDSA_P256_SHA256];
    cfg.cert_compression = vec![CertCompression { id: 2, ..Default::default() }];
    cfg.requested_trust_anchors = Some(vec![1, 9]);
    let mut c = test_client_connection(&cfg, None, None);
    let ticket = Rc::new(test_psk());
    c.set_session(Some(ticket.clone()));
    assert_ne!(hs(&c).wait, HsError, "{:?}", hs(&c).handshake_err);
    c.set_shed_handshake_config(true);
    c.maybe_shed_handshake_config();
    cfg.groups[0] = 0;
    cfg.key_shares.as_mut().unwrap()[0] = 0;
    cfg.verify_sig_algs[0] = 0;
    cfg.alpn_client_proto_list[0] = 0;
    cfg.alps_configs[0].settings[0] = 1;
    cfg.requested_trust_anchors.as_mut().unwrap()[1] = 0;
    cfg.cert_compression[0].id = 0;
    let copy = c.handshake_config();
    assert_eq!(copy.groups[0], GROUP_X25519);
    assert_eq!(copy.key_shares.as_ref().unwrap()[0], GROUP_X25519);
    assert_eq!(copy.verify_sig_algs[0], SIGN_ECDSA_P256_SHA256);
    assert_eq!((copy.alpn_client_proto_list[0], copy.alps_configs[0].settings[0]), (2, 0));
    assert_eq!(copy.requested_trust_anchors.as_ref().unwrap()[1], 9);
    assert_eq!(c.ctx().cert_compression[0].id, 2);
    c.hs = None;
    c.maybe_shed_handshake_config();
    assert!(Rc::ptr_eq(c.session.as_ref().unwrap(), &ticket) && c.config.is_none());
    assert!(cfg.verify_peer.is_some());
    let config = Config {
        key_shares: Some(Vec::new()),
        requested_trust_anchors: Some(Vec::new()),
        ..Default::default()
    };
    let c = test_client_connection(&TestOptions { config, ..Default::default() }, None, None);
    let config = c.handshake_config();
    assert_eq!(config.key_shares, Some(Vec::new()), "explicit empty list lost");
    assert_eq!(config.requested_trust_anchors, Some(Vec::new()), "explicit empty list lost");
}

#[test]
fn test_connection_invalid_config() {
    let groups = |groups: &[u16], key_shares: Option<&[u16]>| TestOptions {
        config: Config {
            groups: groups.to_vec(),
            key_shares: key_shares.map(<[u16]>::to_vec),
            ..Default::default()
        },
        ..Default::default()
    };
    let trust_anchors = |ids: &[u8]| TestOptions {
        config: Config { requested_trust_anchors: Some(ids.to_vec()), ..Default::default() },
        ..Default::default()
    };
    let duplicate_alg = TestOptions {
        cert_compression: vec![CertCompression { id: 2, ..Default::default() }; 2],
        ..Default::default()
    };
    let server_name = TestOptions { server_name: "invalid\0host".to_string(), ..Default::default() };
    for (i, (cfg, reason)) in [
        (groups(&[GROUP_P256, GROUP_P256], None), Some(SSL_R_DUPLICATE_GROUP)),
        (groups(&[0x1234], None), Some(SSL_R_UNSUPPORTED_ELLIPTIC_CURVE)),
        (groups(&[0x1234, 0x1234], None), Some(SSL_R_UNSUPPORTED_ELLIPTIC_CURVE)),
        (groups(&[GROUP_X25519], Some(&[GROUP_P256])), None),
        (groups(&[GROUP_X25519, GROUP_P256], Some(&[GROUP_P256, GROUP_X25519])), None),
        (groups(&[], Some(&[GROUP_X25519, GROUP_X25519])), Some(SSL_R_DUPLICATE_GROUP)),
        (trust_anchors(&[0]), Some(SSL_R_INVALID_TRUST_ANCHOR_LIST)),
        (trust_anchors(&[2, 2]), Some(SSL_R_INVALID_TRUST_ANCHOR_LIST)),
        (duplicate_alg, None),
        (server_name, Some(SSL_R_SSL3_EXT_INVALID_SERVERNAME)),
    ]
    .into_iter()
    .enumerate()
    {
        let config_err = new_test_client_with_options(&cfg, None).err();
        let tcp_err = new_test_client(Box::new(ParseTransport::default()), &cfg).err();
        let rec = Rc::new(QuicTestCallbacks::default());
        let quic_err = new_test_quic_client(&cfg, &[1], rec.clone()).init().err();
        for err in [config_err, tcp_err, quic_err] {
            let err = err.unwrap_or_else(|| panic!("accepted invalid configuration {i}"));
            assert!(err.as_alert().is_none() && rec.alerts.borrow().is_empty(), "configuration {i}: {err:?}");
            assert_eq!(err.as_reason(), reason, "configuration {i}: {err:?}");
        }
    }
}

#[test]
fn test_certificate_verify_retry_states() {
    let default13 = Client13State::default();
    for (name, version, state, state13) in [
        ("tls12", TLS12, StateVerifyServerCertificate, default13),
        ("tls12-resume", TLS12, StateReverifyServerCertificate, default13),
        ("tls13", TLS13, StateTLS13, State13ReadServerCertificateVerify),
        ("tls13-resume", TLS13, StateTLS13, State13ServerCertificateReverify),
        ("early", TLS13, StateEarlyReverifyServerCertificate, default13),
    ] {
        let (mut c, mut h) = ext_handshake(version);
        (h.state, h.state13) = (state, state13);
        h.new_session_mut().certs = Rc::new(vec![vec![1]]);
        Rc::get_mut(c.ctx.as_mut().unwrap()).unwrap().reverify_on_resume = true;
        c.hs_buf = handshake_message(MT_CERTIFICATE_VERIFY, &[&[1]]);
        let before = c.hs_buf.clone();
        let result = Rc::new(RefCell::new(Error::from(ErrWantCertificateVerify)));
        let calls = Rc::new(Cell::new(0));
        let (verify_result, verify_calls) = (result.clone(), calls.clone());
        c.config_mut().unwrap().verify_peer = Some(Rc::new(move |_, _, _, _| {
            verify_calls.set(verify_calls.get() + 1);
            Err(verify_result.borrow().clone())
        }));
        c.hs = Some(h);
        for _ in 0..2 {
            assert_eq!(c.do_handshake(), Err(ErrWantCertificateVerify.into()), "{name}");
            let h = hs(&c);
            assert_eq!((h.wait, h.state, h.state13), (HsOK, state, state13), "{name}");
            assert_eq!(h.new_session().verify_result, X509_V_ERR_INVALID_CALL, "{name}");
            assert_eq!(c.hs_buf, before, "{name}");
        }
        let rejected = Error::new("rejected");
        *result.borrow_mut() = rejected.clone();
        let err = c.do_handshake().unwrap_err();
        assert!(err.is(&rejected) && err.is(SSL_R_CERTIFICATE_VERIFY_FAILED), "{name}: {err:?}");
        assert_eq!((hs(&c).wait, calls.get()), (HsError, 3), "{name}");
        if state == StateEarlyReverifyServerCertificate {
            assert!(err.as_alert().is_none(), "sent alert before early data");
        } else {
            expect_alert(&err, SSL_AD_CERTIFICATE_UNKNOWN);
        }
    }
}

/// A handshake that is about to send the client certificate.
fn client_certificate_handshake(version: u16, cb: Rc<ClientCertRequestedFn>) -> Conn {
    let (mut c, mut h) = ext_handshake(version);
    h.state = StateSendClientCertificate;
    if version == TLS13 {
        h.state = StateTLS13;
        h.state13 = State13SendClientCertificate;
    }
    h.cert_request = true;
    c.config_mut().unwrap().client_cert_requested = Some(cb);
    c.hs = Some(h);
    c
}

#[test]
fn test_client_certificate_lookup_retry() {
    for version in [TLS12, TLS13] {
        let mut c = client_certificate_handshake(version, Rc::new(|| Err(ErrWantX509Lookup.into())));
        let (state, state13) = (hs(&c).state, hs(&c).state13);
        for _ in 0..2 {
            assert_eq!(c.do_handshake(), Err(ErrWantX509Lookup.into()), "TLS {version:x} lookup");
            assert_eq!((hs(&c).wait, hs(&c).state, hs(&c).state13), (HsOK, state, state13));
            assert!(c.pending_hs_data.is_empty() && c.pending_flight.is_empty());
        }
    }
}

#[test]
fn test_quic_handshake_session_precedence() {
    let ticket =
        Rc::new(Session { group_id: GROUP_X25519, peer_signature_algorithm: 0x0403, ..test_psk() });
    let mut q = new_test_quic_client(&early_config(), &[1], Rc::new(QuicTestCallbacks::default()));
    q.set_session(Some(ticket.clone()));
    assert!(ptr::eq(session_ptr(&q), &*ticket) && !q.did_resume(), "pre-handshake ticket lookup");
    assert!(q.version() == TLS12 && q.in_init(), "pre-handshake ticket lookup");
    // Go uses the same session for `newSession` and `established`.
    let selected = || Session {
        suite: get_cipher_by_value(0x1302),
        group_id: GROUP_X25519_MLKEM768,
        peer_signature_algorithm: 0x0804,
        peer_application_settings: vec![9],
        ..test_psk()
    };
    q.hs.as_mut().unwrap().new_session = Some(selected());
    assert!(ptr::eq(session_ptr(&q), hs(&q).new_session()), "did not supersede the offered ticket");
    let parameters = (q.cipher_suite(), q.curve_id(), q.peer_signature_algorithm());
    assert_eq!(parameters, (0x1302, GROUP_X25519_MLKEM768, 0x0804));
    q.hs.as_mut().unwrap().early_session = Some(ticket.clone());
    assert!(
        ptr::eq(session_ptr(&q), &*ticket) && q.cipher_suite() == 0x1301 && !q.did_resume(),
        "early ticket must be visible during certificate reverification"
    );
    q.hs.as_mut().unwrap().in_early_data = true;
    assert_eq!((q.did_resume(), q.negotiated_protocol(), q.version()), (true, "h3", TLS13));
    assert_eq!((q.curve_id(), q.peer_signature_algorithm()), (GROUP_X25519, 0x0403));
    assert!(q.has_application_settings() && !q.ech_accepted() && q.in_init(), "early session status");
    q.established = Some(Rc::new(selected()));
    assert!(
        ptr::eq(session_ptr(&q), &**q.established.as_ref().unwrap()),
        "established session must take precedence"
    );
    assert_eq!((q.cipher_suite(), q.peer_application_settings()), (0x1302, vec![9]));
    q.version = TLS12;
    q.hs.as_mut().unwrap().wait = HsEarlyDataRejected;
    assert_eq!(q.version(), TLS13, "early version changed before resetting rejection");
    q.reset_early_data_reject();
    assert_eq!(q.version(), TLS12, "rejected ticket still determined the version");
    q.version = TLS13;
    q.hs.as_mut().unwrap().handshake_finalized = true;
    assert_eq!((q.curve_id(), q.peer_signature_algorithm()), (GROUP_X25519_MLKEM768, 0x0804));
    assert!(!q.in_init() && !q.ech_accepted(), "finalized session state during cache callback");
    q.hs = None;
    q.session_reused = true;
    assert!(q.did_resume() && !q.in_early_data() && !q.in_init(), "post-handshake state");
}

#[test]
fn test_empty_negotiated_parameters() {
    let c = Connection::default();
    assert!(!c.in_init() && c.curve_id() == 0 && c.peer_signature_algorithm() == 0 && !c.ech_accepted());
}

// A callback can itself report another TLS connection's diagnostics. Only
// this handshake's chosen alert may go on the wire.
#[test]
fn test_quic_callback_alert_ownership() {
    let cause = fail(SSL_AD_HANDSHAKE_FAILURE, Error::new("other connection"));
    let mut cfg = early_config();
    let result = errors_join(cause.clone(), Error::new("rejected"));
    cfg.verify_peer = Some(Rc::new(move |_, _, _, _| Err(result.clone())));
    let rec = Rc::new(QuicTestCallbacks::default());
    let mut q = new_test_quic_client(&cfg, &[1], rec.clone());
    q.set_session(Some(Rc::new(test_psk())));
    let err = q.start().unwrap_err();
    assert!(err.is(&cause) && err.is(SSL_R_CERTIFICATE_VERIFY_FAILED), "early verification error = {err:?}");
    assert!(rec.alerts.borrow().is_empty() && q.write_shutdown == SHUTDOWN_NONE);
}

#[test]
fn test_verify_peer_cert_sends_alert_at_source() {
    for mode in ["verify", "reverify", "early"] {
        let (mut c, mut h) = ext_handshake(TLS13);
        h.new_session_mut().certs = Rc::new(vec![vec![1]]);
        let rec = Rc::new(QuicTestCallbacks::default());
        c.quic = Some(rec.clone());
        let cause = fail(SSL_AD_HANDSHAKE_FAILURE, Error::new("other connection"));
        let result = cause.clone();
        c.config_mut().unwrap().verify_peer = Some(Rc::new(move |_, _, _, _| Err(result.clone())));
        let result = if mode == "verify" {
            h.verify_peer_cert(&mut c)
        } else {
            h.reverify_peer_cert(&mut c, mode != "early")
        };
        let err = result.unwrap_err();
        assert!(err.is(&cause) && err.is(SSL_R_CERTIFICATE_VERIFY_FAILED), "{mode}: {err:?}");
        let want = if mode == "early" { vec![] } else { vec![SSL_AD_CERTIFICATE_UNKNOWN] };
        assert_eq!(*rec.alerts.borrow(), want, "{mode}");
    }
}

#[test]
fn test_client_certificate_callback_error_alert() {
    for version in [TLS12, TLS13] {
        let cause = Error::new("certificate callback failed");
        let result = cause.clone();
        let mut c = client_certificate_handshake(version, Rc::new(move || Err(result.clone())));
        let wire = Rc::new(RefCell::new(BoundedBio { credit: 100, ..Default::default() }));
        c.set_bio(Box::new(wire.clone()));
        let err = c.do_handshake().unwrap_err();
        assert!(err.is(&cause) && err.is(SSL_R_CERT_CB_ERROR), "TLS {version:x}: {err:?}");
        assert_eq!(c.do_handshake(), Err(err), "TLS {version:x}");
        let wire = &wire.borrow().out;
        assert_eq!((wire.len(), wire[0]), (7, RECORD_ALERT), "TLS {version:x} wire={wire:x?}");
        assert_eq!(wire[5..], [ALERT_FATAL, SSL_AD_INTERNAL_ERROR], "TLS {version:x}");
    }
}
