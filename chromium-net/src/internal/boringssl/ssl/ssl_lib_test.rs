// Rust translation of internal/boringssl/ssl/ssl_lib_test.go (naiveproxy-go e610e492).
//
// One sequence drives the connection here, and the transport does not block. The tests which
// use the connection from two goroutines, or interrupt a blocked call with a context, keep
// what remains of them without that. A comment at each of them says what has changed.
//
// Not translated: TestCancelWhileSettingFatalDeadline, which is only about the race between
// a context and the write deadline for the alert. observedConn, observedPipe, awaitIO,
// delayedDeadlineConn and blockingHandshakeBIO have no counterpart either.

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::extensions_test::handshake_message;
use super::parse_reference_test::{append_ssl_reasons, ParseTransport};
use super::ssl_buffer_test::FragmentedBio;
use super::ssl_nonblocking_test::BoundedBio;
use super::ssl_session_test::{new_test_quic_client, test_psk, ticket_for_test, QuicTestCallbacks};
use super::tls_record_test::{expect_alert, message_for_test, record_conn, seal_for_test};
use super::*;

/// Lets a test keep access to the transport it has given to the connection.
impl<T: Transport> Transport for Rc<RefCell<T>> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        self.borrow_mut().read(buf)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        self.borrow_mut().write(buf)
    }
}

/// Go's `io.ReadFull`.
pub(super) fn read_full(c: &mut Conn, buf: &mut [u8]) -> Result<(), Error> {
    let mut n = 0;
    while n < buf.len() {
        n += c.read(&mut buf[n..])?;
    }
    Ok(())
}

/// Only test fixtures combine SSL_CTX defaults with individual SSL options.
#[derive(Clone, Default)]
pub(super) struct TestOptions {
    pub(super) config: Config,
    pub(super) now: Option<Rc<dyn Fn() -> SystemTime>>,
    pub(super) new_session: Option<Rc<dyn Fn(Rc<Session>)>>,
    pub(super) cert_compression: Vec<CertCompression>,
    pub(super) session_timeout: u32,
    pub(super) server_name: String,
    pub(super) grease_enabled: bool,
    pub(super) grease_sig_algs: bool,
    pub(super) reverify_on_resume: bool,
    pub(super) legacy_server_connect: bool,
    pub(super) enable_false_start: bool,
    pub(super) enable_early_data: bool,
}

impl Deref for TestOptions {
    type Target = Config;

    fn deref(&self) -> &Config {
        &self.config
    }
}

impl DerefMut for TestOptions {
    fn deref_mut(&mut self) -> &mut Config {
        &mut self.config
    }
}

pub(super) fn test_client_connection(
    config: &TestOptions,
    transport: Option<Box<dyn Transport>>,
    quic: Option<Rc<dyn QUICMethod>>,
) -> Conn {
    let mut c = new_test_client_with_options(config, quic).unwrap();
    c.transport = transport;
    c.set_connect_state();
    c
}

/// Low-level tests can seed arbitrary context and connection options,
/// including invalid input. The socket and QUIC tests use their real SSL.
pub(super) fn new_test_client_with_options(
    options: &TestOptions,
    quic: Option<Rc<dyn QUICMethod>>,
) -> Result<Conn, Error> {
    let mut ctx = new_context(options.no_aes_hardware)?;
    ctx.set_min_proto_version(options.min_version)?;
    ctx.set_max_proto_version(options.max_version)?;
    ctx.verify_peer = options.verify_peer.clone();
    ctx.now = options.now.clone();
    ctx.client_cert_requested = options.client_cert_requested.clone();
    ctx.grease_enabled = options.grease_enabled;
    ctx.grease_sig_algs = options.grease_sig_algs;
    ctx.reverify_on_resume = options.reverify_on_resume;
    ctx.enable_early_data = options.enable_early_data;
    if options.session_timeout != 0 {
        ctx.set_timeout(options.session_timeout);
    }
    for alg in &options.cert_compression {
        if !ctx.add_cert_compression_alg(alg.clone()) {
            return Err(Error::new("TLS: duplicate certificate compression algorithm"));
        }
    }
    let mut c = new_ssl_internal(Rc::new(ctx), quic)?;
    if let Some(new_session) = options.new_session.clone() {
        c.new_session = Some(Box::new(move |session| new_session(session)));
    }
    apply_test_options(&mut c, options)?;
    Ok(c)
}

/// Reapply setters for options which may have been populated directly on
/// the struct. Each mutable input is owned by the new SSL_CONFIG.
pub(super) fn apply_test_options(c: &mut Connection, options: &TestOptions) -> Result<(), Error> {
    if !options.server_name.is_empty() {
        c.set_tls_ext_host_name_internal(&options.server_name)?;
    }
    c.legacy_server_connect = options.legacy_server_connect;
    c.enable_false_start = options.enable_false_start;
    let cfg = c.config_mut().unwrap();
    if !options.groups.is_empty() {
        cfg.set_group_ids_and_flags(&options.groups)?;
    }
    if let Some(key_shares) = &options.key_shares {
        cfg.set_client_key_shares_internal(key_shares)?;
    }
    if !options.verify_sig_algs.is_empty() {
        cfg.set_verify_algorithm_prefs(&options.verify_sig_algs)?;
    }
    cfg.use_new_alps_codepoint = options.use_new_alps_codepoint;
    cfg.set_alpn_protos_internal(&options.alpn_client_proto_list)?;
    for alps in &options.alps_configs {
        if !cfg.add_application_settings(&alps.protocol, &alps.settings) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
    }
    cfg.enable_sct = options.enable_sct;
    cfg.enable_ocsp = options.enable_ocsp;
    cfg.enable_ech_grease = options.enable_ech_grease;
    cfg.permute_extensions = options.permute_extensions;
    if let Some(ids) = &options.requested_trust_anchors {
        cfg.set_requested_trust_anchors_internal(ids)?;
    }
    cfg.server_padding_request = options.server_padding_request;
    Ok(())
}

/// new_test_client sets the connect state without doing I/O. A non-blocking BIO
/// drives handshake, peek, read and write from its readiness callbacks.
pub(super) fn new_test_client(transport: Box<dyn Transport>, config: &TestOptions) -> Result<Conn, Error> {
    let mut c = new_test_client_with_options(config, None)?;
    // The HTTPS proxy's SSLConfig never enables early data. Only QUIC has a
    // replay path for rejected 0-RTT in this client.
    c.enable_early_data = false;
    c.set_bio(transport);
    c.set_connect_state();
    Ok(c)
}

/// test_client_handshake drives a transport that has all the input for the handshake. A
/// successful TLS 1.2 False Start defers the server's Finished.
pub(super) fn test_client_handshake(
    transport: Box<dyn Transport>,
    config: &TestOptions,
) -> Result<Conn, Error> {
    let mut c = new_test_client(transport, config)?;
    c.handshake()?;
    Ok(c)
}

/// Force a timeout after an exact number of bytes, including inside a record
/// header or ciphertext. Subsequent calls succeed without touching the timer.
///
/// Go returns the timeout together with the last bytes. Here the next call returns it.
#[derive(Default)]
pub(super) struct TimeoutConn {
    pub(super) buf: Vec<u8>,
    pub(super) stop: Option<usize>,
}

impl TimeoutConn {
    fn transfer(&mut self, len: usize) -> Result<usize, Error> {
        match &mut self.stop {
            Some(0) if len > 0 => {
                self.stop = None;
                Err(Error::Timeout)
            }
            Some(stop) => {
                let n = len.min(*stop);
                *stop -= n;
                Ok(n)
            }
            None => Ok(len),
        }
    }
}

impl Transport for TimeoutConn {
    fn read(&mut self, p: &mut [u8]) -> Result<usize, Error> {
        let n = self.transfer(p.len().min(self.buf.len()))?;
        if n == 0 {
            return Err(Error::Eof);
        }
        p[..n].copy_from_slice(&self.buf[..n]);
        self.buf.drain(..n);
        Ok(n)
    }

    fn write(&mut self, p: &[u8]) -> Result<usize, Error> {
        let n = self.transfer(p.len())?;
        self.buf.extend_from_slice(&p[..n]);
        Ok(n)
    }
}

#[test]
fn test_ssl_error_descriptions_and_reasons() {
    for (value, code, description) in [
        (ErrWantRead, 2, "WANT_READ"),
        (ErrWantWrite, 3, "WANT_WRITE"),
        (ErrWantX509Lookup, 4, "WANT_X509_LOOKUP"),
        (ErrEarlyDataRejected, 15, "EARLY_DATA_REJECTED"),
        (ErrWantCertificateVerify, 16, "WANT_CERTIFICATE_VERIFY"),
        (ErrWantRenegotiate, 19, "WANT_RENEGOTIATE"),
    ] {
        assert_eq!((value as i32, value.to_string().as_str()), (code, description));
        assert_eq!(Error::from(value).to_string(), description);
    }
    for (value, code, description) in [
        (Reason(4), 4, "RSA_LIB"),
        (Reason(16), 16, "SSL_LIB"),
        (Reason(34), 34, "USER_LIB"),
        (Reason(100), 100, "APP_DATA_IN_HANDSHAKE"),
        (ERR_R_INTERNAL_ERROR, 68, "INTERNAL_ERROR"),
        (ERR_R_OVERFLOW, 69, "OVERFLOW"),
        (SSL_R_BAD_ECC_CERT, 107, "BAD_ECC_CERT"),
        (SSL_R_CERTIFICATE_VERIFY_FAILED, 125, "CERTIFICATE_VERIFY_FAILED"),
        (SSL_R_CERT_CB_ERROR, 126, "CERT_CB_ERROR"),
        (SSL_R_CONNECTION_TYPE_NOT_SET, 134, "CONNECTION_TYPE_NOT_SET"),
        (SSL_R_SSL_HANDSHAKE_FAILURE, 215, "SSL_HANDSHAKE_FAILURE"),
        (SSL_R_UNINITIALIZED, 226, "UNINITIALIZED"),
        (SSL_R_DUPLICATE_GROUP, 330, "DUPLICATE_GROUP"),
        (SSL_R_UNSUPPORTED_ELLIPTIC_CURVE, 239, "UNSUPPORTED_ELLIPTIC_CURVE"),
        (
            Reason(SSL_AD_REASON_OFFSET as i32 + SSL_AD_HANDSHAKE_FAILURE as i32),
            1040,
            "SSLV3_ALERT_HANDSHAKE_FAILURE",
        ),
        (ERR_BAD_WRITE_RETRY, 118, "BAD_WRITE_RETRY"),
        (SSL_R_CERT_LENGTH_MISMATCH, 127, "CERT_LENGTH_MISMATCH"),
        (SSL_R_DECODE_ERROR, 137, "DECODE_ERROR"),
        (SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO, 154, "HANDSHAKE_FAILURE_ON_CLIENT_HELLO"),
        (SSL_R_UNSUPPORTED_PROTOCOL, 240, "UNSUPPORTED_PROTOCOL"),
        (SSL_R_WRONG_CERTIFICATE_TYPE, 241, "WRONG_CERTIFICATE_TYPE"),
        (SSL_R_CANNOT_PARSE_LEAF_CERT, 272, "CANNOT_PARSE_LEAF_CERT"),
        (SSL_R_SERVER_CERT_CHANGED, 273, "SERVER_CERT_CHANGED"),
        (SSL_R_WRONG_VERSION_ON_EARLY_DATA, 278, "WRONG_VERSION_ON_EARLY_DATA"),
        (SSL_R_TLS13_DOWNGRADE, 297, "TLS13_DOWNGRADE"),
        (SSL_R_KEY_USAGE_BIT_INCORRECT, 302, "KEY_USAGE_BIT_INCORRECT"),
    ] {
        assert_eq!((value.0, value.to_string().as_str()), (code, description));
        assert_eq!(Error::from(value).to_string(), description);
    }
    assert!(!Error::from(ErrWantRead).is(Reason(ErrWantRead as i32)));
    assert_eq!(Reason(-1).to_string(), "");
}

#[test]
fn test_hello_request_pending() {
    for mode in [RenegotiateNever, RenegotiateExplicit] {
        let mut c = record_conn(0xc02f);
        let wire = Rc::new(RefCell::new(BoundedBio { credit: usize::MAX, ..Default::default() }));
        c.set_bio(Box::new(wire.clone()));
        c.set_renegotiate_mode(mode);
        let msg = handshake_message(MT_HELLO_REQUEST, &[]);
        assert!(c.append_handshake_data(&[&msg[..], &msg].concat()));
        let peek_err = c.peek().unwrap_err();
        let size = wire.borrow().out.len();
        assert_eq!(c.read(&mut [0]), Err(peek_err.clone()));
        assert!(wire.borrow().out.len() == size && c.renegotiate_pending);
        if mode == RenegotiateExplicit {
            assert_eq!(peek_err, ErrWantRenegotiate);
            assert!(!c.has_message && size == 0);
            assert_eq!(c.hs_buf, msg, "explicit request did not pause after the first message");
            assert_eq!((c.read_shutdown, c.write_shutdown), (SHUTDOWN_NONE, SHUTDOWN_NONE));
        } else {
            expect_alert(&peek_err, SSL_AD_NO_RENEGOTIATION);
            assert!(peek_err.is(SSL_R_NO_RENEGOTIATION) && c.has_message && size != 0);
            assert_eq!(c.hs_buf, [&msg[..], &msg].concat(), "rejected request lost the current message");
            assert_eq!((c.read_shutdown, c.write_shutdown), (SHUTDOWN_ERROR, SHUTDOWN_ERROR));
        }
    }
}

#[test]
fn test_packed_reason() {
    let packed = err_pack(1 << 8 | ERR_LIB_SSL, 1 << 12 | 107);
    assert_eq!((packed, err_get_lib(packed), err_get_reason(packed)), (0x1000006b, ERR_LIB_SSL, Reason(107)));
    let packed = err_pack(ERR_LIB_SYS, ERR_R_INTERNAL_ERROR.0 as u32);
    assert_eq!(err_reason_symbol_name(packed), "", "system error has a reason symbol");
    for code in [-1, 0, 35, 64, 70, 99, 2048, 4095, 4096 + 107] {
        assert_eq!(Reason(code).to_string(), "", "unexpected symbol for reason {code}");
    }
}

#[test]
fn test_reason_table() {
    for (i, &value) in SSL_REASON_VALUES.iter().enumerate() {
        assert_eq!(value >> 26, ERR_LIB_SSL);
        assert!(
            i == 0 || err_string_cmp(SSL_REASON_VALUES[i - 1], value) < 0,
            "unordered reason entry {i}: {value:x}"
        );
        let reason = Reason((value >> 15 & 0x7ff) as i32);
        let want = SSL_REASON_STRING_DATA[(value & 0x7fff) as usize..].split('\0').next().unwrap();
        assert!(!want.is_empty());
        assert_eq!(reason.to_string(), want, "lookup {}", reason.0);
    }
    for (lib, key) in [(1 << 6 | ERR_LIB_SSL, 107), (ERR_LIB_SSL, 1 << 11 | 107), (0, 107)] {
        assert_eq!(err_string_lookup(lib, key, &SSL_REASON_VALUES, SSL_REASON_STRING_DATA), "");
    }
}

#[test]
fn test_set_group_ids_and_client_key_shares() {
    let mut cfg = Config::default();
    assert!(cfg.set_group_ids(&[GROUP_X25519, GROUP_P256, GROUP_P384]));
    assert!(cfg.set_client_key_shares(&[GROUP_X25519, GROUP_P384]), "valid ordered subsequence rejected");
    assert!(!cfg.set_group_ids(&[GROUP_X25519, GROUP_X25519]));
    assert!(!cfg.set_client_key_shares(&[GROUP_P256, GROUP_X25519]));
    assert_eq!(cfg.groups, [GROUP_X25519, GROUP_P256, GROUP_P384]);
    assert_eq!(cfg.key_shares, Some(vec![GROUP_X25519, GROUP_P384]));
    assert!(cfg.set_group_ids(&[GROUP_X25519, GROUP_P384]));
    assert_eq!(cfg.key_shares, Some(vec![GROUP_X25519, GROUP_P384]), "still-valid shares cleared");
    assert!(cfg.set_group_ids(&[GROUP_P384, GROUP_X25519]));
    assert_eq!(cfg.key_shares, None, "invalidated selection survived group reordering");
    assert!(cfg.set_client_key_shares(&[]) && cfg.set_group_ids(&[]));
    assert_eq!(cfg.key_shares, Some(vec![]), "explicit empty selection lost");
    assert_eq!(cfg.groups, default_supported_group_ids(), "default groups lost");
}

#[test]
fn test_set_tls_ext_host_name() {
    let mut cfg = Connection::default();
    let max_name = "a".repeat(255);
    for invalid in ["", &"a".repeat(256), "proxy\0.test"] {
        assert!(cfg.set_tls_ext_host_name(&max_name), "maximum-length SNI rejected");
        assert_eq!(cfg.server_name(), max_name);
        assert!(!cfg.set_tls_ext_host_name(invalid));
        assert_eq!(cfg.server_name(), "", "invalid SNI did not reset the old name: {invalid:?}");
    }
}

#[test]
fn test_set_requested_trust_anchors() {
    let mut cfg = Config::default();
    let ids = [1, 7, 2, 3, 4];
    assert!(cfg.set_requested_trust_anchors(&ids), "valid trust anchor IDs rejected");
    for invalid in [&[0][..], &[1], &[1, 7, 2, 8]] {
        assert!(!cfg.set_requested_trust_anchors(invalid), "bad IDs accepted: {invalid:x?}");
        assert_eq!(cfg.requested_trust_anchors.as_deref(), Some(&ids[..]));
    }
    assert!(cfg.set_requested_trust_anchors(&[]));
    assert_eq!(cfg.requested_trust_anchors, Some(vec![]), "explicit empty trust anchor extension lost");
}

#[test]
fn test_flush_preserves_record_and_flight_order() {
    for stop in [0, 1, 2, 4, 5, 7] {
        let transport = Rc::new(RefCell::new(TimeoutConn { stop: Some(stop), ..Default::default() }));
        let mut c = Connection { transport: Some(Box::new(transport.clone())), ..Default::default() };
        assert_eq!(c.write_buffer.ensure_cap(2), Ok(()));
        assert_eq!(c.write_buffer.cap(), 2, "inline write capacity");
        c.write_buffer.remaining().copy_from_slice(b"ab");
        c.write_buffer.did_write(2);
        c.pending_flight = b"cdefg".to_vec();
        let mut result = c.flush();
        if stop < 7 {
            assert_eq!(result, Err(Error::Timeout), "stop={stop}");
            assert_eq!(transport.borrow().buf.len(), stop);
            assert_eq!(c.pending_flight, b"cdefg", "stop={stop} changed flight");
            assert_eq!(c.pending_flight_offset as usize + 2, stop + c.write_buffer.len(), "stop={stop}");
            result = c.flush();
        }
        assert_eq!(result, Ok(()), "stop={stop}");
        assert_eq!(transport.borrow().buf, b"abcdefg", "stop={stop}");
        assert!(c.pending_flight_offset == 0 && c.write_buffer.is_empty() && c.pending_flight.is_empty());
    }
}

#[test]
fn test_prepare_write_with_partial_flight() {
    for fail_seal in [false, true] {
        let transport = Rc::new(RefCell::new(TimeoutConn { stop: Some(2), ..Default::default() }));
        let mut c = Connection { transport: Some(Box::new(transport.clone())), ..Default::default() };
        c.pending_flight = b"abcde".to_vec();
        assert_eq!(c.flush(), Err(Error::Timeout));
        assert_eq!(c.pending_flight_offset, 2);
        if fail_seal {
            c.write_seq = u64::MAX;
        }
        assert_eq!(c.prepare_write(RECORD_APPLICATION_DATA, b"x").is_err(), fail_seal);
        assert!(c.pending_flight.is_empty() && c.pending_flight_offset == 0);
        let mut want = b"abcde".to_vec();
        if !fail_seal {
            want.extend_from_slice(&[RECORD_APPLICATION_DATA, 3, 1, 0, 1, b'x']);
        }
        assert_eq!(c.write_buffer_flush(), Ok(()));
        assert_eq!(transport.borrow().buf, want);
    }
}

#[test]
fn test_failed_seal_retains_earlier_flight() {
    let mut c =
        Connection { pending_flight: b"earlier".to_vec(), write_seq: u64::MAX, ..Default::default() };
    assert!(c.add_record_to_flight(RECORD_HANDSHAKE, b"next").is_err());
    assert_eq!(c.pending_flight, b"earlier");
}

#[test]
fn test_missing_tls_bio() {
    let mut c = Connection::default();
    assert_eq!(c.read_buffer_extend_to(RECORD_HEADER_LENGTH), Err(SSL_R_BIO_NOT_SET.into()));
    c.pending_flight = b"flight".to_vec();
    assert_eq!(c.flush(), Err(SSL_R_BIO_NOT_SET.into()));
    c.pending_flight.clear();
    c.write_shutdown = SHUTDOWN_CLOSE_NOTIFY;
    assert_eq!(c.flush(), Ok(()), "empty stream flight");
}

#[test]
fn test_read_error_before_record_dispatch() {
    let mut c = Connection::default();
    let saved = decode_error("earlier record");
    c.set_read_error(&saved);
    let mut in_ = [RECORD_ALERT, 3, 3, 0, 2, ALERT_WARNING, SSL_AD_CLOSE_NOTIFY];
    let want = (0, OpenRecordError, 0, Err(saved.clone()));
    assert_eq!(c.ssl_open_handshake(&mut in_), want);
    assert_eq!(c.ssl_open_change_cipher_spec(&mut in_), want);
    assert_eq!(c.ssl_open_app_data(&mut in_), (0..0, 0, OpenRecordError, 0, Err(saved)));
}

#[test]
fn test_record_state_quic_levels() {
    let suite = get_cipher_by_value(0x1301).unwrap();
    let ctx = || create_placeholder_for_quic(suite);
    for quic in [false, true] {
        let method = quic.then(|| Rc::new(QuicTestCallbacks::default()) as Rc<dyn QUICMethod>);
        let mut c = test_client_connection(&TestOptions::default(), None, method);
        (c.read_seq, c.write_seq) = (4, 7);
        let mut want = EncryptionInitial;
        if quic {
            // Early data uses the transport's keys, never the TLS handshake level.
            assert_eq!(c.set_write_state(EncryptionEarlyData, ctx(), &[]), Ok(()));
            assert_eq!((c.write_level, c.write_seq), (EncryptionInitial, 7));
            assert!(c.write_aead.is_null(), "0-RTT changed the record state");
            want = EncryptionHandshake;
        }
        assert_eq!(c.set_read_state(EncryptionHandshake, ctx(), &[]), Ok(()));
        assert_eq!(c.set_write_state(EncryptionHandshake, ctx(), &[]), Ok(()));
        assert_eq!((c.read_level, c.write_level), (want, want), "QUIC={quic}");
        assert_eq!((c.read_seq, c.write_seq), (0, 0));
        assert_eq!((c.read_aead.suite().id, c.write_aead.suite().id), (suite.id, suite.id));
    }
}

/// Go's `boundedBIO` with a `fragmentedBIO` around it: reads from `input`, writes to `out`.
#[derive(Default)]
struct DuplexBio {
    input: FragmentedBio,
    out: BoundedBio,
}

impl DuplexBio {
    fn shared(input: &[u8], credit: usize) -> Rc<RefCell<DuplexBio>> {
        Rc::new(RefCell::new(DuplexBio {
            input: FragmentedBio { input: input.to_vec(), read_err: None },
            out: BoundedBio { credit, ..Default::default() },
        }))
    }
}

impl Transport for DuplexBio {
    fn read(&mut self, p: &mut [u8]) -> Result<usize, Error> {
        self.input.read(p)
    }

    fn write(&mut self, p: &[u8]) -> Result<usize, Error> {
        self.out.write(p)
    }
}

/// Delivers what `from` has written to `to`.
fn deliver(from: &Rc<RefCell<DuplexBio>>, to: &Rc<RefCell<DuplexBio>>) {
    let data = std::mem::take(&mut from.borrow_mut().out.out);
    to.borrow_mut().input.input.extend(data);
}

fn proxy_options() -> TestOptions {
    TestOptions { server_name: "proxy.test".to_string(), ..Default::default() }
}

const CLOSE_NOTIFY_RECORD: [u8; 7] = [RECORD_ALERT, 3, 3, 0, 2, ALERT_WARNING, SSL_AD_CLOSE_NOTIFY];

#[test]
fn test_write_starts_handshake() {
    let bio = DuplexBio::shared(&[], 1);
    let mut conn = new_test_client(Box::new(bio.clone()), &proxy_options()).unwrap();
    let payload = b"application data";
    assert_eq!(conn.write(payload), (0, Err(ErrWantWrite.into())), "write before handshake");
    assert_eq!(bio.borrow().out.out, [RECORD_HANDSHAKE]);
    bio.borrow_mut().out.credit = 4;
    assert_eq!(conn.write(payload), (0, Err(ErrWantWrite.into())), "retry while sending ClientHello");
    assert_eq!((bio.borrow().out.out.len(), conn.pending_write.len()), (RECORD_HEADER_LENGTH, 0));
}

#[test]
fn test_abort_while_write_needs_handshake_read() {
    let bio = DuplexBio::shared(&[], 65536);
    let mut conn = new_test_client(Box::new(bio), &proxy_options()).unwrap();
    let payload = b"application data";
    assert_eq!(conn.write(payload), (0, Err(ErrWantRead.into())), "waiting for ServerHello");
    conn.abort();
    assert!(conn.config.is_none() && conn.ctx.is_none(), "aborted handshake retained its configuration");
    assert_eq!(conn.write(payload), (0, Err(Error::Closed)), "write after abort");
}

#[test]
fn test_read_deadline_retry() {
    for stop in [0, 1, 4, 5, 6, 20, 38] {
        let mut c = record_conn(0x1301);
        let transport = Rc::new(RefCell::new(TimeoutConn { stop: Some(stop), ..Default::default() }));
        c.transport = Some(Box::new(transport.clone()));
        let data = [0x56; 17];
        let b = seal_for_test(&mut c, RECORD_APPLICATION_DATA, &data);
        transport.borrow_mut().buf.extend_from_slice(&b);
        let mut buf = [0; 17];
        assert_eq!(c.read(&mut buf), Err(Error::Timeout), "stop={stop}");
        assert_eq!((c.read_buffer.len(), c.read_seq), (stop, 0));
        assert_eq!(c.read(&mut buf), Ok(buf.len()), "retry stop={stop}");
        assert_eq!((buf, c.read_seq), (data, 1));
        transport.borrow_mut().buf.extend_from_slice(&b[..7]);
        assert_eq!(c.read(&mut buf), Err(Error::UnexpectedEof), "truncated record");
        transport.borrow_mut().buf.extend_from_slice(&b);
        assert_eq!(c.read(&mut buf), Err(Error::UnexpectedEof), "lost permanent read error");
    }
}

#[test]
fn test_write_deadline_retry() {
    const WIRE_LEN: usize = MAX_PLAIN_LENGTH + RECORD_HEADER_LENGTH + 1 + 16;
    for stop in [0, 1, 4, 5, 6, 20, WIRE_LEN - 1, WIRE_LEN, WIRE_LEN + 7, WIRE_LEN * 2 + 3] {
        let original = vec![0x73; 2 * MAX_PLAIN_LENGTH + 7];
        let mut c = record_conn(0x1301);
        let transport = Rc::new(RefCell::new(TimeoutConn { stop: Some(stop), ..Default::default() }));
        c.transport = Some(Box::new(transport.clone()));
        let mut buf = original.clone();
        let mut n = stop / WIRE_LEN * MAX_PLAIN_LENGTH;
        assert_eq!(c.write(&buf), (n, Err(Error::Timeout)), "stop={stop}");
        assert_eq!(transport.borrow().buf.len(), stop);
        assert_eq!(c.close_write(), Err(ERR_BAD_WRITE_RETRY.into()));
        buf[n] ^= 1;
        assert_eq!(c.write(&buf[n..]).1, Err(ERR_BAD_WRITE_RETRY.into()), "changed data during retry");
        assert_eq!(c.write(&original[n..n + 1]).1, Err(ERR_BAD_WRITE_RETRY.into()), "shorter retry");
        assert_eq!(transport.borrow().buf.len(), stop, "rejected retry wrote to transport");
        transport.borrow_mut().stop = Some(1);
        let (m, result) = c.write(&original[n..]);
        assert_eq!(result, Err(Error::Timeout), "second timeout");
        n += m;
        assert_eq!(n, (stop + 1) / WIRE_LEN * MAX_PLAIN_LENGTH, "second timeout: stop={stop}");
        assert_eq!(c.write(&original[n..]), (original.len() - n, Ok(())), "stop={stop}");
        assert_eq!(c.write_seq, 3);
        let mut got = vec![0; original.len()];
        assert_eq!(read_full(&mut c, &mut got), Ok(()));
        assert!(got == original && transport.borrow().buf.is_empty(), "stop={stop} roundtrip");
    }
}

#[test]
fn test_close_write_retry() {
    let mut c = record_conn(0x1301);
    let transport = Rc::new(RefCell::new(TimeoutConn { stop: Some(8), ..Default::default() }));
    c.transport = Some(Box::new(transport.clone()));
    assert_eq!(c.close_write(), Err(Error::Timeout));
    assert_eq!(c.write(&[1]).1, Err(Error::Closed), "write after shutdown");
    assert_eq!(c.close_write(), Ok(()));
    assert_eq!((c.close_write(), c.write_seq), (Ok(()), 1), "not idempotent");
    assert_eq!(c.read(&mut [0]), Err(Error::Eof));
    assert_eq!(c.read_shutdown, SHUTDOWN_CLOSE_NOTIFY);
    assert!(transport.borrow().buf.is_empty());
}

// Go handshakes on a second goroutine while the read is blocked.
#[test]
fn test_handshake_after_completion_during_read() {
    let mut c = record_conn(0x1301);
    c.set_bio(Box::new(DuplexBio::shared(&[], 0)));
    assert_eq!(c.read(&mut [0]), Err(ErrWantRead.into()));
    assert_eq!(c.handshake(), Ok(()));
    assert_eq!(c.read(&mut [0]), Err(ErrWantRead.into()));
}

// Go cancels a context. Here the owner aborts the connection, and there is no deadline that
// could be unavailable.
#[test]
fn test_cancel_handshake() {
    for during_read in [false, true] {
        let bio = DuplexBio::shared(&[], if during_read { usize::MAX } else { 1 });
        let mut c = new_test_client(Box::new(bio.clone()), &TestOptions::default()).unwrap();
        let blocked = if during_read { ErrWantRead } else { ErrWantWrite };
        assert_eq!(c.handshake(), Err(blocked.into()));
        c.abort();
        let size = bio.borrow().out.out.len();
        bio.borrow_mut().out.credit = usize::MAX;
        for _ in 0..2 {
            assert_eq!(c.handshake(), Err(Error::Closed), "reading={during_read}");
        }
        assert_eq!(bio.borrow().out.out.len(), size, "wrote after cancellation");
    }
}

// In Go the transport is closed while both directions are blocked on other goroutines. Here
// both are pending when it happens.
#[test]
fn test_close_unblocks_peek_and_write() {
    let bio = DuplexBio::shared(&[], 1);
    let mut c = record_conn(0x1301);
    c.set_bio(Box::new(bio.clone()));
    let data = vec![0; MAX_PLAIN_LENGTH * 2];
    assert_eq!(c.peek(), Err(ErrWantRead.into()));
    assert_eq!(c.write(&data), (0, Err(ErrWantWrite.into())));
    c.write_shutdown = SHUTDOWN_ERROR;
    bio.borrow_mut().input.read_err = Some(Error::Closed);
    bio.borrow_mut().out.err = Some(Error::Closed);
    assert!(c.write(&data).1.is_err(), "blocked write returned success");
    assert!(c.read(&mut [0]).is_err(), "blocked read returned success");
    assert_eq!(c.write(b"x").1, Err(Error::Closed), "write after close");
}

// Go keeps the first record blocked in a goroutine. Here the write has to be retried.
#[test]
fn test_key_update_during_blocked_write() {
    let (a, b) = (DuplexBio::shared(&[], 1), DuplexBio::shared(&[], usize::MAX));
    let (mut client, mut peer) = (record_conn(0x1301), record_conn(0x1301));
    client.set_bio(Box::new(a.clone()));
    peer.set_bio(Box::new(b.clone()));
    // Keep the first record blocked on the wire. The second must be sealed
    // with the new key after the client acknowledges the peer's KeyUpdate.
    let payload = vec![42; MAX_PLAIN_LENGTH + 1];
    assert_eq!(client.write(&payload), (0, Err(ErrWantWrite.into())));
    assert_eq!(peer.add_key_update(1), Ok(()));
    assert_eq!(peer.flush(), Ok(()));
    deliver(&b, &a);
    assert_eq!(client.read(&mut [0]), Err(ErrWantRead.into()));
    assert!(client.key_update_pending, "KeyUpdate was not acknowledged");
    assert_eq!(peer.write(b"x"), (1, Ok(())));
    deliver(&b, &a);
    let mut reply = [0];
    assert_eq!(client.read(&mut reply), Ok(1), "read retry");
    assert_eq!(reply, *b"x");
    a.borrow_mut().out.credit = usize::MAX;
    assert_eq!(client.write(&payload), (payload.len(), Ok(())));
    deliver(&a, &b);
    let mut got = vec![0; payload.len()];
    assert_eq!(read_full(&mut peer, &mut got), Ok(()));
    assert!(got == payload && peer.read_seq == 1, "peer read after KeyUpdate: sequence {}", peer.read_seq);
}

/// One direction of `test_peek_read_and_full_duplex`.
struct Stream {
    data: Vec<u8>,
    got: Vec<u8>,
    written: bool,
    finished: bool,
}

impl Stream {
    fn new(data: Vec<u8>) -> Stream {
        Stream { data, got: Vec::new(), written: false, finished: false }
    }

    /// Writes the data and close_notify, as far as the transport accepts them.
    fn send(&mut self, sender: &mut Conn) {
        if !self.written {
            let (n, result) = sender.write(&self.data);
            if let Err(err) = result {
                assert_eq!(err, ErrWantWrite);
                return;
            }
            assert_eq!(n, self.data.len());
            self.written = true;
        }
        if let Err(err) = sender.close_write() {
            assert_eq!(err, ErrWantWrite);
        }
    }

    /// Reads all that has arrived.
    fn receive(&mut self, receiver: &mut Conn) {
        let mut buf = [0; 4096];
        while !self.finished {
            match receiver.read(&mut buf) {
                Ok(n) => self.got.extend_from_slice(&buf[..n]),
                Err(Error::Eof) => self.finished = true,
                Err(err) => {
                    assert_eq!(err, ErrWantRead);
                    return;
                }
            }
        }
    }
}

// Go runs both writers and both readers at the same time. Here they take turns whenever the
// transport is full or empty.
#[test]
fn test_peek_read_and_full_duplex() {
    for id in [0x1301, 0x1302, 0x1303, 0xc02f, 0xc030, 0xc013, 0xc014] {
        let (a, b) = (DuplexBio::shared(&[], 0), DuplexBio::shared(&[], 0));
        let (mut c, mut peer) = (record_conn(id), record_conn(id));
        c.set_bio(Box::new(a.clone()));
        peer.set_bio(Box::new(b.clone()));
        assert_eq!(c.peek(), Err(ErrWantRead.into()));
        let mut x = Stream::new(b"send".repeat(MAX_PLAIN_LENGTH));
        let mut y = Stream::new(b"recv".repeat(MAX_PLAIN_LENGTH + 35));
        for i in 0.. {
            if x.finished && y.finished {
                break;
            }
            assert!(i < 100, "{id:04x}: TLS I/O remained blocked");
            a.borrow_mut().out.credit = 5000;
            b.borrow_mut().out.credit = 7000;
            x.send(&mut c);
            y.send(&mut peer);
            deliver(&a, &b);
            deliver(&b, &a);
            x.receive(&mut peer);
            y.receive(&mut c);
        }
        assert!(x.got == x.data && y.got == y.data, "{id:04x}: received other data");
    }
}

// Go cancels a context while the alert is blocked. Here the owner aborts the connection.
#[test]
fn test_cancel_blocked_fatal_alert() {
    let bio = DuplexBio::shared(&[], usize::MAX);
    let mut c = new_test_client(Box::new(bio.clone()), &TestOptions::default()).unwrap();
    assert_eq!(c.handshake(), Err(ErrWantRead.into()));
    bio.borrow_mut().out.credit = 0;
    bio.borrow_mut().input.input = vec![RECORD_APPLICATION_DATA, 3, 3, 0, 0];
    assert!(c.handshake().unwrap_err().is(SSL_R_UNEXPECTED_RECORD));
    assert!(c.alert_dispatch && !c.write_buffer.is_empty(), "the alert was not blocked");
    c.abort();
    let size = bio.borrow().out.out.len();
    bio.borrow_mut().out.credit = usize::MAX;
    assert_eq!(c.handshake(), Err(Error::Closed));
    assert_eq!(bio.borrow().out.out.len(), size, "wrote after cancellation");
}

#[test]
fn test_tls_write_before_bio() {
    let mut c = Connection {
        pending_flight: b"abc".to_vec(),
        pending_flight_offset: 1,
        key_update_pending: true,
        ..Default::default()
    };
    for in_ in [&b""[..], b"x"] {
        assert_eq!(c.do_tls_write(RECORD_APPLICATION_DATA, in_), Err(SSL_R_BIO_NOT_SET.into()));
        assert!(c.write_seq == 0 && c.write_buffer.is_empty() && !c.write_buffer.is_allocated());
        assert_eq!((&c.pending_flight[..], c.pending_flight_offset), (&b"abc"[..], 1));
        assert!(c.key_update_pending);
    }
    assert_eq!(c.write_buffer.ensure_cap(6), Ok(()));
    c.write_buffer.remaining().copy_from_slice(b"record");
    c.write_buffer.did_write(6);
    assert_eq!(c.flush(), Err(SSL_R_BIO_NOT_SET.into()));
    assert_eq!(c.write_buffer.data(), b"record");
    c.pending_write = PendingWrite::Owned(b"xy".to_vec());
    c.pending_write_type = RECORD_APPLICATION_DATA;
    let bad_retry = Err(ERR_BAD_WRITE_RETRY.into());
    assert_eq!(c.do_tls_write(RECORD_APPLICATION_DATA, b"x"), bad_retry, "wrong retry length");
    assert_eq!(c.do_tls_write(RECORD_ALERT, b"xy"), bad_retry, "wrong retry type");
    let result = c.do_tls_write(RECORD_APPLICATION_DATA, b"xy");
    assert_eq!(result, Err(SSL_R_BIO_NOT_SET.into()), "valid retry without BIO");
    let bio = Rc::new(RefCell::new(TimeoutConn::default()));
    c.transport = Some(Box::new(bio.clone()));
    assert_eq!(c.do_tls_write(RECORD_APPLICATION_DATA, b"xy"), Ok(2), "retry after attaching BIO");
    assert_eq!(bio.borrow().buf, b"record");
    assert_eq!(c.do_tls_write(RECORD_APPLICATION_DATA, b""), Ok(0), "flush remaining flight");
    assert!(bio.borrow().buf == b"recordbc" && !c.key_update_pending);
}

/// The identity of the connection's handshake, which Go compares by pointer.
fn hs_addr(c: &Connection) -> Option<*const Handshake> {
    c.hs.as_deref().map(|hs| hs as *const Handshake)
}

#[test]
fn test_ssl_set_connect_state() {
    let ctx = Rc::new(new_context(false).unwrap());
    let mut c = new_ssl(ctx).unwrap();
    let h = hs_addr(&c);
    assert_eq!(c.handshake(), Err(SSL_R_CONNECTION_TYPE_NOT_SET.into()));
    let uninitialized = Err(SSL_R_UNINITIALIZED.into());
    assert_eq!(c.peek(), uninitialized);
    assert_eq!(c.read(&mut [0]), Err(SSL_R_UNINITIALIZED.into()));
    assert_eq!(c.write(&[0]), (0, uninitialized.clone()));
    assert_eq!(c.close_write(), uninitialized);
    assert!(hs_addr(&c) == h && c.pending_flight.is_empty());
    assert_eq!((c.read_shutdown, c.write_shutdown), (SHUTDOWN_NONE, SHUTDOWN_NONE));
    assert_eq!((&c.read_err, &c.write_err), (&None, &None), "uninitialized operations changed the state");
    c.set_connect_state();
    assert_eq!(c.handshake(), Err(SSL_R_BIO_NOT_SET.into()));
    assert!(!c.pending_flight.is_empty());
    let flight = c.pending_flight.clone();
    c.set_connect_state();
    assert_eq!(c.handshake(), Err(SSL_R_BIO_NOT_SET.into()));
    assert!(hs_addr(&c) == h && c.pending_flight == flight, "set_connect_state changed the first flight");
}

#[test]
fn test_quic_set_connect_state() {
    let mut ctx = new_context(false).unwrap();
    assert_eq!(ctx.set_min_proto_version(TLS13), Ok(()));
    let rec = Rc::new(QuicTestCallbacks::default());
    let mut q = new_quic_client(Rc::new(ctx), rec.clone()).unwrap();
    let config = q.config_mut().unwrap();
    assert!(config.set_quic_transport_params(&[1]) && config.set_alpn_protos(b"\x02h3") == 0);
    assert_eq!(q.init(), Ok(()));
    assert_eq!(q.do_handshake(), Err(SSL_R_CONNECTION_TYPE_NOT_SET.into()));
    assert!(q.read_err.is_none() && rec.flight.borrow().is_empty());
    q.set_connect_state();
    assert_eq!(q.do_handshake(), Err(ErrWantRead.into()));
    assert!(!rec.flight.borrow().is_empty());
    q.close();
}

#[test]
fn test_attach_bio_after_handshake_retry() {
    let ctx = Rc::new(new_context(false).unwrap());
    let mut c = new_ssl(ctx).unwrap();
    c.set_connect_state();
    assert_eq!(c.handshake(), Err(SSL_R_BIO_NOT_SET.into()));
    assert!(c.hs.as_ref().unwrap().wait == HsFlush && !c.pending_flight.is_empty());
    let flight = c.pending_flight.clone();
    assert_eq!(c.peek(), Err(SSL_R_BIO_NOT_SET.into()));
    assert_eq!(c.write(b"x").1, Err(SSL_R_BIO_NOT_SET.into()));
    assert_eq!((c.read_shutdown, c.write_shutdown), (SHUTDOWN_NONE, SHUTDOWN_NONE));
    let bio = DuplexBio::shared(&[], flight.len());
    c.set_bio(Box::new(bio.clone()));
    assert_eq!(c.handshake(), Err(ErrWantRead.into()));
    assert!(bio.borrow().out.out == flight && c.pending_flight.is_empty());
}

#[test]
fn test_handshake_record_error_restored() {
    let wire = [RECORD_ALERT, 3, 3, 0, 2, ALERT_FATAL, SSL_AD_HANDSHAKE_FAILURE];
    let bio = DuplexBio::shared(&wire, 65536);
    let mut c = new_test_client(Box::new(bio.clone()), &proxy_options()).unwrap();
    let err = c.handshake().unwrap_err();
    assert!(err.is(SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO) && c.read_shutdown == SHUTDOWN_ERROR);
    let mut reasons = Vec::new();
    append_ssl_reasons(&mut reasons, &err);
    assert_eq!(reasons, [4, 16, 0, 154]);
    bio.borrow_mut().input.input = vec![RECORD_HANDSHAKE];
    // ssl_open_handshake saves the raw alert. ssl_run_handshake adds a
    // second reason on each call, while SSL_peek replays just the first.
    assert!(c.handshake().unwrap_err().is(SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO));
    let Err(Error::Alert(alert)) = c.peek() else { panic!("peek did not restore the alert") };
    assert_eq!((alert.remote, alert.alert), (true, SSL_AD_HANDSHAKE_FAILURE));
    assert!(alert.err.is(Reason(SSL_AD_REASON_OFFSET as i32 + SSL_AD_HANDSHAKE_FAILURE as i32)));
    assert!(!alert.err.is(SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO), "not the original alert");
    assert!(c.handshake().unwrap_err().is(SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO));
    assert_eq!(bio.borrow().input.input.len(), 1, "retry after peek consumed input");
}

#[test]
fn test_record_alert_restores_read_error() {
    for credit in [0, 7, 14] {
        let data = vec![RECORD_APPLICATION_DATA, 3, 3, 0, 0, 0xff];
        let bio = Rc::new(RefCell::new(ParseTransport {
            out: BoundedBio { credit, err: Some(Error::new("closed pipe")), ..Default::default() },
            data: BoundedBio { out: data, ..Default::default() },
        }));
        let mut c = test_client_connection(&TestOptions::default(), Some(Box::new(bio.clone())), None);
        c.hs.as_mut().unwrap().wait = HsReadServerHello;
        let err = c.do_handshake().unwrap_err();
        assert!(err.is(SSL_R_UNEXPECTED_RECORD));
        assert_eq!((&c.read_err, c.write_shutdown), (&Some(err.clone()), SHUTDOWN_ERROR));
        assert_eq!(c.alert_dispatch, credit == 0, "credit={credit}");
        assert_eq!(c.do_handshake(), Err(err.clone()), "retry lost read error");
        assert_eq!(c.read_impl(), Err(err), "retry lost read error");
        assert_eq!(bio.borrow().data.out.len(), 1, "retry consumed more input");
        let alert = [RECORD_ALERT, 3, 1, 0, 2, ALERT_FATAL, SSL_AD_UNEXPECTED_MESSAGE];
        assert_eq!(bio.borrow().out.out, if credit != 0 { &alert[..] } else { &[] }, "credit={credit}");
    }
}

#[test]
fn test_quic_post_handshake_checks_state_before_saved_read_error() {
    let mut q = new_test_quic_client(&TestOptions::default(), &[], Rc::new(QuicTestCallbacks::default()));
    let saved = decode_error("earlier record");
    q.set_read_error(&saved);
    let err = ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED;
    assert_eq!(q.process_quic_post_handshake(), Err(err.into()), "post-handshake during handshake");
    q.hs.as_mut().unwrap().handshake_finalized = true;
    assert_eq!(q.process_quic_post_handshake(), Err(saved), "lost earlier read error");
    q.close();
}

// Go's callback also checks that the read error has not been saved yet when the alert is
// sent. The connection is borrowed here while the callback runs.
#[test]
fn test_quic_post_handshake_read_error_restored() {
    let callbacks = Rc::new(QuicTestCallbacks::default());
    let mut q = new_test_quic_client(&TestOptions::default(), &[], callbacks.clone());
    assert_eq!(q.init(), Ok(()));
    q.version = TLS13;
    q.hs = None;
    (q.read_level, q.write_level) = (EncryptionApplication, EncryptionApplication);
    let msg = handshake_message(MT_FINISHED, &[]);
    assert_eq!(q.provide_quic_data(EncryptionApplication, &msg), Ok(()));
    let err = q.process_quic_post_handshake().unwrap_err();
    expect_alert(&err, SSL_AD_UNEXPECTED_MESSAGE);
    assert_eq!(q.process_quic_post_handshake(), Err(err), "post-handshake retry lost the error");
    assert_eq!(q.read_shutdown, SHUTDOWN_ERROR);
    assert_eq!(*callbacks.alerts.borrow(), [SSL_AD_UNEXPECTED_MESSAGE], "sent a second alert");
}

// As in check_config_shedding in testdata/parse.cc, enter the last state
// directly so the test can observe the configuration on both sides of
// SSL_do_handshake and of the socket's subsequent ALPN policy decision.
#[test]
fn test_false_start() {
    for (enable, alpn, suite, expect) in [
        (true, true, 0xc02f, true),
        (true, true, 0xc030, true),
        (false, true, 0xc02f, false),
        (true, false, 0xc02f, false),
        (true, true, 0xc013, false),
        (true, true, 0x009c, false),
    ] {
        let name = format!("{suite:04x}/enable={enable}/alpn={alpn}");
        let bio = DuplexBio::shared(&[], 65536);
        let options = TestOptions { enable_false_start: enable, ..Default::default() };
        let mut c = test_client_connection(&options, Some(Box::new(bio.clone())), None);
        c.set_renegotiate_mode(RenegotiateExplicit);
        c.set_shed_handshake_config(true);
        let addr = hs_addr(&c);
        c.version = TLS12;
        let mut h = c.hs.take().unwrap();
        h.get_new_session(&mut c);
        h.new_cipher = get_cipher_by_value(suite);
        let cipher = h.new_cipher();
        h.new_session_mut().suite = Some(cipher);
        assert!(h.transcript.init_hash(cipher));
        if alpn {
            c.alpn = "h2".to_string();
        }
        assert!(h.transcript.update(&[MT_FINISHED, 0, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]));
        let expected = h.transcript.get_hash().unwrap();
        h.state = StateFinishFlight;
        assert!(h.new_session().original_handshake_hash.is_empty());
        c.hs = Some(h);
        assert!(c.in_init() && !c.in_false_start(), "{name}");
        let want = if expect { Ok(()) } else { Err(ErrWantRead.into()) };
        assert_eq!(c.handshake(), want, "{name}");
        assert_eq!((c.in_false_start(), c.can_write(), c.in_init()), (expect, expect, true), "{name}");
        assert_eq!(c.hs.as_ref().unwrap().new_session().original_handshake_hash, expected, "{name}");
        c.set_renegotiate_mode(RenegotiateNever);
        assert!(hs_addr(&c) == addr && c.config.is_some(), "{name}: lost unfinished handshake");
        bio.borrow_mut().input.input = CLOSE_NOTIFY_RECORD.to_vec();
        // SSL_ERROR_ZERO_RETURN, with an empty error queue.
        let zero_return = Err(Error::Alert(AlertError {
            alert: SSL_AD_CLOSE_NOTIFY,
            remote: true,
            err: Box::new(Error::UnexpectedEof),
        }));
        let failure = Error::from(SSL_R_SSL_HANDSHAKE_FAILURE);
        assert_eq!(c.handshake(), zero_return, "{name}");
        assert_eq!(c.peek(), Err(failure.clone()), "{name}");
        assert_eq!(c.read(&mut [0]), Err(failure.clone()), "{name}");
        if !expect {
            assert_eq!(c.write(&[0]), (0, Err(failure)), "{name}");
        }
        assert_eq!(c.handshake(), zero_return, "{name}");
        assert_eq!((c.in_false_start(), c.in_init()), (expect, true), "{name}");
        assert_eq!(c.read_shutdown, SHUTDOWN_CLOSE_NOTIFY, "{name}");
    }
}

#[test]
fn test_handshake_payload_close_notify() {
    // A fatal alert with the same description and a raw transport EOF both
    // take different paths from the peer's warning-level close_notify.
    let fatal = [RECORD_ALERT, 3, 3, 0, 2, ALERT_FATAL, SSL_AD_CLOSE_NOTIFY];
    let close_notify = Reason(SSL_AD_REASON_OFFSET as i32 + SSL_AD_CLOSE_NOTIFY as i32);
    for (wire, want) in [
        (&CLOSE_NOTIFY_RECORD[..], Error::from(SSL_R_SSL_HANDSHAKE_FAILURE)),
        (&fatal, close_notify.into()),
        (&[], Error::UnexpectedEof),
    ] {
        for write in [false, true] {
            let bio = ParseTransport {
                out: BoundedBio { credit: 65536, ..Default::default() },
                data: BoundedBio { out: wire.to_vec(), ..Default::default() },
            };
            let mut c = test_client_connection(&proxy_options(), Some(Box::new(bio)), None);
            let result = if write { c.write(b"q").1 } else { c.read(&mut [0]).map(|_| ()) };
            let err = result.unwrap_err();
            assert!(err.is(&want), "wire {wire:x?}, write={write}: {err:?}, want {want:?}");
            let handshake_failure = err.is(SSL_R_SSL_HANDSHAKE_FAILURE);
            assert_eq!(handshake_failure, want == SSL_R_SSL_HANDSHAKE_FAILURE, "wire {wire:x?}: {err:?}");
        }
    }
}

/// The identity of the connection's config, which Go compares by pointer.
fn config_addr(c: &Connection) -> Option<*const Config> {
    c.config.as_ref().map(Rc::as_ptr)
}

#[test]
fn test_handshake_config_shedding() {
    let ctx = Rc::new(new_context(false).unwrap());
    for version in [TLS12, TLS13] {
        for mode in [RenegotiateNever, RenegotiateExplicit] {
            for enable in [false, true] {
                let mut c = new_ssl(ctx.clone()).unwrap();
                let cfg = config_addr(&c);
                let config = c.handshake_config();
                assert!(!config.shed_handshake_config && config.use_new_alps_codepoint);
                assert_eq!(c.renegotiate_mode, RenegotiateNever, "wrong SSL_CONFIG defaults");
                c.set_connect_state();
                c.set_renegotiate_mode(mode);
                c.set_shed_handshake_config(!enable);
                c.set_shed_handshake_config(enable);
                c.version = version;
                c.hs.as_mut().unwrap().state = StateDone;
                assert_eq!(config_addr(&c), cfg, "configuration released during handshake");
                assert_eq!(c.handshake_config().shed_handshake_config, enable);
                assert_eq!(c.do_handshake(), Ok(()));
                assert!(c.hs.is_none());
                let want_config = !enable || version == TLS12 && mode == RenegotiateExplicit;
                let name = format!("version {version:#x} mode {mode:?} shedding {enable}");
                assert_eq!(c.config.is_some(), want_config, "{name}");
                c.set_renegotiate_mode(RenegotiateNever);
                assert_eq!(c.config.is_some(), !enable, "{name}: after disabling renegotiation");
                c.set_shed_handshake_config(true);
                assert_eq!(c.config.is_some(), !enable, "{name}: the setter changed the lifetime");
                c.set_renegotiate_mode(RenegotiateNever);
                assert!(c.config.is_none(), "{name}: retained after policy reevaluation");
            }
        }
    }

    let mut c = new_ssl(ctx).unwrap();
    let cfg = config_addr(&c);
    c.set_connect_state();
    c.set_renegotiate_mode(RenegotiateExplicit);
    c.set_shed_handshake_config(true);
    c.version = TLS12;
    let hs = c.hs.as_mut().unwrap();
    (hs.wait, hs.state) = (HsEarlyReturn, StateDone);
    assert_eq!(c.do_handshake(), Ok(()));
    c.set_renegotiate_mode(RenegotiateNever);
    assert!(
        c.hs.is_some() && config_addr(&c) == cfg,
        "False Start released configuration before the server Finished"
    );
    assert_eq!(c.do_handshake(), Ok(()));
    assert!(c.hs.is_none() && c.config.is_none(), "finishing after False Start");
}

// Go also passes a nil context, and changes the context's lists afterwards to check that
// SSL_new has copied them. Neither is possible here.
#[test]
fn test_context_defaults_and_new_connection() {
    for software in [false, true] {
        let mut ctx = new_context(software).unwrap();
        assert_eq!((ctx.min_version, ctx.max_version), (TLS12, TLS13));
        assert_eq!(ctx.session_timeout, DEFAULT_SESSION_TIMEOUT);
        assert!(!ctx.groups.is_empty() && !ctx.cipher_list.ciphers.is_empty());
        assert_eq!(ctx.tls13_cipher_list.ciphers.len(), 3, "wrong SSL_CTX defaults");
        assert_eq!((ctx.set_timeout(42), ctx.set_timeout(0)), (DEFAULT_SESSION_TIMEOUT, 42));
        assert_eq!(ctx.session_timeout, DEFAULT_SESSION_TIMEOUT);
        let unknown = Err(SSL_R_UNKNOWN_SSL_VERSION.into());
        assert_eq!((ctx.set_min_proto_version(0xffff), ctx.min_version), (unknown.clone(), TLS12));
        assert_eq!((ctx.set_max_proto_version(0xffff), ctx.max_version), (unknown, TLS13));
        assert_eq!(ctx.set_alpn_protos(b"\x02h2"), 0);
        assert!(ctx.set_requested_trust_anchors(&[1, 9]));
        assert_eq!(ctx.set_verify_algorithm_prefs(&[SIGN_MLDSA44]), Ok(()));
        assert!(ctx.add_cert_compression_alg(CertCompression { id: 2, ..Default::default() }));
        let ctx = Rc::new(ctx);
        let callbacks: Rc<dyn QUICMethod> = Rc::new(QuicTestCallbacks::default());
        let mut c = new_quic_client(ctx.clone(), callbacks.clone()).unwrap();
        assert!(c.hs.is_some() && c.config_mut().is_some(), "incomplete TLS state");
        assert!(c.read_aead.is_null() && c.write_aead.is_null(), "incomplete TLS state");
        assert!(Rc::ptr_eq(&c.quic(), &callbacks) && Rc::ptr_eq(c.ctx(), &ctx));
        assert_eq!(c.ctx().cert_compression[0].id, 2);
        let cfg = c.handshake_config();
        assert_eq!(cfg.groups, default_supported_group_ids());
        assert_eq!(cfg.alpn_client_proto_list, b"\x02h2");
        assert_eq!(cfg.requested_trust_anchors, Some(vec![1, 9]));
        assert_eq!(cfg.verify_sig_algs, [SIGN_MLDSA44]);
        assert_eq!(cfg.tls13_cipher_list.ciphers, ctx.tls13_cipher_list.ciphers);
        assert_eq!(cfg.tls13_cipher_list.in_group_flags, ctx.tls13_cipher_list.in_group_flags);
    }
}

#[test]
fn test_set_verify_algorithm_prefs() {
    let mut cfg = Config::default();
    let prefs = [SIGN_MLDSA65, SIGN_RSA_PKCS1_MD5_SHA1, SIGN_ECDSA_P256_SHA256];
    assert_eq!(cfg.set_verify_algorithm_prefs(&prefs), Ok(()));
    for (prefs, want) in [
        (&[SIGN_RSA_PKCS1_MD5_SHA1][..], SSL_R_INVALID_SIGNATURE_ALGORITHM),
        (&[0x1234], SSL_R_INVALID_SIGNATURE_ALGORITHM),
        (&[0x1234, 0x1234], SSL_R_DUPLICATE_SIGNATURE_ALGORITHM),
        (&[SIGN_MLDSA65, SIGN_ECDSA_P256_SHA256, SIGN_MLDSA65], SSL_R_DUPLICATE_SIGNATURE_ALGORITHM),
    ] {
        assert_eq!(cfg.set_verify_algorithm_prefs(prefs), Err(want.into()), "{prefs:x?}");
        let accepted = [SIGN_MLDSA65, SIGN_ECDSA_P256_SHA256];
        assert_eq!(cfg.verify_sig_algs, accepted, "overwrote accepted preferences");
    }
    assert_eq!(cfg.set_verify_algorithm_prefs(&[]), Ok(()));
    assert!(cfg.verify_sig_algs.is_empty(), "empty list should restore defaults");
}

#[test]
fn test_tls_new_rejects_missing_config() {
    let mut c = Connection { version: TLS13, ..Default::default() };
    assert!(tls_new(&mut c).is_err());
    assert!(c.hs.is_none() && c.version == TLS13, "published the state without a handshake config");
}

/// Sets a `NewSession` callback which keeps the last ticket in the result.
fn save_tickets(c: &mut Connection) -> Rc<RefCell<Option<Rc<Session>>>> {
    let ticket = Rc::new(RefCell::new(None));
    let saved = ticket.clone();
    c.new_session = Some(Box::new(move |session| *saved.borrow_mut() = Some(session)));
    ticket
}

#[test]
fn test_shared_context_options() {
    let mut ctx = new_context(false).unwrap();
    assert!(ctx.legacy_server_connect && !ctx.enable_false_start && !ctx.enable_early_data);
    ctx.enable_false_start = true;
    ctx.enable_early_data = true;
    ctx.now = Some(Rc::new(|| UNIX_EPOCH + Duration::from_secs(1010)));
    ctx.add_cert_compression_alg(CertCompression { id: CERT_COMPRESSION_BROTLI, ..Default::default() });
    let ctx = Rc::new(ctx);
    let mut c = new_ssl(ctx.clone()).unwrap();
    let mut q = new_quic_client(ctx.clone(), Rc::new(QuicTestCallbacks::default())).unwrap();
    assert!(c.legacy_server_connect && c.enable_false_start && c.enable_early_data);
    assert!(Rc::ptr_eq(c.ctx(), &ctx) && Rc::ptr_eq(q.ctx(), &ctx));
    assert_ne!(config_addr(&c), config_addr(&q), "expected two independent SSL_CONFIGs");
    c.enable_early_data = false;
    q.enable_false_start = false;
    assert!(ctx.enable_early_data && q.enable_early_data && ctx.enable_false_start && c.enable_false_start);
    assert!(c.set_tls_ext_host_name("first.example") && q.set_tls_ext_host_name("second.example"));
    let (tcp_ticket, quic_ticket) = (save_tickets(&mut c), save_tickets(&mut q));
    for s in [&mut c.0, &mut q.connection] {
        s.established = Some(Rc::new(Session { is_quic: s.is_quic(), ..test_psk() }));
        s.set_shed_handshake_config(true);
        s.set_connect_state();
        s.version = TLS13;
        s.hs.as_mut().unwrap().state = StateDone;
        assert_eq!(s.do_handshake(), Ok(()));
        assert!(s.hs.is_none() && s.config.is_none());
        assert!(Rc::ptr_eq(s.ctx(), &ctx), "dropped the shared SSL_CTX");
    }
    let names = (c.server_name(), q.server_name());
    assert_eq!(names, ("first.example", "second.example"), "releasing SSL_CONFIG discarded the SNI");
    assert!(c.set_tls_ext_host_name("third.example") && q.server_name() == "second.example");
    let ticket = message_for_test(MT_NEW_SESSION_TICKET, &ticket_for_test(90, &[12, 34, 56], &[]));
    let is_quic = |ticket: &RefCell<Option<Rc<Session>>>| ticket.borrow().as_ref().map(|s| s.is_quic);
    assert_eq!(c.process_new_session_ticket(&ticket), Ok(()));
    assert_eq!((is_quic(&tcp_ticket), is_quic(&quic_ticket)), (Some(false), None), "wrong callback");
    c.abort();
    assert!(c.ctx.is_none() && c.new_session.is_none() && Rc::ptr_eq(q.ctx(), &ctx));
    assert_eq!(q.process_new_session_ticket(&ticket), Ok(()), "closing TCP affected QUIC tickets");
    assert_eq!((is_quic(&tcp_ticket), is_quic(&quic_ticket)), (Some(false), Some(true)));
    q.close();
    assert!(q.ctx.is_none() && q.new_session.is_none(), "QUIC connection retained SSL_CTX after close");
}
