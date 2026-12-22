// Rust translation of internal/boringssl/ssl/extensions_test.go (naiveproxy-go e610e492).
//
// Go's cbsForTest is `CBS::new`, and joined is `[..].concat()`.

use std::cell::Cell;
use std::rc::Rc;
use std::time::SystemTime;

use super::ssl_lib_test::{test_client_connection, TestOptions};
use super::ssl_privkey_test::{ed25519_spki, leaf_with_spki};
use super::ssl_session_test::{early_config, test_psk, QuicTestCallbacks};
use super::tls_record_test::{expect_alert, message_for_test};
use super::*;
use crate::internal::boringssl::crypto::base64;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::digest::{self, NID};
use crate::internal::boringssl::crypto::fipsmodule::sha;

pub(super) fn u16_bytes(v: u16) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub(super) fn prefixed16(parts: &[&[u8]]) -> Vec<u8> {
    let in_ = parts.concat();
    [u16_bytes(in_.len() as u16), in_].concat()
}

pub(super) fn prefixed24(parts: &[&[u8]]) -> Vec<u8> {
    let in_ = parts.concat();
    [&(in_.len() as u32).to_be_bytes()[1..], &in_].concat()
}

pub(super) fn ext_for_test(typ: u16, body: &[&[u8]]) -> Vec<u8> {
    [u16_bytes(typ), prefixed16(body)].concat()
}

pub(super) fn alpn_for_test(proto: &str) -> Vec<u8> {
    ext_for_test(EXT_ALPN, &[&prefixed16(&[&[proto.len() as u8], proto.as_bytes()])])
}

pub(super) fn handshake_message(typ: u8, body: &[&[u8]]) -> Vec<u8> {
    [vec![typ], prefixed24(body)].concat()
}

/// Go returns the handshake, which points to its connection. It is taken out of the
/// connection here, as for the handshake methods.
pub(super) fn ext_handshake(version: u16) -> (Conn, Box<Handshake>) {
    let options = TestOptions {
        legacy_server_connect: true,
        config: Config {
            enable_sct: true,
            enable_ocsp: true,
            enable_ech_grease: true,
            use_new_alps_codepoint: true,
            requested_trust_anchors: Some(vec![1, 9]),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut c = test_client_connection(&options, None, None);
    let config = c.config_mut().unwrap();
    assert_eq!(config.set_alpn_protos(b"\x02h2\x08http/1.1"), 0);
    assert!(config.add_application_settings("h2", &[1, 2]));
    c.version = version;
    let mut h = c.hs.take().unwrap();
    (h.min_version, h.max_version) = (TLS12, TLS13);
    h.get_new_session(&mut c);
    h.new_cipher = get_cipher_by_value(if version == TLS13 { 0x1301 } else { 0xc02f });
    for ext in [
        EXT_SERVER_NAME,
        EXT_STATUS_REQUEST,
        EXT_SUPPORTED_GROUPS,
        EXT_EC_POINT_FORMATS,
        EXT_ALPN,
        EXT_SCT,
        EXT_ALPS,
        EXT_EXTENDED_MASTER_SECRET,
        EXT_CERT_COMPRESSION,
        EXT_SESSION_TICKET,
        EXT_TRUST_ANCHORS,
        EXT_ECH,
        EXT_RENEGOTIATE,
    ] {
        h.extensions_sent |= 1 << extension_find(ext).unwrap();
    }
    (c, h)
}

/// The DER of naiveproxy-go's internal/net/cert/testdata/proxy.pem.
pub(super) fn test_certificate() -> Vec<u8> {
    let pem = include_str!("testdata/proxy.pem");
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).collect();
    let (mut der, mut n) = (vec![0; body.len()], 0);
    assert!(base64::decode_base64(&mut der, &mut n, body.as_bytes()), "invalid certificate fixture");
    der.truncate(n);
    der
}

fn parse_exts(c: &mut Conn, h: &mut Handshake, data: &[u8]) -> Result<(), Error> {
    h.parse_server_hello_extensions(c, CBS::new(data))
}

#[test]
fn test_server_hello_extensions() {
    let alpn = alpn_for_test("h2");
    let alps = ext_for_test(EXT_ALPS, &[&[3, 4]]);
    let status = ext_for_test(EXT_STATUS_REQUEST, &[]);
    let sct = ext_for_test(EXT_SCT, &[&prefixed16(&[&prefixed16(&[&[0x88]])])]);
    let anchors = ext_for_test(EXT_TRUST_ANCHORS, &[&prefixed16(&[&[1, 42]])]);
    let two_protocols = ext_for_test(EXT_ALPN, &[&prefixed16(&[b"\x02h2\x02h3"])]);
    let http11 = alpn_for_test("http/1.1");
    #[rustfmt::skip]
    let cases = [
        ("truncated", TLS13, vec![0, 0, 0], SSL_AD_DECODE_ERROR),
        ("duplicate", TLS13, [&alpn[..], &alpn].concat(), SSL_AD_DECODE_ERROR),
        ("unknown", TLS13, ext_for_test(0x7a7a, &[]), SSL_AD_UNSUPPORTED_EXTENSION),
        ("unsolicited", TLS13, ext_for_test(EXT_ALPS_OLD, &[]), SSL_AD_UNSUPPORTED_EXTENSION),
        ("bad-sni", TLS13, ext_for_test(EXT_SERVER_NAME, &[&[0]]), SSL_AD_DECODE_ERROR),
        ("empty-alpn", TLS13, alpn_for_test(""), SSL_AD_DECODE_ERROR),
        ("unadvertised-protocol", TLS13, alpn_for_test("h3"), SSL_AD_ILLEGAL_PARAMETER),
        ("more-than-one-protocol", TLS13, two_protocols, SSL_AD_DECODE_ERROR),
        ("alps-without-alpn", TLS13, alps.clone(), SSL_AD_ILLEGAL_PARAMETER),
        ("alps-unconfigured-protocol", TLS13, [&alps[..], &http11].concat(), SSL_AD_ILLEGAL_PARAMETER),
        ("alps-in-tls12", TLS12, [&alpn[..], &alps].concat(), SSL_AD_UNSUPPORTED_EXTENSION),
        ("status-in-tls13", TLS13, status.clone(), SSL_AD_DECODE_ERROR),
        ("sct-in-tls13", TLS13, sct.clone(), SSL_AD_DECODE_ERROR),
        ("empty-sct-list", TLS12, ext_for_test(EXT_SCT, &[&[0, 0]]), SSL_AD_DECODE_ERROR),
        ("invalid-sct-list", TLS12, ext_for_test(EXT_SCT, &[&prefixed16(&[&[0, 1]])]), SSL_AD_DECODE_ERROR),
        ("empty-sct", TLS12, ext_for_test(EXT_SCT, &[&prefixed16(&[&[0, 0]])]), SSL_AD_DECODE_ERROR),
        ("anchors-in-tls12", TLS12, anchors.clone(), SSL_AD_UNSUPPORTED_EXTENSION),
        ("empty-anchors", TLS13, ext_for_test(EXT_TRUST_ANCHORS, &[&[0, 0]]), SSL_AD_DECODE_ERROR),
        ("empty-anchor-id", TLS13, ext_for_test(EXT_TRUST_ANCHORS, &[&[0, 1, 0]]), SSL_AD_DECODE_ERROR),
        ("nonempty-ems", TLS12, ext_for_test(EXT_EXTENDED_MASTER_SECRET, &[&[0]]), SSL_AD_DECODE_ERROR),
        ("ems-in-tls13", TLS13, ext_for_test(EXT_EXTENDED_MASTER_SECRET, &[]), SSL_AD_DECODE_ERROR),
        ("bad-ticket", TLS12, ext_for_test(EXT_SESSION_TICKET, &[&[1]]), SSL_AD_DECODE_ERROR),
        ("reserved-ticket", TLS13, ext_for_test(EXT_SESSION_TICKET, &[]), SSL_AD_DECODE_ERROR),
        ("no-uncompressed-point", TLS12, ext_for_test(EXT_EC_POINT_FORMATS, &[&[1, 1]]), SSL_AD_ILLEGAL_PARAMETER),
        ("bad-format-vector", TLS12, ext_for_test(EXT_EC_POINT_FORMATS, &[&[2, 0]]), SSL_AD_DECODE_ERROR),
        ("unexpected-compression", TLS13, ext_for_test(EXT_CERT_COMPRESSION, &[]), SSL_AD_DECODE_ERROR),
        ("unexpected-renegotiation", TLS13, ext_for_test(EXT_RENEGOTIATE, &[&[0]]), SSL_AD_ILLEGAL_PARAMETER),
        ("insecure-renegotiation", TLS12, ext_for_test(EXT_RENEGOTIATE, &[&[1, 0]]), SSL_AD_HANDSHAKE_FAILURE),
        ("malformed-renegotiation", TLS12, ext_for_test(EXT_RENEGOTIATE, &[&[1]]), SSL_AD_ILLEGAL_PARAMETER),
        ("ech-retry-in-tls12", TLS12, ext_for_test(EXT_ECH, &[&[0, 0]]), SSL_AD_UNSUPPORTED_EXTENSION),
        ("bad-ech-retry", TLS13, ext_for_test(EXT_ECH, &[&[0, 0]]), SSL_AD_DECODE_ERROR),
    ];
    for (name, version, data, alert) in cases {
        println!("{name}");
        let (mut c, mut h) = ext_handshake(version);
        expect_alert(&parse_exts(&mut c, &mut h, &data).unwrap_err(), alert);
    }
    let (mut c, mut h) = ext_handshake(TLS13);
    parse_exts(&mut c, &mut h, &[alps, anchors, alpn].concat()).unwrap();
    assert_eq!(c.alpn, "h2");
    let session = h.new_session();
    assert!(session.has_application_settings);
    assert_eq!(session.local_application_settings, [1, 2]);
    assert_eq!(session.peer_application_settings, [3, 4]);
    assert_eq!(h.peer_available_trust_anchors, [1, 42]);

    let (mut c, mut h) = ext_handshake(TLS12);
    let ems = ext_for_test(EXT_EXTENDED_MASTER_SECRET, &[]);
    let ticket = ext_for_test(EXT_SESSION_TICKET, &[]);
    let renegotiate = ext_for_test(EXT_RENEGOTIATE, &[&[0]]);
    parse_exts(&mut c, &mut h, &[&ems[..], &ticket, &status, &sct, &renegotiate].concat()).unwrap();
    assert!(h.ticket_expected && h.extended_master_secret && h.certificate_status_expected);
    assert!(c.secure_renegotiation);
    assert_eq!(h.new_session().scts, sct[4..]);

    let (mut c, mut h) = ext_handshake(TLS12);
    c.legacy_server_connect = false;
    expect_alert(&parse_exts(&mut c, &mut h, &[]).unwrap_err(), SSL_AD_HANDSHAKE_FAILURE);
}

/// An ECHConfig with a one-byte public key and one cipher suite.
fn ech_config_for_test(name: &str, exts: &[u8]) -> Vec<u8> {
    let (key, suites) = (prefixed16(&[&[0]]), prefixed16(&[&[0, 1, 0, 1]]));
    let name_len = [0, name.len() as u8];
    ext_for_test(EXT_ECH, &[&[3, 0, 32], &key, &suites, &name_len, name.as_bytes(), &prefixed16(&[exts])])
}

// Go also clears the input to check that the config does not point into it.
#[test]
fn test_ech_retry_config_list() {
    let longest = "a".repeat(63) + ".test";
    for name in ["localhost", "proxy.example", "a-1.Example", "a.0xq", &longest] {
        assert!(is_valid_ech_public_name(name.as_bytes()), "rejected {name:?}");
    }
    let too_long = "a".repeat(64) + ".test";
    #[rustfmt::skip]
    let invalid = [
        "", "localhost.", ".example", "bad..name", "-x.example", "x-.example", "1.0x", "1.0xff", "1.234", "x_1.a",
        &too_long,
    ];
    for name in invalid {
        assert!(!is_valid_ech_public_name(name.as_bytes()), "accepted {name:?}");
    }
    let config = ech_config_for_test;
    let good = config("proxy.example", &ext_for_test(1, &[]));
    for (raw, all_mandatory, want_supported) in [
        (good.clone(), false, true),
        (good.clone(), true, false),
        (config("proxy.example", &[]), true, true),
        (config("proxy.example", &ext_for_test(0x8001, &[])), false, false),
        (config("1.2.3.4", &[]), false, false),
        (ext_for_test(0xee1, &[]), false, false),
    ] {
        let input = [&raw[..], &good].concat();
        let mut cbs = CBS::new(&input);
        let mut out = EchConfig::default();
        let mut supported = !want_supported;
        parse_ech_config(&mut cbs, &mut out, &mut supported, all_mandatory).unwrap();
        assert_eq!((supported, cbs.data()), (want_supported, &good[..]), "ECHConfig {raw:x?}");
        if supported {
            assert_eq!((&out.raw, out.public_name.as_str()), (&raw, "proxy.example"));
            assert_eq!((&out.public_key[..], &out.cipher_suites[..]), (&[0][..], &[0, 1, 0, 1][..]));
            assert_eq!((out.kem_id, out.config_id, out.maximum_name_length), (32, 3, 0));
        }
    }
    for list in [
        prefixed16(&[&good]),
        prefixed16(&[&ext_for_test(0xee1, &[])]),
        prefixed16(&[&config("1.2.3.4", &[]), &good]),
    ] {
        assert_eq!(is_valid_ech_config_list(CBS::new(&list)), Ok(true), "rejected config {list:x?}");
    }
    for list in [
        vec![],
        prefixed16(&[]),
        prefixed16(&[&good[..good.len() - 1]]),
        prefixed16(&[&config("proxy.example", &[1])]),
        prefixed16(&[&ext_for_test(EXT_ECH, &[])]),
        prefixed16(&[&config("", &[])]),
    ] {
        assert_ne!(is_valid_ech_config_list(CBS::new(&list)), Ok(true), "accepted config {list:x?}");
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[test]
fn test_ech_client_hello() {
    let (private_name, public_name) = ("private.example", "cover.example");
    let options =
        TestOptions { server_name: private_name.to_string(), now: early_config().now, ..Default::default() };
    let mut c = test_client_connection(&options, None, None);
    let mut session = test_psk();
    session.is_quic = false;
    session.ticket = b"private resumption ticket".to_vec();
    let ticket = session.ticket.clone();
    c.set_session(Some(Rc::new(session)));

    // Skip a newer, unsupported version before the usable X25519 config.
    let mut key = [0; 32];
    key[0] = 9;
    let config = ext_for_test(
        EXT_ECH,
        &[
            &[3, 0, 32],
            &prefixed16(&[&key]),
            &prefixed16(&[&[0, 1, 0, 1]]),
            &[64, public_name.len() as u8],
            public_name.as_bytes(),
            &prefixed16(&[]),
        ],
    );
    let list = prefixed16(&[&ext_for_test(0xee1, &[]), &config]);
    let cfg = c.config_mut().unwrap();
    cfg.reject_unusable_ech_config = true;
    cfg.enable_ech_grease = true;
    assert!(cfg.set_ech_config_list(&list), "invalid ECHConfigList");
    let mut h = c.hs.take().unwrap();
    assert_eq!(h.do_start_connect(&mut c), Ok(HsFlush));
    let inner = h.inner_transcript.buffer.as_ref().unwrap();
    let outer = h.transcript.buffer.as_ref().unwrap();
    assert!(
        contains(outer, public_name.as_bytes()) && !contains(inner, public_name.as_bytes()),
        "public name must only appear in ClientHelloOuter"
    );
    for secret in [private_name.as_bytes(), &ticket, &h.inner_client_random] {
        assert!(
            contains(inner, secret) && !contains(outer, secret),
            "private value must only appear in ClientHelloInner"
        );
    }
}

#[test]
fn test_strict_ech_unusable_config() {
    for version in [TLS12, TLS13] {
        let options = TestOptions { server_name: "private.example".to_string(), ..Default::default() };
        let mut c = test_client_connection(&options, None, None);
        let cfg = c.config_mut().unwrap();
        cfg.enable_ech_grease = true;
        cfg.reject_unusable_ech_config = true;
        cfg.set_max_proto_version(version).unwrap();
        assert!(
            cfg.set_ech_config_list(&prefixed16(&[&ext_for_test(0xee1, &[])])),
            "unsupported ECH version must still parse"
        );
        let mut h = c.hs.take().unwrap();
        let err = h.do_start_connect(&mut c).unwrap_err();
        assert!(err.is(SSL_R_UNUSABLE_ECH_CONFIG_LIST), "version {version:x}: {err:?}");
        assert!(c.pending_flight.is_empty(), "version {version:x}");
    }
}

#[test]
fn test_certificate_decode_reasons() {
    let mismatch = Some(SSL_R_CERT_LENGTH_MISMATCH);
    let cannot_parse = Some(SSL_R_CANNOT_PARSE_LEAF_CERT);
    let bad_key = leaf_with_spki(&ed25519_spki(31, 0, &[]));
    for (name, leaf, tls12, tls13) in [
        ("length", vec![], mismatch, mismatch),
        ("certificate", vec![0x30, 0], cannot_parse, cannot_parse),
        ("subjectPublicKeyInfo", bad_key, None, Some(SSL_R_DECODE_ERROR)),
    ] {
        println!("{name}");
        let certs = prefixed24(&[&prefixed24(&[&leaf])]);
        let (_, mut h) = ext_handshake(TLS12);
        let err12 = h.parse_cert_chain(&mut 0, &mut CBS::new(&certs)).unwrap_err();
        let entry = prefixed24(&[&prefixed24(&[&leaf]), &prefixed16(&[])]);
        let msg = message_for_test(MT_CERTIFICATE, &[&[0], &entry[..]].concat());
        let (mut c, mut h) = ext_handshake(TLS13);
        let err13 = h.process_certificate(&mut c, &msg).unwrap_err();
        expect_alert(&err12, SSL_AD_DECODE_ERROR);
        expect_alert(&err13, SSL_AD_DECODE_ERROR);
        assert_eq!((err12.as_reason(), err13.as_reason()), (tls12, tls13), "first SSL reason");
        assert!(!err12.is(SSL_R_DECODE_ERROR), "trailing decode error TLS 1.2 {err12:?}");
        assert_eq!(err13.is(SSL_R_DECODE_ERROR), !leaf.is_empty(), "trailing decode error {err13:?}");
    }
}

#[test]
fn test_tls13_certificate_extensions() {
    let leaf = test_certificate();
    let ocsp = ext_for_test(EXT_STATUS_REQUEST, &[&[1], &prefixed24(&[&[42, 34]])]);
    let sct = ext_for_test(EXT_SCT, &[&prefixed16(&[&prefixed16(&[&[1, 2, 3]])])]);
    let anchor = ext_for_test(EXT_TRUST_ANCHORS, &[]);
    let entry = |exts: &[&[u8]]| [prefixed24(&[&leaf]), prefixed16(exts)].concat();
    let cert = |entries: &[&[u8]]| message_for_test(MT_CERTIFICATE, &[vec![0], prefixed24(entries)].concat());
    let with_ext = |typ: u16, body: &[u8]| cert(&[&entry(&[&ext_for_test(typ, &[body])])]);

    let (mut c, mut h) = ext_handshake(TLS13);
    h.process_certificate(&mut c, &cert(&[&entry(&[&ocsp, &sct, &anchor]), &entry(&[&ocsp, &sct])])).unwrap();
    let session = h.new_session();
    assert_eq!((session.certs.len(), &session.certs[0]), (2, &leaf));
    assert_eq!((&session.ocsp[..], &session.scts[..]), (&[42, 34][..], &sct[4..]));
    c.hs = Some(h);
    assert!(c.peer_matched_trust_anchor(), "lost certificate extension data");
    c.hs = None;
    assert!(!c.peer_matched_trust_anchor(), "stale trust anchor match after the handshake");

    let bad_context = message_for_test(MT_CERTIFICATE, &[1, 0, 0, 0, 0]);
    #[rustfmt::skip]
    let cases = [
        ("empty-chain", cert(&[]), SSL_AD_CERTIFICATE_REQUIRED),
        ("bad-context", bad_context, SSL_AD_DECODE_ERROR),
        ("empty-cert", cert(&[&[0, 0, 0, 0, 0]]), SSL_AD_DECODE_ERROR),
        ("invalid-der", cert(&[&[0, 0, 1, 33, 0, 0]]), SSL_AD_DECODE_ERROR),
        ("unknown", with_ext(0x9999, &[]), SSL_AD_UNSUPPORTED_EXTENSION),
        ("duplicate", cert(&[&entry(&[&ocsp, &ocsp])]), SSL_AD_ILLEGAL_PARAMETER),
        ("wrong-status", with_ext(EXT_STATUS_REQUEST, &[2, 0, 0, 1, 2]), SSL_AD_DECODE_ERROR),
        ("empty-status", with_ext(EXT_STATUS_REQUEST, &[1, 0, 0, 0]), SSL_AD_DECODE_ERROR),
        ("empty-sct", with_ext(EXT_SCT, &[0, 0]), SSL_AD_DECODE_ERROR),
        ("intermediate-anchor", cert(&[&entry(&[]), &entry(&[&anchor])]), SSL_AD_UNSUPPORTED_EXTENSION),
        ("anchor-with-value", with_ext(EXT_TRUST_ANCHORS, &[1]), SSL_AD_DECODE_ERROR),
    ];
    for (name, msg, alert) in cases {
        println!("{name}");
        let (mut c, mut h) = ext_handshake(TLS13);
        expect_alert(&h.process_certificate(&mut c, &msg).unwrap_err(), alert);
    }
    for ext in [&ocsp, &sct, &anchor] {
        let (mut c, mut h) = ext_handshake(TLS13);
        let config = c.config_mut().unwrap();
        (config.enable_ocsp, config.enable_sct, config.requested_trust_anchors) = (false, false, None);
        let err = h.process_certificate(&mut c, &cert(&[&entry(&[ext])])).unwrap_err();
        expect_alert(&err, SSL_AD_UNSUPPORTED_EXTENSION);
    }
}

fn ctx_mut(c: &mut Conn) -> &mut Context {
    Rc::get_mut(c.ctx.as_mut().unwrap()).unwrap()
}

#[test]
fn test_compressed_certificate_limits() {
    let (mut c, mut h) = ext_handshake(TLS13);
    let calls = Rc::new(Cell::new(0));
    let counter = calls.clone();
    let decompress = move |_: usize, in_: &[u8]| {
        counter.set(counter.get() + 1);
        (in_ == [1]).then(|| vec![0; 4])
    };
    ctx_mut(&mut c).cert_compression =
        vec![CertCompression { id: CERT_COMPRESSION_BROTLI, decompress: Some(Rc::new(decompress)) }];
    let compressed = |id: u16, n: usize, data: u8| {
        let len = (n as u32).to_be_bytes();
        let body = [&id.to_be_bytes()[..], &len[1..], &prefixed24(&[&[data]])].concat();
        message_for_test(MT_COMPRESSED_CERTIFICATE, &body)
    };
    let mut check = |msg: Message, alert: u8| {
        expect_alert(&h.process_certificate(&mut c, &msg).unwrap_err(), alert);
    };
    check(message_for_test(MT_COMPRESSED_CERTIFICATE, &[1, 2, 3]), SSL_AD_DECODE_ERROR);
    check(compressed(2, MAX_CERT_LIST + 1, 1), SSL_AD_ILLEGAL_PARAMETER);
    check(compressed(99, 4, 1), SSL_AD_ILLEGAL_PARAMETER);
    assert_eq!(calls.get(), 0, "tried to decompress malformed or oversized certificate");
    check(compressed(2, MAX_CERT_LIST, 1), SSL_AD_DECODE_ERROR);
    check(compressed(2, 4, 2), SSL_AD_DECODE_ERROR);
    check(compressed(2, 4, 1), SSL_AD_CERTIFICATE_REQUIRED);
    assert_eq!(calls.get(), 3);
}

// Go also cancels the context that it passes to the verifier. There is no context here: the
// verifier's own error is all that this function sees either way.
#[test]
fn test_verify_peer_and_reverify() {
    let (mut c, mut h) = ext_handshake(TLS13);
    expect_alert(&h.verify_peer_cert(&mut c).unwrap_err(), SSL_AD_CERTIFICATE_UNKNOWN);
    h.new_session_mut().certs = Rc::new(vec![vec![42]]);
    expect_alert(&h.verify_peer_cert(&mut c).unwrap_err(), SSL_AD_CERTIFICATE_UNKNOWN);
    h.new_session_mut().ocsp = vec![11];
    h.new_session_mut().scts = vec![12];
    ctx_mut(&mut c).now = Some(Rc::new(|| -> SystemTime {
        panic!("certificate verification must not sample the TLS session clock")
    }));
    let rejected = Error::new("certificate expired");
    let calls = Rc::new(Cell::new(0));
    let (counter, err) = (calls.clone(), rejected.clone());
    c.config_mut().unwrap().verify_peer = Some(Rc::new(move |chain, ocsp, sct, name| {
        counter.set(counter.get() + 1);
        assert_eq!((chain, ocsp, sct, name), (&[vec![42]][..], &[11][..], &[12][..], None));
        Err(err.clone())
    }));
    for err in [h.verify_peer_cert(&mut c), h.reverify_peer_cert(&mut c, true)] {
        let err = err.unwrap_err();
        expect_alert(&err, SSL_AD_CERTIFICATE_UNKNOWN);
        assert!(err.is(&rejected) && err.is(SSL_R_CERTIFICATE_VERIFY_FAILED), "lost certificate error");
    }
    let err = h.reverify_peer_cert(&mut c, false).unwrap_err();
    assert!(err.is(&rejected) && err.is(SSL_R_CERTIFICATE_VERIFY_FAILED), "{err:?}");
    assert_eq!(err.as_alert(), None, "should not send early alert");
    assert_eq!(calls.get(), 3);
}

#[test]
fn test_extension_response_for_missing_ems() {
    let (mut c, mut h) = ext_handshake(TLS12);
    c.established = Some(Rc::new(Session { extended_master_secret: true, ..Default::default() }));
    expect_alert(&parse_exts(&mut c, &mut h, &[]).unwrap_err(), SSL_AD_ILLEGAL_PARAMETER);
    let (mut c, mut h) = ext_handshake(TLS12);
    c.established = Some(Rc::new(Session::default()));
    let ems = ext_for_test(EXT_EXTENDED_MASTER_SECRET, &[]);
    expect_alert(&parse_exts(&mut c, &mut h, &ems).unwrap_err(), SSL_AD_ILLEGAL_PARAMETER);
}

#[test]
fn test_application_protocol_registrations() {
    for invalid in [&[][..], &[0], &[2, b'h'], &[2, b'h', b'2', 0], &[255, 1]] {
        assert!(!is_valid_alpn_list(invalid), "invalid ALPN accepted {invalid:x?}");
    }
    let mut config = Config { use_new_alps_codepoint: true, ..Default::default() };
    assert_eq!(config.set_alpn_protos(b"\x02h2\x08http/1.1"), 0);
    assert_ne!(config.set_alpn_protos(&[1]), 0);
    assert!(config.add_application_settings("other", &[]));
    assert!(config.add_application_settings("h2", &[42]));
    assert!(config.add_application_settings("h2", &[]));
    let mut c = test_client_connection(&TestOptions { config, ..Default::default() }, None, None);
    let mut h = c.hs.take().unwrap();
    assert_eq!(h.get_local_application_settings(&c, "h2"), Some(&[42][..]), "expected the first match");

    h.max_version = TLS13;
    let mut out = CBB::default();
    assert!(out.init(32));
    assert!(h.ext_alpn_add_client_hello(&c, &mut out, None, ClientHelloUnencrypted));
    assert!(h.ext_alps_add_client_hello(&c, &mut out, None, ClientHelloUnencrypted));
    assert!(h.ext_alps_add_client_hello_old(&c, &mut out, None, ClientHelloUnencrypted));
    let want = [
        ext_for_test(EXT_ALPN, &[&prefixed16(&[b"\x02h2\x08http/1.1"])]),
        ext_for_test(EXT_ALPS, &[&prefixed16(&[b"\x05other\x02h2\x02h2"])]),
    ]
    .concat();
    assert_eq!(*out.data(), want, "ALPN and ALPS registrations not independent");
    assert!(!h.is_alpn_protocol_allowed(&c, b"other") && h.is_alpn_protocol_allowed(&c, b"http/1.1"));
}

#[test]
fn test_transcript_retry_and_psk() {
    let sha256 = |data: &[u8]| digest_for_test(NID::SHA256, data);
    let mut tr = Transcript::default();
    tr.init();
    let no_digest = CipherSuite { prf: 0, ..*get_cipher_by_value(0x1301).unwrap() };
    assert!(
        tr.digest() == NID::UNDEF && !tr.init_hash(&no_digest),
        "uninitialized handshake digest"
    );
    let first = handshake_message(MT_CLIENT_HELLO, &[&[1; 249]]);
    let session = test_psk();
    let hash256 = sha256(&first);
    assert_eq!(hash256, sha::sha256(&first));
    assert!(tr.update(&first) && tr.init_hash(session.suite()));
    assert_eq!(tr.get_hash().unwrap(), hash256, "ClientHello digest for early data");

    // A new suite may select a different hash before the buffer is freed.
    let hash384 = digest_for_test(NID::SHA384, &first);
    assert!(tr.init_hash(get_cipher_by_value(0x1302).unwrap()));
    assert_eq!((tr.digest_len(), tr.get_hash().unwrap()), (48, hash384.clone()));
    let mut ctx = digest::Context::default();
    let mut out = [0; digest::MAX_MD_SIZE];
    assert!(tr.copy_to_hash_context(&mut ctx, NID::SHA256) && ctx.final_ex(&mut out, None));
    assert_eq!(out[..32], hash256);
    assert_eq!(tr.get_hash().unwrap(), hash384, "PSK with a different hash changed the rolling digest");

    assert!(tr.init_hash(get_cipher_by_value(0x1303).unwrap()) && tr.update_for_hello_retry_request());
    let synthetic = handshake_message(MT_MESSAGE_HASH, &[&hash256]);
    let retry = handshake_message(MT_SERVER_HELLO, &[&[2]]);
    let mut expected = [synthetic, retry.clone()].concat();
    assert!(tr.update(&retry));
    assert_eq!(tr.buffer.as_ref(), Some(&expected), "wrong message_hash transcript");
    assert_eq!(tr.get_hash().unwrap(), sha256(&expected), "wrong message_hash transcript");
    tr.free_buffer();
    assert!(!tr.copy_to_hash_context(&mut ctx, NID::SHA384), "recomputed SHA-384 without a buffer");
    let second = [3; 287];
    let binder = tr.psk_binder(&session, &second, 35).unwrap();
    assert_eq!(binder.len(), hash256.len());
    assert_eq!(tr.get_hash().unwrap(), sha256(&expected), "computing the binder mutated the transcript");
    let hello = handshake_message(MT_CLIENT_HELLO, &[&second]);
    expected.extend_from_slice(&hello);
    assert!(tr.update(&hello));
    assert_eq!(tr.get_hash().unwrap(), sha256(&expected), "rolling digest after the second ClientHello");
    assert_eq!(tr.buffer, None);
    tr.init();
    assert_eq!((&tr.buffer, tr.digest()), (&Some(Vec::new()), NID::UNDEF), "init retained transcript state");
}

#[test]
fn test_multiple_psk_binders() {
    let mut c = test_client_connection(&early_config(), None, None);
    let mut h = c.hs.take().unwrap();
    h.max_version = TLS13;
    let first = Rc::new(test_psk());
    let second = Rc::new(Session {
        suite: get_cipher_by_value(0x1302),
        ticket: vec![5, 6, 7],
        secret: vec![1; 48].into(),
        ..test_psk()
    });
    h.pre_shared_keys = vec![first, second];
    let (mut out, mut exts) = (CBB::default(), CBB::default());
    assert!(out.init(32) && out.add_u16(TLS12) && out.add_u16_length_prefixed(&mut exts));
    let mut psk_len = 0;
    h.add_pre_shared_key(&c, &mut out, &mut exts, &mut psk_len, ClientHelloUnencrypted).unwrap();
    let hello = out.data().to_vec();
    let mut body = CBS::new(&hello);
    let (mut ext, mut psk) = (CBS::default(), CBS::default());
    let (mut identities, mut binders) = (CBS::default(), CBS::default());
    let mut typ = 0;
    assert!(body.skip(2) && body.get_u16_length_prefixed(&mut ext) && body.len() == 0);
    assert_eq!(psk_len, ext.len());
    assert!(ext.get_u16(&mut typ) && typ == EXT_PRE_SHARED_KEY);
    assert!(ext.get_u16_length_prefixed(&mut psk) && ext.len() == 0);
    assert!(psk.get_u16_length_prefixed(&mut identities) && psk.get_u16_length_prefixed(&mut binders));
    assert_eq!(psk.len(), 0, "invalid PSK encoding");
    let n = binders.len() + 2;
    for (i, session) in h.pre_shared_keys.iter().enumerate() {
        let (mut ticket, mut binder) = (CBS::default(), CBS::default());
        let mut age = 0;
        assert!(identities.get_u16_length_prefixed(&mut ticket) && ticket.data() == session.ticket);
        assert!(identities.get_u32(&mut age) && age == 100123);
        assert!(binders.get_u8_length_prefixed(&mut binder));
        assert_eq!(binder.len(), digest::size(session.digest()), "PSK {i}: malformed ticket or binder");
        assert_eq!(h.transcript.psk_binder(session, &hello, n).unwrap(), binder.data(), "PSK {i}");
        let identity = u16_bytes(i as u16);
        let mut identity = CBS::new(&identity);
        let got = h.parse_server_pre_shared_key(&mut 0, &mut identity).unwrap();
        assert_eq!(identity.len(), 0, "PSK {i}: identity was not consumed");
        assert!(Rc::ptr_eq(&got, session), "PSK {i}: bad identity selection");
    }
    assert_eq!((binders.len(), identities.len()), (0, 0), "extra binder or identity");
    for (identity, alert) in [(&[0, 2][..], SSL_AD_UNKNOWN_PSK_IDENTITY), (&[1], SSL_AD_DECODE_ERROR)] {
        let err = h.parse_server_pre_shared_key(&mut 0, &mut CBS::new(identity)).unwrap_err();
        expect_alert(&err, alert);
    }
}

#[test]
fn test_certificate_request_retains_authorities() {
    let types = [1, 64];
    let sig_algs = prefixed16(&[&u16_bytes(SIGN_ECDSA_P256_SHA256), &u16_bytes(SIGN_RSA_PSS_RSAE_SHA256)]);
    let authorities = prefixed16(&[&prefixed16(&[&[1, 2, 3]]), &prefixed16(&[&[0x30, 0]])]);
    let request13 = |authorities: &[u8]| {
        let sig_algs = ext_for_test(EXT_SIGNATURE_ALGORITHMS, &[&sig_algs]);
        let authorities = ext_for_test(EXT_CERTIFICATE_AUTHORITIES, &[authorities]);
        handshake_message(MT_CERTIFICATE_REQUEST, &[&[0], &prefixed16(&[&sig_algs, &authorities])])
    };
    for version in [TLS12, TLS13] {
        let (mut c, mut h) = ext_handshake(version);
        let wait = if version == TLS12 {
            let body: [&[u8]; 4] = [&[types.len() as u8], &types, &sig_algs, &authorities];
            c.hs_buf = handshake_message(MT_CERTIFICATE_REQUEST, &body);
            h.do_read_certificate_request(&mut c)
        } else {
            c.hs_buf = request13(&authorities);
            h.do_read_certificate_request_tls13(&mut c)
        };
        assert_eq!(wait, Ok(HsOK), "TLS {version:x}");
        assert!(h.cert_request, "TLS {version:x}: certificate request not retained");
        assert_eq!(h.ca_names, Some(vec![vec![1, 2, 3], vec![0x30, 0]]), "TLS {version:x}");
        assert_eq!(h.peer_sig_algs, [SIGN_ECDSA_P256_SHA256, SIGN_RSA_PSS_RSAE_SHA256], "TLS {version:x}");
        if version == TLS12 {
            assert_eq!(h.certificate_types, types);
        }
    }
    let (mut c, mut h) = ext_handshake(TLS13);
    c.hs_buf = request13(&prefixed16(&[]));
    expect_alert(&h.do_read_certificate_request_tls13(&mut c).unwrap_err(), SSL_AD_DECODE_ERROR);
}

#[test]
fn test_server_padding_extension() {
    let index = extension_find(EXT_SERVER_PADDING).unwrap();
    let add_client_hello = EXTENSIONS[index].add_client_hello.unwrap();
    let (mut c, mut h) = ext_handshake(TLS13);
    let mut out = CBB::default();
    assert!(out.init(0) && add_client_hello(&mut h, &c, &mut out, None, ClientHelloUnencrypted));
    assert_eq!(out.len(), 0, "default client requested server padding");
    let empty = ext_for_test(EXT_SERVER_PADDING, &[]);
    expect_alert(&parse_exts(&mut c, &mut h, &empty).unwrap_err(), SSL_AD_UNSUPPORTED_EXTENSION);
    for size in [0, 1, 16384, 65535] {
        let (mut c, mut h) = ext_handshake(TLS13);
        c.config_mut().unwrap().set_server_padding_request(size);
        assert!(out.init(0) && add_client_hello(&mut h, &c, &mut out, None, ClientHelloUnencrypted));
        assert_eq!(
            *out.data(),
            ext_for_test(EXT_SERVER_PADDING, &[&u16_bytes(size)]),
            "request for {size} bytes"
        );
        h.extensions_sent |= 1 << index;
        assert_eq!(parse_exts(&mut c, &mut h, &[]), Ok(()), "absent response");
        assert!(!c.server_sent_requested_padding(), "absent response");
        if size == 65535 {
            // A response this large cannot fit in the extensions vector.
            continue;
        }
        let bad = ext_for_test(EXT_SERVER_PADDING, &[&vec![0; size as usize + 1]]);
        expect_alert(&parse_exts(&mut c, &mut h, &bad).unwrap_err(), SSL_AD_DECODE_ERROR);
        assert!(!c.server_sent_requested_padding(), "accepted a length mismatch");
        // The receiver checks only the size of the contents.
        let good = ext_for_test(EXT_SERVER_PADDING, &[&vec![1; size as usize]]);
        assert_eq!(parse_exts(&mut c, &mut h, &good), Ok(()), "response for {size} bytes");
        c.hs = Some(h);
        assert!(c.server_sent_requested_padding(), "response for {size} bytes");
        c.hs = None;
        assert!(c.server_sent_requested_padding(), "lost the padding result after the handshake");
    }
    let (mut c, mut h) = ext_handshake(TLS12);
    c.config_mut().unwrap().set_server_padding_request(0);
    h.extensions_sent |= 1 << index;
    expect_alert(&parse_exts(&mut c, &mut h, &empty).unwrap_err(), SSL_AD_UNSUPPORTED_EXTENSION);
}

#[test]
fn test_padding_extension_bounds() {
    for size in [0, 1, 65535, 65536] {
        let mut out = CBB::default();
        assert!(out.init(0));
        assert_eq!(add_padding_extension(&mut out, EXT_PADDING, size), size <= 65535, "padding size {size}");
        if size <= 65535 {
            let want = ext_for_test(EXT_PADDING, &[&vec![0; size]]);
            assert!(*out.data() == want, "encoded padding size {size}");
        }
    }
}

#[test]
fn test_handshake_parse_alert_output() {
    let (c, mut h) = ext_handshake(TLS13);
    let mut alert = 0xff;
    let check = |alert: &mut u8, err: Option<Error>, want: u8| {
        expect_alert(&err.expect("no error"), want);
        assert_eq!(*alert, want);
        *alert = 0xff;
    };
    let msg = message_for_test(MT_CERTIFICATE, &[]);
    let err = h.parse_server_hello_tls13(&mut alert, &msg).err();
    check(&mut alert, err, SSL_AD_UNEXPECTED_MESSAGE);
    let msg = message_for_test(MT_SERVER_HELLO, &[]);
    let err = h.parse_server_hello_tls13(&mut alert, &msg).err();
    check(&mut alert, err, SSL_AD_DECODE_ERROR);
    let ev = ext_for_test(EXT_SUPPORTED_VERSIONS, &[&u16_bytes(TLS13)]);
    let twice = [&ev[..], &ev].concat();
    let mut versions = want_extension(EXT_SUPPORTED_VERSIONS);
    let err = parse_extensions(CBS::new(&twice), &mut alert, false, &mut [&mut versions]).err();
    check(&mut alert, err, SSL_AD_ILLEGAL_PARAMETER);
    let err = parse_extensions(CBS::new(&ev), &mut alert, false, &mut []).err();
    check(&mut alert, err, SSL_AD_UNSUPPORTED_EXTENSION);
    assert_eq!(parse_extensions(CBS::new(&ev), &mut alert, false, &mut [&mut versions]), Ok(()));
    assert_eq!((alert, versions.present, versions.data.data()), (0xff, true, &u16_bytes(TLS13)[..]));
    let err = parse_flags_extension_request(CBS::new(&[2, 1, 0]), &mut alert).err();
    check(&mut alert, err, SSL_AD_ILLEGAL_PARAMETER);
    let err = parse_ca_list(&mut alert, &mut CBS::new(&[0, 1, 0])).err();
    check(&mut alert, err, SSL_AD_DECODE_ERROR);
    let err = h.parse_cert_chain(&mut alert, &mut CBS::default()).err();
    check(&mut alert, err, SSL_AD_DECODE_ERROR);
    let err = h.check_peer_sig_alg(&c, &mut alert, 0xff01).err();
    check(&mut alert, err, SSL_AD_ILLEGAL_PARAMETER);
    let mut identity = CBS::new(&[0, 1]);
    let err = h.parse_server_pre_shared_key(&mut alert, &mut identity).err();
    check(&mut alert, err, SSL_AD_UNKNOWN_PSK_IDENTITY);
    assert_eq!(identity.len(), 0, "the PSK parser did not consume the selected identity");
}

#[test]
fn test_server_key_share_outputs() {
    for id in [GROUP_P256, GROUP_P384, GROUP_P521, GROUP_X25519] {
        let (_, mut h) = ext_handshake(TLS13);
        let mut client = create_key_share(id).unwrap();
        let (mut public, mut ciphertext) = (CBB::default(), CBB::default());
        assert!(public.init(160) && ciphertext.init(160));
        client.generate(&mut public).unwrap();
        h.key_shares = vec![client];
        let mut alert = 0xff;
        let mut server = create_key_share(id).unwrap().into_ecdhe().unwrap();
        let want = server.encap(&mut ciphertext, &mut alert, &public.data()).unwrap();
        assert_eq!(alert, SSL_AD_INTERNAL_ERROR, "group {id} encap");
        // Encap and Decap initialize the failure code even on success.
        alert = 0xff;
        let contents = [u16_bytes(id), prefixed16(&[&ciphertext.data()])].concat();
        let mut contents = CBS::new(&contents);
        let got = h.parse_server_key_share(&mut alert, &mut contents).unwrap();
        assert_eq!((&got[..], alert), (&want[..], SSL_AD_INTERNAL_ERROR), "group {id} decap");
        assert_eq!((contents.len(), h.new_session().group_id, h.key_shares.len()), (0, id, 0));
    }
}

#[test]
fn test_server_hello_extension_alert_output() {
    for (name, data, quic, want) in [
        ("ok", alpn_for_test("h2"), false, 0),
        ("default", ext_for_test(EXT_SERVER_NAME, &[&[1]]), false, SSL_AD_DECODE_ERROR),
        ("unknown", ext_for_test(0x7a7a, &[]), false, SSL_AD_UNSUPPORTED_EXTENSION),
        ("unadvertised", alpn_for_test("h3"), false, SSL_AD_ILLEGAL_PARAMETER),
        ("missing-alpn", vec![], true, SSL_AD_NO_APPLICATION_PROTOCOL),
        ("missing-params", alpn_for_test("h2"), true, SSL_AD_MISSING_EXTENSION),
    ] {
        println!("{name}");
        let (mut c, mut h) = ext_handshake(TLS13);
        if quic {
            c.quic = Some(Rc::new(QuicTestCallbacks::default()));
        }
        let mut alert = 0xff;
        let result = h.scan_server_hello_extensions(&mut c, CBS::new(&data), &mut alert);
        if want == 0 {
            assert_eq!((result, alert), (Ok(()), 0xff), "successful scan changed the output");
            continue;
        }
        expect_alert(&result.unwrap_err(), want);
        assert_eq!(alert, want);
    }
}

#[test]
fn test_server_hello_extension_diagnostics() {
    let (mut c, mut h) = ext_handshake(TLS13);
    let bad_sni = ext_for_test(EXT_SERVER_NAME, &[&[1]]);
    let err = parse_exts(&mut c, &mut h, &bad_sni).unwrap_err();
    expect_alert(&err, SSL_AD_DECODE_ERROR);
    assert!(err.to_string().contains("error parsing extension 0"), "{err}");
    c.quic = Some(Rc::new(QuicTestCallbacks::default()));
    let err = parse_exts(&mut c, &mut h, &[]).unwrap_err();
    expect_alert(&err, SSL_AD_NO_APPLICATION_PROTOCOL);
    assert!(err.to_string().contains("missing extension 16"), "{err}");
    let err = parse_exts(&mut c, &mut h, &alpn_for_test("h2")).unwrap_err();
    expect_alert(&err, SSL_AD_MISSING_EXTENSION);
    assert!(err.to_string().contains("missing extension 57"), "{err}");
}

// Go also calls SetQUICTransportParams on a nil config, which cannot be expressed here.
#[test]
fn test_quic_transport_parameter_lifetime() {
    let ctx = Rc::new(new_context(false).unwrap());
    let callbacks: Rc<dyn QUICMethod> = Rc::new(QuicTestCallbacks::default());
    let mut q = new_quic_client(ctx.clone(), callbacks.clone()).unwrap();
    q.set_shed_handshake_config(true);
    assert!(Rc::ptr_eq(&q.quic(), &callbacks) && Rc::ptr_eq(q.ctx(), &ctx));
    assert!(
        q.config_mut().unwrap().shed_handshake_config && !ctx.config.shed_handshake_config,
        "QUIC options must belong to this SSL connection"
    );
    assert!(q.config_mut().unwrap().set_quic_transport_params(&[1, 2, 3]));
    let mut h = q.hs.take().unwrap();
    let mut peer = CBS::new(&[1, 2, 3]);
    h.ext_quic_transport_params_parse_server_hello(&mut q, &mut 0, Some(&mut peer)).unwrap();
    q.hs = Some(h);
    q.maybe_shed_handshake_config();
    assert_eq!(
        q.config_mut().unwrap().quic_transport_params,
        [1, 2, 3],
        "ClientHello transport parameters not retained for retry"
    );
    q.hs = None;
    q.maybe_shed_handshake_config();
    assert!(q.config.is_none(), "only the peer transport parameters should survive the handshake");
    assert_eq!(q.peer_transport_parameters(), [1, 2, 3]);
}

#[test]
fn test_application_settings_presence() {
    for (alps, present, want) in [
        (vec![], false, vec![]),
        (ext_for_test(EXT_ALPS, &[]), true, vec![]),
        (ext_for_test(EXT_ALPS, &[&[1]]), true, vec![1]),
    ] {
        let (mut c, mut h) = ext_handshake(TLS13);
        c.hs_buf = handshake_message(MT_ENCRYPTED_EXTENSIONS, &[&prefixed16(&[&alpn_for_test("h2"), &alps])]);
        assert_eq!(h.do_read_encrypted_extensions(&mut c), Ok(HsOK));
        c.hs = Some(h);
        let mut settings = c.peer_application_settings();
        assert_eq!((c.has_application_settings(), &settings), (present, &want), "ALPS {alps:x?}");
        if !settings.is_empty() {
            settings[0] += 1;
            assert_eq!(c.peer_application_settings(), want, "application settings exposed a mutable buffer");
        }
    }
}

// The next three tests are not in Go. They run pseudo-random configurations and inputs and
// compare a digest of all the results with the one from the same program on naiveproxy-go
// e610e492.

struct ReferenceRand(u64);

impl ReferenceRand {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % n
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.next(n) == 0
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next(256) as u8).collect()
    }
}

#[derive(Default)]
struct ReferenceLog(Vec<u8>);

impl ReferenceLog {
    fn add(&mut self, data: &[u8]) {
        self.num(data.len() as u32);
        self.0.extend_from_slice(data);
    }

    fn num(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn result(&mut self, result: &Result<(), Error>) {
        self.add(result.as_ref().err().map(Error::to_string).unwrap_or_default().as_bytes());
    }

    fn check(&self, len: usize, digest: &str) {
        let got: String = sha::sha256(&self.0).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!((self.0.len(), got.as_str()), (len, digest));
    }
}

#[test]
fn test_client_hello_extensions_reference() {
    let (mut r, mut log) = (ReferenceRand(1), ReferenceLog::default());
    for i in 0..4096 {
        let bit = |n: usize| i >> n & 1 != 0;
        let mut options = TestOptions {
            grease_enabled: bit(0),
            grease_sig_algs: bit(1),
            now: early_config().now,
            ..Default::default()
        };
        if bit(2) {
            (options.enable_sct, options.enable_ocsp) = (true, true);
            options.use_new_alps_codepoint = bit(3);
            options.requested_trust_anchors = Some(vec![1, 9]);
            options.cert_compression =
                vec![CertCompression { id: 2, decompress: Some(Rc::new(|_, _| None)) }];
            options.set_server_padding_request(7);
            assert_eq!(options.set_alpn_protos(b"\x02h2\x08http/1.1"), 0);
            assert!(options.add_application_settings("h2", &[1, 2]));
        }
        if bit(3) {
            options.groups = vec![GROUP_P256, GROUP_X25519_MLKEM768, GROUP_P521];
        }
        if bit(6) {
            options.server_name = "private.example".to_string();
        }
        let mut c = test_client_connection(&options, None, None);
        if bit(4) {
            c.quic = Some(Rc::new(QuicTestCallbacks::default()));
        }
        if bit(5) {
            c.config_mut().unwrap().quic_transport_params = r.bytes(5);
        }
        let mut h = c.hs.take().unwrap();
        h.inner_transcript.init();
        (h.min_version, h.max_version) = match i >> 10 {
            0 => (TLS12, TLS12),
            1 => (TLS13, TLS13),
            _ => (TLS12, TLS13),
        };
        if i >> 10 != 1 && r.next(2) == 1 {
            let session = Session { version: TLS12, ticket: r.bytes(9), ..Default::default() };
            c.session = Some(Rc::new(session));
        }
        h.grease_seed = r.bytes(8).try_into().unwrap();
        if !r.one_in(3) {
            let mut permutation: Vec<u8> = (0..EXTENSIONS.len() as u8).collect();
            for i in (1..permutation.len()).rev() {
                permutation.swap(i, r.next(i + 1));
            }
            h.extension_permutation = Some(permutation);
        }
        h.key_share_bytes = r.bytes(10);
        if r.next(2) == 1 {
            h.ech_client_outer = r.bytes(20);
        }
        if bit(7) {
            h.pre_shared_keys = vec![Rc::new(test_psk())];
            if r.one_in(4) {
                let (suite, secret) = (get_cipher_by_value(0x1302), r.bytes(48).into());
                h.pre_shared_keys.push(Rc::new(Session { suite, secret, ..test_psk() }));
            }
        }
        if bit(8) {
            c.used_hello_retry_request = true;
            h.cookie = r.bytes(6);
            h.transcript.update(&r.bytes(40));
            h.inner_transcript.update(&r.bytes(40));
        }
        h.early_data_offered = bit(9);
        if r.one_in(8) {
            c.handshake_complete = true;
            c.previous_client_finished = r.bytes(12);
        }
        h.selected_ech_config =
            Some(EchConfig { public_name: "cover.example".to_string(), ..Default::default() });
        for typ in [ClientHelloUnencrypted, ClientHelloInner, ClientHelloOuter] {
            h.handshake_err = None;
            let (mut out, mut out_encoded) = (CBB::default(), CBB::default());
            assert!(out.init(0) && out.add_u16(TLS12) && out_encoded.init(0) && out_encoded.add_u16(TLS12));
            let encoded = (typ == ClientHelloInner).then_some(&mut out_encoded);
            let result = h.add_client_hello_extensions(&c, &mut out, encoded, typ);
            log.result(&result);
            if result.is_ok() {
                log.add(&out.data());
                log.add(&out_encoded.data());
            }
            log.num(h.extensions_sent);
            log.num(h.inner_extensions_sent);
        }
    }
    log.check(1645483, "9dd01111a50745f5959697231fd1dfd8e22f994de26bad26798f468b4a395b8e");
}

#[test]
fn test_server_hello_extensions_reference() {
    const COMMON: [u16; 8] = [
        EXT_ALPN,
        EXT_ALPS,
        EXT_TRUST_ANCHORS,
        EXT_RENEGOTIATE,
        EXT_EC_POINT_FORMATS,
        EXT_QUIC_TRANSPORT_PARAMETERS,
        EXT_EARLY_DATA,
        EXT_SERVER_PADDING,
    ];
    let (mut r, mut log) = (ReferenceRand(2), ReferenceLog::default());
    let key_and_suites = [prefixed16(&[&[9]]), prefixed16(&[&[0, 1, 0, 1]])].concat();
    let ech = ext_for_test(EXT_ECH, &[&[3, 0, 32], &key_and_suites, b"\x00\x0dcover.example\x00\x00"]);
    let ech = prefixed16(&[&ech]);
    for _ in 0..4096 {
        let (mut c, mut h) = ext_handshake([TLS12, TLS13][r.next(2)]);
        h.extensions_sent |= r.next((1 << 31) - 1) as u32;
        if r.one_in(4) {
            c.quic = Some(Rc::new(QuicTestCallbacks::default()));
        }
        c.session_reused = r.next(2) == 1;
        c.used_hello_retry_request = r.one_in(4);
        h.early_data_offered = r.next(2) == 1;
        c.ech_status = [EchNone, EchAccepted, EchRejected][r.next(3)];
        c.legacy_server_connect = !r.one_in(4);
        if r.next(2) == 1 {
            c.config_mut().unwrap().set_server_padding_request(7);
        }
        if r.one_in(8) {
            let session = Session { extended_master_secret: r.next(2) == 1, ..Default::default() };
            c.established = Some(Rc::new(session));
        }
        if r.one_in(4) {
            c.handshake_complete = true;
            c.secure_renegotiation = r.next(2) == 1;
            c.previous_client_finished = r.bytes(12);
            c.previous_server_finished = r.bytes(12);
        }
        let mut in_ = Vec::new();
        for _ in 0..r.next(5) {
            let mut typ = EXTENSIONS[r.next(EXTENSIONS.len())].value;
            if r.one_in(2) {
                typ = COMMON[r.next(8)];
            }
            if r.one_in(40) {
                typ = r.next(65536) as u16;
            }
            let mut body = match typ {
                EXT_ALPN => prefixed16(&[[&b"\x02h2"[..], b"\x08http/1.1", b"\x02h3"][r.next(3)]]),
                EXT_ALPS | EXT_QUIC_TRANSPORT_PARAMETERS | EXT_QUIC_TRANSPORT_PARAMETERS_LEGACY => r.bytes(3),
                EXT_SCT => prefixed16(&[&prefixed16(&[&[1, 2, 3]])]),
                EXT_TRUST_ANCHORS => prefixed16(&[&[2, 7, 8, 1, 9]]),
                EXT_RENEGOTIATE => {
                    let (client, server) = (&c.previous_client_finished, &c.previous_server_finished);
                    [&[client.len() as u8 * 2], &client[..], server].concat()
                }
                EXT_EC_POINT_FORMATS => vec![2, 1, 0],
                EXT_ECH => ech.clone(),
                EXT_SERVER_PADDING => r.bytes(7),
                _ => vec![],
            };
            if !body.is_empty() && r.one_in(8) {
                if r.one_in(2) {
                    let i = r.next(body.len());
                    body[i] ^= 1 << r.next(8);
                } else {
                    body.truncate(r.next(body.len()));
                }
            }
            if r.one_in(16) {
                body.push(0);
            }
            in_.extend_from_slice(&ext_for_test(typ, &[&body]));
        }
        if !in_.is_empty() && r.one_in(40) {
            in_.pop();
        }
        log.result(&parse_exts(&mut c, &mut h, &in_));
        let session = h.new_session();
        log.add(c.alpn.as_bytes());
        log.add(&c.peer_params);
        log.add(&h.peer_available_trust_anchors);
        log.add(&h.ech_retry_configs);
        log.add(&session.scts);
        log.add(&session.local_application_settings);
        log.add(&session.peer_application_settings);
        log.num(c.early_data_reason as u32);
        log.0.extend([
            session.has_application_settings as u8,
            c.early_data_accepted as u8,
            c.secure_renegotiation as u8,
            c.server_sent_requested_padding as u8,
            h.extended_master_secret as u8,
            h.ticket_expected as u8,
            h.certificate_status_expected as u8,
        ]);
    }
    log.check(437776, "d451d5f777ddaf78ec48100532de8b542a6980d3b96138e8e17952a58530157d");
}

/// The keys are random: this compares the groups and the lengths.
#[test]
fn test_key_share_selection_reference() {
    const GROUPS: [u16; 5] = [GROUP_X25519, GROUP_X25519_MLKEM768, GROUP_P256, GROUP_P384, GROUP_MLKEM1024];
    let (mut r, mut log) = (ReferenceRand(3), ReferenceLog::default());
    let pick = |r: &mut ReferenceRand, n: usize| (0..n).map(|_| GROUPS[r.next(5)]).collect::<Vec<_>>();
    for _ in 0..256 {
        let options = TestOptions { grease_enabled: r.next(2) == 1, ..Default::default() };
        let mut c = test_client_connection(&options, None, None);
        let mut h = c.hs.take().unwrap();
        h.max_version = if r.one_in(8) { TLS12 } else { TLS13 };
        h.grease_seed = r.bytes(8).try_into().unwrap();
        let config = c.config_mut().unwrap();
        let n = r.next(4);
        config.groups = pick(&mut r, n);
        if r.one_in(3) {
            let n = r.next(3);
            config.key_shares = Some(pick(&mut r, n));
        }
        let override_ = if r.one_in(4) { pick(&mut r, 1)[0] } else { 0 };
        log.result(&h.setup_key_shares(&c, override_));
        let mut shares = CBS::new(&h.key_share_bytes);
        while shares.len() > 0 {
            let (mut id, mut data) = (0, CBS::default());
            assert!(shares.get_u16(&mut id) && shares.get_u16_length_prefixed(&mut data));
            log.num(id as u32);
            log.num(data.len() as u32);
        }
        for k in &h.key_shares {
            log.num(k.group_id() as u32);
        }
    }
    log.check(5680, "24fb1ebb9ff66f714e909d9549f5421dc8dc9fd50010d1464c59b7cc2199b48e");
}

fn digest_for_test(md: NID, data: &[u8]) -> Vec<u8> {
    let algorithm = if md == NID::SHA384 { &ring::digest::SHA384 } else { &ring::digest::SHA256 };
    ring::digest::digest(algorithm, data).as_ref().to_vec()
}
