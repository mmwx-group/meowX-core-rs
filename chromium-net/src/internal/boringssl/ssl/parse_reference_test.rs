// Rust translation of internal/boringssl/ssl/parse_reference_test.go (naiveproxy-go e610e492).
//
// Go can also run the inputs through a program linked with BoringSSL if
// BORINGSSL_TLS_REFERENCE is set. That is left out: the digests of its results are in the tests.

use std::cell::RefCell;
use std::rc::Rc;

use super::extensions_test::*;
use super::ssl_lib_test::{test_client_connection, TestOptions};
use super::ssl_nonblocking_test::BoundedBio;
use super::ssl_privkey_test::{ed25519_spki, leaf_with_spki};
use super::ssl_session_test::{new_test_quic_client, ticket_for_test, QuicTestCallbacks};
use super::tls_record_test::message_for_test;
use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;
use crate::internal::boringssl::crypto::fipsmodule::sha;

pub(super) fn test_server_hello(random: &[u8], sid: &[u8], cipher: u16, exts: &[&[u8]]) -> Vec<u8> {
    let (version, cipher, exts) = (u16_bytes(TLS12), u16_bytes(cipher), prefixed16(exts));
    let body: [&[u8]; 7] = [&version, random, &[sid.len() as u8], sid, &cipher, &[0], &exts];
    handshake_message(MT_SERVER_HELLO, &body)
}

pub(super) fn handshake_record(messages: &[&[u8]]) -> Vec<u8> {
    [&[RECORD_HANDSHAKE, 3, 3][..], &prefixed16(messages)].concat()
}

pub(super) struct ParseVector {
    pub(super) op: u8,
    pub(super) data: Vec<u8>,
}

/// Reads from `data`, writes to `out`.
#[derive(Default)]
pub(super) struct ParseTransport {
    pub(super) out: BoundedBio,
    pub(super) data: BoundedBio,
}

impl Transport for ParseTransport {
    fn read(&mut self, b: &mut [u8]) -> Result<usize, Error> {
        self.data.read(b)
    }

    fn write(&mut self, b: &[u8]) -> Result<usize, Error> {
        self.out.write(b)
    }
}

pub(super) fn parse_result(v: &ParseVector) -> u8 {
    parse_result_with_error(v).0
}

/// Returns the alert that was sent and the error. The alert is zero for success or if more
/// input is needed, and 255 for a failure without an alert.
pub(super) fn parse_result_with_error(v: &ParseVector) -> (u8, Result<(), Error>) {
    let mut cfg = TestOptions {
        config: Config::clone(ext_handshake(TLS13).0.handshake_config()),
        legacy_server_connect: true,
        cert_compression: vec![CertCompression { id: 2, decompress: Some(Rc::new(|_, _| None)) }],
        server_name: "proxy.example".to_string(),
        ..Default::default()
    };
    cfg.groups = vec![GROUP_X25519, GROUP_P256, GROUP_P384];
    cfg.key_shares = Some(vec![GROUP_X25519]);
    let input = &v.data[..v.data.len().min(30)];
    if v.op == b'Q' {
        assert_eq!(cfg.set_alpn_protos(b"\x02h3"), 0, "failed to configure HTTP/3");
        cfg.alps_configs = Vec::new();
        assert!(cfg.add_application_settings("h3", &[]), "failed to configure HTTP/3 application settings");
        let rec = Rc::new(QuicTestCallbacks::default());
        let mut q = new_test_quic_client(&cfg, &[1], rec.clone());
        assert_eq!(q.start(), Ok(()));
        q.version = TLS13;
        let mut h = q.hs.take().unwrap();
        h.get_new_session(&mut q);
        h.new_cipher = get_cipher_by_value(0x1301);
        h.new_session_mut().suite = h.new_cipher;
        let result = h.parse_server_hello_extensions(&mut q, CBS::new(&v.data));
        let alerts = rec.alerts.borrow();
        if result.is_ok() && alerts.is_empty() {
            return (0, result);
        }
        assert!(
            result.is_err() && alerts.len() == 1,
            "QUIC input {input:02x?}, alerts {alerts:02x?}: {result:?}"
        );
        return (alerts[0], result);
    }
    let bio = Rc::new(RefCell::new(ParseTransport {
        out: BoundedBio { credit: 65536, ..Default::default() },
        data: BoundedBio { out: v.data.clone(), ..Default::default() },
    }));
    let mut c = test_client_connection(&cfg, Some(Box::new(bio.clone())), None);
    let mut h = c.hs.take().unwrap();
    h.do_start_connect(&mut c).unwrap();
    c.pending_flight = Vec::new();
    let result;
    if v.op == b'H' {
        h.session_id = vec![0xa5; 32];
        c.hs = Some(h);
        result = c.do_handshake();
    } else {
        c.version = TLS13;
        h.new_cipher = get_cipher_by_value(0x1301);
        if v.op == b'e' || v.op == b'r' {
            c.version = TLS12;
            h.new_cipher = get_cipher_by_value(0xc02b);
        }
        h.get_new_session(&mut c);
        result = match v.op {
            b'E' | b'e' => h.parse_server_hello_extensions(&mut c, CBS::new(&v.data)),
            b'C' => h.process_certificate(&mut c, &message_for_test(MT_CERTIFICATE, &v.data)),
            b'Z' => h.process_certificate(&mut c, &message_for_test(MT_COMPRESSED_CERTIFICATE, &v.data)),
            b'r' | b'R' => {
                h.transcript.init_hash(h.new_cipher());
                assert!(c.append_handshake_data(&v.data), "could not buffer CertificateRequest");
                h.state = StateReadCertificateRequest;
                if v.op == b'R' {
                    (h.state, h.state13) = (StateTLS13, State13ReadCertificateRequest);
                }
                h.client_handshake(&mut c).map(|wait| {
                    assert_eq!(wait, HsReadMessage, "unexpected CertificateRequest state");
                })
            }
            b'N' => {
                let session = Session {
                    suite: get_cipher_by_value(0x1301),
                    secret: vec![0; 32].into(),
                    ..h.new_session.take().unwrap()
                };
                c.established = Some(Rc::new(session));
                c.create_session_with_ticket(CBS::new(&v.data)).map(|_| ())
            }
            op => panic!("unknown operation {:?}", op as char),
        };
    }

    // Capture what reached the BIO, as in the reference message callback.
    // A rejected HelloRetryRequest may have queued a ChangeCipherSpec.
    let bio = bio.borrow();
    let mut wire = &bio.out.out[..];
    while !wire.is_empty() {
        assert!(wire.len() >= RECORD_HEADER_LENGTH, "truncated outgoing header");
        let n = RECORD_HEADER_LENGTH + u16::from_be_bytes([wire[3], wire[4]]) as usize;
        assert!(n <= wire.len(), "truncated outgoing record");
        if wire[0] == RECORD_ALERT {
            assert!(
                n == RECORD_HEADER_LENGTH + 2
                    && n == wire.len()
                    && wire[RECORD_HEADER_LENGTH] == ALERT_FATAL
                    && result.is_err(),
                "input {input:02x?}, invalid fatal alert {wire:02x?}: {result:?}"
            );
            return (wire[RECORD_HEADER_LENGTH + 1], result);
        }
        wire = &wire[n..];
    }
    if result.is_ok() || v.op == b'H' && result == Err(Error::UnexpectedEof) {
        return (0, Ok(()));
    }
    (255, result)
}

pub(super) fn reference_vectors() -> Vec<ParseVector> {
    let mut vectors = Vec::new();
    let mut add = |op: u8, data: &[u8]| vectors.push(ParseVector { op, data: data.to_vec() });
    fn mutate(add: &mut impl FnMut(u8, &[u8]), op: u8, body: &[u8]) {
        add(op, body);
        for i in 0..body.len() {
            if op != b'H' && i < 16 {
                add(op, &body[..i]);
            }
            for delta in [1, 0x80] {
                let mut next = body.to_vec();
                next[i] ^= delta;
                add(op, &next);
            }
        }
    }
    let alpn = alpn_for_test("h2");
    let alps = ext_for_test(EXT_ALPS, &[&[1, 2]]);
    let ocsp = ext_for_test(EXT_STATUS_REQUEST, &[&[1], &prefixed24(&[&[1, 2]])]);
    let sct = ext_for_test(EXT_SCT, &[&prefixed16(&[&prefixed16(&[&[1]])])]);
    let ta = ext_for_test(EXT_TRUST_ANCHORS, &[&prefixed16(&[&[1, 2]])]);
    let mut extension_types: Vec<u16> = EXTENSIONS.iter().map(|extension| extension.value).collect();
    extension_types.extend([0x3a3a, EXT_PRE_SHARED_KEY]);
    for op in [b'E', b'e'] {
        for &typ in &extension_types {
            let empty = ext_for_test(typ, &[]);
            add(op, &empty);
            add(op, &ext_for_test(typ, &[&[0]]));
            add(op, &[&empty[..], &empty].concat());
        }
        for body in [
            alpn.clone(),
            alpn_for_test("h3"),
            [&alpn[..], &alps].concat(),
            [&alpn_for_test("http/1.1")[..], &alps].concat(),
            [
                &ext_for_test(EXT_EXTENDED_MASTER_SECRET, &[])[..],
                &ext_for_test(EXT_SESSION_TICKET, &[]),
                &ext_for_test(EXT_RENEGOTIATE, &[&[0]]),
                &sct,
            ]
            .concat(),
            ta.clone(),
            ocsp.clone(),
            ext_for_test(EXT_EC_POINT_FORMATS, &[&[1, 0]]),
            ext_for_test(EXT_ECH, &[&prefixed16(&[&ext_for_test(33, &[])])]),
        ] {
            mutate(&mut add, op, &body);
        }
    }
    let cert = test_certificate();
    let entry = |exts: &[&[u8]]| [prefixed24(&[&cert]), prefixed16(exts)].concat();
    let chain = |entries: &[&[u8]]| [vec![0], prefixed24(entries)].concat();
    let empty_ta = ext_for_test(EXT_TRUST_ANCHORS, &[]);
    mutate(&mut add, b'C', &chain(&[&entry(&[&ocsp, &sct, &empty_ta])]));
    add(b'C', &chain(&[&entry(&[]), &entry(&[&empty_ta])]));
    add(b'C', &chain(&[&entry(&[&ta])]));
    add(b'C', &chain(&[&entry(&[&ocsp, &ocsp])]));
    add(b'C', &chain(&[]));
    for spki in [
        ed25519_spki(32, 0, &[]),
        ed25519_spki(0, 0, &[]),
        ed25519_spki(31, 0, &[]),
        ed25519_spki(33, 0, &[]),
        ed25519_spki(32, 1, &[]),
        ed25519_spki(32, 0, &[5, 0]),
    ] {
        add(b'C', &chain(&[&prefixed24(&[&leaf_with_spki(&spki)]), &prefixed16(&[])]));
    }
    mutate(&mut add, b'Z', &[0, 2, 0, 0, 8, 0, 0, 1, 0]);
    add(b'Z', &[0, 2, 1, 144, 1, 0, 0, 1, 0]);
    let early = ext_for_test(EXT_EARLY_DATA, &[&[255; 4]]);
    let flags = ext_for_test(EXT_TLS_FLAGS, &[&[2, 0, 1]]);
    mutate(&mut add, b'N', &ticket_for_test(7200, &[1, 2, 3], &[&early, &flags]));
    add(b'N', &ticket_for_test(0, &[1], &[&flags, &flags]));
    add(b'N', &ticket_for_test(0, &[], &[]));
    let (sid, random) = ([0xa5; 32], [3; 32]);
    let versions = ext_for_test(EXT_SUPPORTED_VERSIONS, &[&u16_bytes(TLS13)]);
    let cookie = ext_for_test(EXT_COOKIE, &[&prefixed16(&[&[1, 2, 3]])]);
    let share = ext_for_test(EXT_KEY_SHARE, &[&u16_bytes(GROUP_P256)]);
    let hrr =
        |exts: &[&[u8]]| test_server_hello(&HELLO_RETRY_REQUEST, &sid, 0x1301, &[&versions, &exts.concat()]);
    let key_share = |group| ext_for_test(EXT_KEY_SHARE, &[&u16_bytes(group)]);
    let ech = |len: usize| ext_for_test(EXT_ECH, &[&vec![0; len]]);
    let x25519_share = ext_for_test(EXT_KEY_SHARE, &[&u16_bytes(GROUP_X25519), &prefixed16(&[&[0; 32]])]);
    let psk = ext_for_test(EXT_PRE_SHARED_KEY, &[&u16_bytes(0)]);
    for body in [
        hrr(&[]),
        hrr(&[&share]),
        hrr(&[&cookie]),
        hrr(&[&cookie, &share]),
        hrr(&[&share, &share]),
        hrr(&[&key_share(GROUP_X25519)]),
        hrr(&[&key_share(0x9999)]),
        hrr(&[&ext_for_test(EXT_COOKIE, &[])]),
        hrr(&[&ext_for_test(EXT_COOKIE, &[&u16_bytes(0)])]),
        hrr(&[&ech(7), &cookie]),
        hrr(&[&ech(8), &cookie]),
        [hrr(&[&cookie]), vec![0]].concat(),
        [hrr(&[&share]), hrr(&[&share])].concat(),
        test_server_hello(&random, &[], 0xc02b, &[&alpn]),
        test_server_hello(&random, &sid, 0xc02b, &[]),
        test_server_hello(&random, &sid, 0x1301, &[&versions]),
        test_server_hello(&random, &sid, 0x1301, &[&versions, &share]),
        test_server_hello(&random, &sid, 0x1301, &[&versions, &x25519_share]),
        test_server_hello(&random, &sid, 0x1301, &[&versions, &psk]),
        test_server_hello(&random, &[], 0xffff, &[]),
        test_server_hello(&random, &[], 0xc023, &[]),
    ] {
        add(b'H', &handshake_record(&[&body]));
    }
    for sentinel in [&b"DOWNGRD\x00"[..], b"DOWNGRD\x01", b"\xed\xbf\xb4\xa8\xc2\x47\x10\xff"] {
        let random = [&random[..24], sentinel].concat();
        add(b'H', &handshake_record(&[&test_server_hello(&random, &[], 0xc02b, &[])]));
    }
    mutate(&mut add, b'H', &handshake_record(&[&hrr(&[&cookie, &share])]));
    mutate(&mut add, b'H', &handshake_record(&[&test_server_hello(&random, &[], 0xc02b, &[&alpn])]));
    vectors
}

/// Appends the reason codes of the error and of everything it wraps.
pub(super) fn append_ssl_reasons(out: &mut Vec<u8>, err: &Error) {
    match err {
        Error::Reason(reason) => out.extend_from_slice(&(reason.0 as u16).to_be_bytes()),
        Error::Alert(alert) => append_ssl_reasons(out, &alert.err),
        Error::Wrapped { errs, .. } => errs.iter().for_each(|err| append_ssl_reasons(out, err)),
        _ => {}
    }
}

/// Compares the SHA-256 digests, in hexadecimal, of all alerts and of all results.
pub(super) fn compare_parser_reference(cases: &[ParseVector], alert_digest: &str, reason_digest: &str) {
    let (mut output, mut alerts) = (Vec::new(), Vec::new());
    for v in cases {
        let (alert, result) = parse_result_with_error(v);
        alerts.push(alert);
        output.push(alert);
        if let Err(err) = &result {
            append_ssl_reasons(&mut output, err);
        }
        output.extend_from_slice(&[0, 0]);
    }
    assert_eq!(hex_sha256(&alerts), alert_digest, "alert digest of {} inputs", cases.len());
    assert_eq!(hex_sha256(&output), reason_digest, "reason digest of {} inputs", cases.len());
}

fn hex_sha256(data: &[u8]) -> String {
    sha::sha256(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Compares wire alerts and the ordered SSL error queue.
/// A zero alert means success or more input, 255 indicates a local failure
/// without a wire alert. Each queue contains 16-bit reason codes ending in 0.
#[test]
fn test_parser_reference() {
    compare_parser_reference(
        &reference_vectors(),
        "6ac1ba0e86c8738886d651ce59b862de4878456a0921224cdf5fcc2389c3b20e",
        "10742039b2f4f28446433b92119feefbb1585fd3c9f7719f1687a5c800fb834d",
    );
}

/// Exercise the QUIC transport parameter and ALPN callbacks in both their
/// present and their missing forms. The TLS alert alone does not capture
/// whether the callback or the extension scanner queued the SSL reason.
#[test]
fn test_quic_extension_diagnostics_reference() {
    let mut cases = Vec::new();
    let mut add = |body: &[u8]| cases.push(ParseVector { op: b'Q', data: body.to_vec() });
    let alpn = alpn_for_test("h3");
    let alps = ext_for_test(EXT_ALPS, &[&[1, 2]]);
    let tp = ext_for_test(EXT_QUIC_TRANSPORT_PARAMETERS, &[&[1, 2, 3]]);
    let legacy = ext_for_test(EXT_QUIC_TRANSPORT_PARAMETERS_LEGACY, &[&[1]]);
    let bodies: [&[&[u8]]; 12] = [
        &[],
        &[&alpn],
        &[&tp],
        &[&alpn, &legacy],
        &[&alpn, &legacy, &tp],
        &[&alpn, &ext_for_test(EXT_QUIC_TRANSPORT_PARAMETERS, &[])],
        &[&alpn, &alps],
        &[&alpn_for_test("h2"), &tp],
        &[&alpn_for_test(""), &tp],
        &[&tp, &tp, &alpn],
        &[&alpn, &tp, &alpn],
        &[&tp, &alps],
    ];
    for body in bodies {
        add(&body.concat());
    }
    for body in [[&alpn[..], &tp].concat(), [&tp[..], &alpn].concat(), [&alps[..], &alpn, &tp].concat()] {
        add(&body);
        for i in 0..body.len() {
            add(&body[..i]);
            for delta in [1, 0x80] {
                let mut next = body.clone();
                next[i] ^= delta;
                add(&next);
            }
        }
    }
    compare_parser_reference(
        &cases,
        "2a696a8b7227e345ebb2e01b35bb61bca3a18317cd33133d87deb12c3d1e3691",
        "8142f1b09f5aabdf8a50ab38cf1d850bbdadd4b36b1ad60406dc4574ddf89157",
    );
}

#[test]
fn test_tls_record_parser_reference() {
    let mut cases = Vec::new();
    let mut add = |record: &[u8]| cases.push(ParseVector { op: b'H', data: record.to_vec() });
    for n in 0..=255 {
        add(&[RECORD_ALERT, 3, 3, 0, 2, ALERT_FATAL, n]);
    }
    for level in [0, ALERT_WARNING, ALERT_FATAL, 3] {
        for code in
            [SSL_AD_CLOSE_NOTIFY, SSL_AD_DECODE_ERROR, SSL_AD_USER_CANCELLED, SSL_AD_HANDSHAKE_FAILURE]
        {
            for length in 0..=3 {
                add(&[RECORD_ALERT, 3, 3, 0, length as u8, level, code, 0][..5 + length]);
            }
        }
    }
    for typ in [RECORD_HANDSHAKE, RECORD_CHANGE_CIPHER_SPEC, RECORD_APPLICATION_DATA, RECORD_ALERT, 0xff] {
        let payloads: [&[u8]; 5] = [&[], &[0], &[1], &[1, 1], &[MT_SERVER_HELLO, 0, 0, 0]];
        for payload in payloads {
            add(&[&[typ, 3, 3][..], &prefixed16(&[payload])].concat());
        }
        add(&[typ, 2, 0, 0, 0]);
        add(&[typ, 3, 3, 0xff, 0xff]);
    }
    add(&[RECORD_ALERT, 3, 3, 0, 2, ALERT_WARNING, SSL_AD_USER_CANCELLED].repeat(6));
    add(&[RECORD_HANDSHAKE, 3, 3, 0, 0].repeat(33));
    add(&[RECORD_HANDSHAKE, 3, 3, 0, 4, MT_SERVER_HELLO, 0xff, 0xff, 0xff]);
    compare_parser_reference(
        &cases,
        "a3465cc7328ebc429af225a33098280d03d1dba81a2dffbf580b8518ede1497c",
        "53a0fa97af29dcaca98c24d0ee0bb5636f5ced568f29785e747a43f95212bace",
    );
}

#[test]
fn test_server_hello_downgrade_and_retry() {
    let (sid, random) = ([0xa5; 32], [3; 32]);
    let versions = ext_for_test(EXT_SUPPORTED_VERSIONS, &[&u16_bytes(TLS13)]);
    let share = ext_for_test(EXT_KEY_SHARE, &[&u16_bytes(GROUP_P256)]);
    let hrr =
        |exts: &[&[u8]]| test_server_hello(&HELLO_RETRY_REQUEST, &sid, 0x1301, &[&versions, &exts.concat()]);
    let key_share = |group| ext_for_test(EXT_KEY_SHARE, &[&u16_bytes(group)]);
    let cookie = ext_for_test(EXT_COOKIE, &[&u16_bytes(0)]);
    let ech = ext_for_test(EXT_ECH, &[&[0; 7]]);
    let psk = ext_for_test(EXT_PRE_SHARED_KEY, &[&u16_bytes(0)]);
    let downgrade = [&random[..24], b"DOWNGRD\x01"].concat();
    for (i, (msg, alert)) in [
        (hrr(&[]), SSL_AD_ILLEGAL_PARAMETER),
        (hrr(&[&share]), 0),
        (hrr(&[&share, &share]), SSL_AD_ILLEGAL_PARAMETER),
        (hrr(&[&key_share(GROUP_X25519)]), SSL_AD_ILLEGAL_PARAMETER),
        (hrr(&[&key_share(0x9999)]), SSL_AD_ILLEGAL_PARAMETER),
        (hrr(&[&cookie]), SSL_AD_DECODE_ERROR),
        (hrr(&[&ech, &share]), SSL_AD_DECODE_ERROR),
        ([hrr(&[&share]), vec![0]].concat(), SSL_AD_UNEXPECTED_MESSAGE),
        (test_server_hello(&random, &sid, 0xc02b, &[]), SSL_AD_ILLEGAL_PARAMETER),
        (test_server_hello(&random, &sid, 0x1301, &[&versions]), SSL_AD_MISSING_EXTENSION),
        (test_server_hello(&random, &sid, 0x1301, &[&versions, &psk]), SSL_AD_UNSUPPORTED_EXTENSION),
        (test_server_hello(&random, &[], 0x1301, &[&versions]), SSL_AD_DECODE_ERROR),
        (test_server_hello(&random, &[], 0xc023, &[]), SSL_AD_ILLEGAL_PARAMETER),
        (test_server_hello(&downgrade, &[], 0xc02b, &[]), SSL_AD_ILLEGAL_PARAMETER),
    ]
    .iter()
    .enumerate()
    {
        let got = parse_result(&ParseVector { op: b'H', data: handshake_record(&[msg]) });
        assert_eq!(got, *alert, "case {i}");
    }
}

#[test]
fn test_certificate_request_parser_reference() {
    let mut cases = Vec::new();
    let mut add = |op: u8, body: &[u8]| {
        cases.push(ParseVector { op, data: handshake_message(MT_CERTIFICATE_REQUEST, &[body]) });
    };
    let sigs = prefixed16(&[&u16_bytes(SIGN_ECDSA_P256_SHA256), &u16_bytes(SIGN_RSA_PSS_RSAE_SHA256)]);
    let sig_algs = ext_for_test(EXT_SIGNATURE_ALGORITHMS, &[&sigs]);
    for names in [
        prefixed16(&[&prefixed16(&[b"a"]), &prefixed16(&[b"bb"])]),
        prefixed16(&[]),
        prefixed16(&[&[0, 3, 1]]),
        vec![0],
        vec![0, 0, 0],
    ] {
        let authorities = ext_for_test(EXT_CERTIFICATE_AUTHORITIES, &[&names]);
        for (op, body) in [
            (b'r', [&[1, 1][..], &sigs, &names].concat()),
            (b'R', [vec![0], prefixed16(&[&sig_algs, &authorities])].concat()),
        ] {
            add(op, &body);
            for i in 0..body.len() {
                add(op, &body[..i]);
                let mut next = body.clone();
                next[i] ^= 1;
                add(op, &next);
            }
        }
    }
    for exts in [
        Vec::new(),
        sig_algs.clone(),
        [&sig_algs[..], &sig_algs].concat(),
        [sig_algs.clone(), ext_for_test(0xabab, &[])].concat(),
        ext_for_test(EXT_SIGNATURE_ALGORITHMS, &[&[0, 0]]),
        vec![0],
    ] {
        add(b'R', &[vec![0], prefixed16(&[&exts])].concat());
    }
    compare_parser_reference(
        &cases,
        "fe3e2967612a73c842f98d449c3cf63ca44e38d8dd133b1716eed5320127a16f",
        "fdc0838474d76eb75862edbbac5139b277c800df901ac7d913fb6898d315de85",
    );
}

/// Covers the complete 16-bit search domain.
/// Only the known cipher IDs produce a row, with their KX NID and AEAD bit.
#[test]
fn test_cipher_queries_reference() {
    let mut rows = String::new();
    for id in 0..=0xffff {
        if let Some(cipher) = get_cipher_by_value(id) {
            assert_eq!(cipher.id, id, "cipher {id:04x} returned {:04x}", cipher.id);
            let aead = i32::from(cipher.is_aead());
            rows.push_str(&format!("{id:04x} {} {aead}\n", cipher.key_exchange_nid()));
        }
    }
    let digest = "7d1c36faa2093e5f9d4872d321a2efcfd0480ae2e1b105080e4b4886b310e6c2";
    assert_eq!(hex_sha256(rows.as_bytes()), digest, "{rows}");
}
