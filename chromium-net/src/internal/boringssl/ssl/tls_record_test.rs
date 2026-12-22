// Rust translation of internal/boringssl/ssl/tls_record_test.go (naiveproxy-go e610e492).

use std::rc::Rc;

use super::extensions_test::handshake_message;
use super::ssl_cipher_test::client_cipher_ids;
use super::ssl_lib_test::{test_client_connection, TestOptions};
use super::ssl_session_test::QuicTestCallbacks;
use super::*;
use crate::internal::boringssl::crypto::aead::{self, Direction};
use crate::internal::boringssl::crypto::digest;

pub(super) fn expect_alert(err: &Error, code: u8) {
    match err.as_alert() {
        Some(alert) if !alert.remote && alert.alert == code => {}
        _ => panic!("got {err:?}, want local TLS alert {code}"),
    }
}

pub(super) fn record_conn(id: u16) -> Conn {
    let suite = get_cipher_by_value(id).unwrap();
    let version = if suite.mkey == K_GENERIC { TLS13 } else { TLS12 };
    let mut c = Connection { version, config: Some(Rc::new(Config::default())), ..Default::default() };
    let (mac, key, iv) = c.get_key_block_lengths(suite).unwrap();
    let new_aead = |direction| {
        create_aead(direction, version, suite, &vec![3; key], &vec![5; mac], &vec![7; iv]).unwrap()
    };
    c.read_aead = new_aead(Direction::Open);
    c.write_aead = new_aead(Direction::Seal);
    c.established = Some(Rc::new(Session { version, suite: Some(suite), ..Default::default() }));
    if version == TLS13 {
        c.read_secret = vec![9; digest::size(suite.handshake_digest())].into();
        c.write_secret = c.read_secret.clone();
    }
    c.set_connect_state();
    c.handshake_complete = true;
    Conn(c)
}

pub(super) fn seal_for_test(c: &mut Conn, typ: u8, in_: &[u8]) -> Vec<u8> {
    let mut b = vec![0; in_.len() + c.max_seal_overhead()];
    let n = c.seal_record(&mut b, typ, in_).unwrap();
    b.truncate(n);
    b
}

pub(super) fn message_for_test(typ: u8, body: &[u8]) -> Message {
    Message { typ, raw: handshake_message(typ, &[body]) }
}

/// The error of `open_record`, which must fail.
fn open_err(c: &mut Connection, record: &[u8]) -> Error {
    c.open_record(&mut 0, &mut record.to_vec()).4.unwrap_err()
}

#[test]
fn test_record_cipher_suites() {
    for id in client_cipher_ids(true, false) {
        let mut c = record_conn(id);
        for length in [0, 1, 11, 12, 15, 16, 31, 255, 1024, MAX_PLAIN_LENGTH - 1, MAX_PLAIN_LENGTH] {
            let in_ = vec![0x4d; length];
            let mut b = seal_for_test(&mut c, RECORD_APPLICATION_DATA, &in_);
            assert_eq!(b[0], RECORD_APPLICATION_DATA);
            assert_eq!(u16::from_be_bytes([b[1], b[2]]), TLS12);
            assert_eq!(u16::from_be_bytes([b[3], b[4]]) as usize, b.len() - RECORD_HEADER_LENGTH);
            let orig = b.clone();
            for k in [0, 1, 4, 5, b.len() - 1] {
                let want = if k < RECORD_HEADER_LENGTH { RECORD_HEADER_LENGTH } else { b.len() };
                let got = c.open_record(&mut 0, &mut b[..k]);
                assert_eq!(got, (0, 0..0, want, OpenRecordPartial, Ok(())), "partial record[{k}]");
            }
            let (typ, data, n, status, err) = c.open_record(&mut 0, &mut b);
            assert_eq!((typ, n, status, err), (RECORD_APPLICATION_DATA, b.len(), OpenRecordSuccess, Ok(())));
            assert_eq!(b[data], in_, "{id:04x}: round trip ({length})");
            expect_alert(&open_err(&mut c, &orig), SSL_AD_BAD_RECORD_MAC);
            assert_eq!(c.read_seq, c.write_seq, "replaying a record changed read sequence");
        }
        let mut out = vec![0; MAX_ENCRYPTED_LENGTH];
        let result = c.seal_record(&mut out, RECORD_APPLICATION_DATA, &[0; MAX_PLAIN_LENGTH + 1]);
        assert!(result.is_err(), "oversize record");
        for off in [Some(0), Some(1), None] {
            let mut c = record_conn(id);
            let mut b = seal_for_test(&mut c, RECORD_HANDSHAKE, &[MT_FINISHED, 0, 0, 0]);
            let i = off.map_or(b.len() - 1, |off| RECORD_HEADER_LENGTH + off);
            b[i] ^= 1;
            expect_alert(&open_err(&mut c, &b), SSL_AD_BAD_RECORD_MAC);
        }
        expect_alert(&open_err(&mut c, &[23, 3, 3, 0, 0]), SSL_AD_BAD_RECORD_MAC);
        expect_alert(&open_err(&mut c, &[23, 3, 1, 0, 0]), SSL_AD_PROTOCOL_VERSION);
    }
}

#[test]
fn test_record_lengths_and_version() {
    let mut c = record_conn(0x1301);
    let mut plain = Connection::default();
    assert_eq!(plain.record_version(), TLS10, "initial record version");
    for major in [2, 3, 4] {
        let result = plain.open_record(&mut 0, &mut [22, major, 0xff, 0, 0]).4;
        if major != 3 {
            expect_alert(&result.unwrap_err(), SSL_AD_PROTOCOL_VERSION);
        } else {
            assert_eq!(result, Ok(()));
        }
    }
    for n in [MAX_PLAIN_LENGTH + 1, MAX_ENCRYPTED_LENGTH, MAX_ENCRYPTED_LENGTH + 1, 65535] {
        let b = [&[22, 3, 3, (n >> 8) as u8, n as u8][..], &vec![0; n]].concat();
        expect_alert(&open_err(&mut plain, &b), SSL_AD_RECORD_OVERFLOW);
    }
    c.write_seq = u64::MAX;
    let mut out = vec![0; 1 + c.max_seal_overhead()];
    assert_eq!(c.seal_record(&mut out, RECORD_APPLICATION_DATA, b"x"), Err(ERR_R_OVERFLOW.into()));
    c.read_seq = u64::MAX;
    expect_alert(&open_err(&mut c, &[23, 3, 3, 0, 0]), SSL_AD_INTERNAL_ERROR);
}

#[test]
fn test_record_tls13_padding_and_outer_type() {
    let cases: [(u8, &[u8], u8); 5] = [
        (23, &[42, RECORD_HANDSHAKE, 0, 0, 0], 0),
        (23, &[], SSL_AD_DECRYPT_ERROR),
        (23, &[0; 8], SSL_AD_DECRYPT_ERROR),
        (22, &[RECORD_HANDSHAKE], SSL_AD_DECODE_ERROR),
        (23, &[0; MAX_PLAIN_LENGTH + 2], SSL_AD_RECORD_OVERFLOW),
    ];
    for (outer, body, bad) in cases {
        let mut c = record_conn(0x1301);
        let n = c.write_aead.ciphertext_len(body.len(), 0).unwrap();
        let header = [outer, 3, 3, (n >> 8) as u8, n as u8];
        let mut b = [&header[..], &vec![0; n]].concat();
        assert_eq!(c.write_aead.seal_scatter(&mut b[5..], outer, TLS12, 0, &header, body, &[]), Ok(()));
        let (typ, body, _, _, err) = c.open_record(&mut 0, &mut b);
        if bad != 0 {
            expect_alert(&err.unwrap_err(), bad);
            continue;
        }
        assert_eq!((typ, &b[body], err), (RECORD_HANDSHAKE, &[42][..], Ok(())));
    }
}

#[test]
fn test_empty_fragments_and_ccs() {
    for ccs in [false, true] {
        let mut c = record_conn(0x1301);
        if ccs {
            c.hs = Some(Box::default());
        }
        for i in 0..=MAX_EMPTY_RECORDS {
            let mut b = if ccs {
                vec![RECORD_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]
            } else {
                seal_for_test(&mut c, RECORD_APPLICATION_DATA, &[])
            };
            let (_, _, _, status, err) = c.open_record(&mut 0, &mut b);
            if i == MAX_EMPTY_RECORDS {
                expect_alert(&err.unwrap_err(), SSL_AD_UNEXPECTED_MESSAGE);
                continue;
            }
            assert_eq!(err, Ok(()), "ccs={ccs} empty record {i}");
            assert_eq!(status == OpenRecordDiscard, ccs, "ccs={ccs} empty record {i}");
        }
        assert!(!ccs || c.read_seq == 0, "CCS changed read sequence");
    }
    let mut c = record_conn(0x1301);
    let err = open_err(&mut c, &[RECORD_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
    expect_alert(&err, SSL_AD_BAD_RECORD_MAC);
    c.empty_record_count = MAX_EMPTY_RECORDS;
    c.warning_alert_count = MAX_WARNING_ALERTS;
    let mut b = seal_for_test(&mut c, RECORD_APPLICATION_DATA, &[1]);
    assert_eq!(c.open_record(&mut 0, &mut b).4, Ok(()));
    assert_eq!((c.empty_record_count, c.warning_alert_count), (0, 0), "counters not reset");
}

#[test]
fn test_alert_handling() {
    for id in [0xc02f, 0x1301] {
        let mut c = record_conn(id);
        let alert = |c: &mut Conn, v: &[u8]| {
            let mut b = seal_for_test(c, RECORD_ALERT, v);
            let (_, _, _, status, err) = c.open_record(&mut 0, &mut b);
            (status == OpenRecordDiscard, err)
        };
        for i in 0..MAX_WARNING_ALERTS {
            assert_eq!(alert(&mut c, &[ALERT_WARNING, SSL_AD_USER_CANCELLED]), (true, Ok(())), "warning {i}");
        }
        let (_, err) = alert(&mut c, &[ALERT_WARNING, SSL_AD_USER_CANCELLED]);
        expect_alert(&err.unwrap_err(), SSL_AD_UNEXPECTED_MESSAGE);
        c.warning_alert_count = 0;
        let (_, err) = alert(&mut c, &[ALERT_WARNING, SSL_AD_BAD_CERTIFICATE]);
        if c.version == TLS13 {
            expect_alert(&err.unwrap_err(), SSL_AD_DECODE_ERROR);
        } else {
            assert_eq!(err, Ok(()));
        }
        let (_, err) = alert(&mut c, &[3, SSL_AD_CLOSE_NOTIFY]);
        expect_alert(&err.unwrap_err(), SSL_AD_ILLEGAL_PARAMETER);
        let (_, err) = alert(&mut c, &[ALERT_FATAL]);
        expect_alert(&err.unwrap_err(), SSL_AD_DECODE_ERROR);
        let (_, err) = alert(&mut c, &[ALERT_FATAL, SSL_AD_BAD_RECORD_MAC]);
        let err = err.unwrap_err();
        let remote = err.as_alert().unwrap();
        assert!(remote.remote && remote.alert == SSL_AD_BAD_RECORD_MAC, "remote alert: {err}");
        assert_eq!(alert(&mut c, &[ALERT_WARNING, SSL_AD_CLOSE_NOTIFY]).1, Err(Error::Eof));
        assert_eq!(open_err(&mut c, &[]), Error::Eof, "missing EOF after close_notify");
    }
}

#[test]
fn test_handshake_record_boundaries() {
    let mut c = record_conn(0x1301);
    let b = seal_for_test(&mut c, RECORD_APPLICATION_DATA, &[1]);
    c.hs_buf = vec![MT_NEW_SESSION_TICKET, 0, 0, 2, 1];
    expect_alert(&open_err(&mut c, &b), SSL_AD_UNEXPECTED_MESSAGE);
    c.hs_buf = vec![MT_NEW_SESSION_TICKET, 1, 144, 1];
    expect_alert(&c.can_accept_handshake_data(&mut 0).unwrap_err(), SSL_AD_ILLEGAL_PARAMETER);
    c.hs_buf = vec![MT_NEW_SESSION_TICKET, 1, 144, 0];
    assert_eq!(c.can_accept_handshake_data(&mut 0), Ok(()));
    c.hs_buf = vec![MT_KEY_UPDATE, 0, 0, 1, 1, MT_KEY_UPDATE];
    assert!(c.get_message().is_some(), "missing KeyUpdate");
    let result = c.set_read_state(EncryptionApplication, AeadContext::default(), &[]);
    expect_alert(&result.unwrap_err(), SSL_AD_UNEXPECTED_MESSAGE);
    c.next_message(None);
    assert_eq!(c.hs_buf, [MT_KEY_UPDATE], "discarded fragment");
    let mut c = record_conn(0xc02f);
    let result = c.do_post_handshake(&message_for_test(MT_HELLO_REQUEST, &[]));
    expect_alert(&result.unwrap_err(), SSL_AD_NO_RENEGOTIATION);
    let result = c.do_post_handshake(&message_for_test(MT_HELLO_REQUEST, &[1]));
    expect_alert(&result.unwrap_err(), SSL_AD_DECODE_ERROR);
    c.hs_buf = vec![MT_HELLO_REQUEST, 0, 0, 1];
    expect_alert(&c.can_accept_handshake_data(&mut 0).unwrap_err(), SSL_AD_ILLEGAL_PARAMETER);
}

#[test]
fn test_key_update_limits() {
    let mut c = record_conn(0x1301);
    let bodies: [&[u8]; 3] = [&[], &[0, 1], &[2]];
    for body in bodies {
        let err = c.do_post_handshake(&message_for_test(MT_KEY_UPDATE, body)).unwrap_err();
        expect_alert(&err, SSL_AD_DECODE_ERROR);
    }
    let mut c = record_conn(0x1301);
    let (mut read, mut write) = (c.read_secret.to_vec(), c.write_secret.to_vec());
    for i in 0..MAX_KEY_UPDATES {
        assert_eq!(c.do_post_handshake(&message_for_test(MT_KEY_UPDATE, &[1])), Ok(()), "update {i}");
        assert!(c.key_update_pending && read[..] != c.read_secret[..], "update {i} invalid key transition");
        assert_eq!(write[..] == c.write_secret[..], i > 0, "update {i} invalid key transition");
        (read, write) = (c.read_secret.to_vec(), c.write_secret.to_vec());
    }
    for (typ, body) in [(MT_KEY_UPDATE, &[0][..]), (MT_HELLO_REQUEST, &[])] {
        let err = c.do_post_handshake(&message_for_test(typ, body)).unwrap_err();
        expect_alert(&err, SSL_AD_UNEXPECTED_MESSAGE);
    }
    let mut peer = record_conn(0x1301);
    let mut flight = c.pending_flight.clone();
    let (typ, body, n, status, err) = peer.open_record(&mut 0, &mut flight);
    assert_eq!((typ, n, status, err), (RECORD_HANDSHAKE, flight.len(), OpenRecordSuccess, Ok(())));
    assert_eq!(flight[body], [MT_KEY_UPDATE, 0, 0, 1, 0], "invalid reply");
}

// Go also checks that the messages are views of a buffer that is reused. Here they are copies.
#[test]
fn test_handshake_buffer_lifetime() {
    let mut c = test_client_connection(&TestOptions::default(), None, None);
    c.version = TLS13;
    let first = handshake_message(MT_CERTIFICATE, &[&[1, 2, 3]]);
    let second = handshake_message(MT_CERTIFICATE_VERIFY, &[&[4]]);
    let hs = c.hs.take().unwrap();
    c.append_handshake_data(&first[..2]);
    assert!(c.get_message().is_none(), "accepted a partial handshake header");
    c.append_handshake_data(&first[2..]);
    c.append_handshake_data(&second);
    let msg = c.get_message().unwrap();
    assert_eq!(msg.raw, first);
    assert_eq!(msg.body().data(), [1, 2, 3]);
    assert!(c.has_unprocessed_handshake_data(), "not tracking the next message");
    c.next_message(Some(&hs));
    assert_eq!(c.hs_buf, second, "next message was not moved to the beginning");
    assert!(!c.has_message);
    c.next_message(Some(&hs));
    assert!(c.hs_buf.is_empty() && c.hs_buf.capacity() != 0, "lost the handshake buffer between messages");
    c.append_handshake_data(&second);
    c.next_message(Some(&hs));
    c.on_handshake_complete();
    assert_eq!(c.hs_buf.capacity(), 0, "retained handshake buffer");
    c.append_handshake_data(&handshake_message(MT_KEY_UPDATE, &[&[0]]));
    c.next_message(None);
    assert_eq!(c.hs_buf.capacity(), 0, "retained post-handshake buffer");
}

#[test]
fn test_handshake_requires_transcript() {
    let mut c = test_client_connection(&TestOptions::default(), None, None);
    let mut h = c.hs.take().unwrap();
    h.new_session =
        Some(Session { version: TLS12, suite: get_cipher_by_value(0xc02f), ..Default::default() });
    assert!(!h.record_handshake_hashes_for_channel_id(&c), "recorded a missing handshake digest");
    assert_eq!(h.send_finished(&mut c), Err(ERR_R_INTERNAL_ERROR.into()));
    assert!(
        c.previous_client_finished.is_empty() && c.pending_hs_data.is_empty() && c.pending_flight.is_empty(),
        "queued Finished without a handshake digest"
    );
    h.extended_master_secret = true;
    let secret = h.generate_master_secret(&c, &[1]);
    assert!(secret.is_none(), "derived an extended master secret without a handshake digest");
    assert!(
        !h.derive_early_secret()
            && !h.derive_handshake_secrets()
            && !h.derive_application_secrets(&mut c)
            && !h.derive_resumption_secret()
            && h.tls13_finished_mac(true).is_none(),
        "derived TLS 1.3 secrets without a handshake digest"
    );
    let mut input = Vec::new();
    assert!(
        !h.cert_verify_signature_input(&mut input),
        "constructed CertificateVerify input without a handshake digest"
    );
}

// Go also checks that the secrets are copies, which the types guarantee here.
#[test]
fn test_tls13_traffic_key_ownership() {
    for id in [0x1301, 0x1302, 0x1303] {
        for quic in [false, true] {
            let mut c = record_conn(id);
            if quic {
                c.quic = Some(Rc::new(QuicTestCallbacks::default()));
            }
            let established = c.established.clone().unwrap();
            let secret = vec![0xa1; digest::size(established.digest())];
            for direction in [Direction::Seal, Direction::Open] {
                assert_eq!(c.set_traffic_key(EncryptionApplication, direction, &established, &secret), Ok(()));
            }
            assert!(c.read_secret[..] == secret[..] && c.write_secret[..] == secret[..]);
        }
    }
}

#[test]
fn test_handshake_error_restored() {
    let config = Config { min_version: TLS13, max_version: TLS12, ..Default::default() };
    let mut c = test_client_connection(&TestOptions { config, ..Default::default() }, None, None);
    let result = c.do_handshake();
    assert!(result.is_err() && c.hs.as_ref().unwrap().wait == HsError, "initial handshake: {result:?}");
    assert_eq!(c.do_handshake(), result);
}

#[test]
fn test_seal_scatter_rejects_short_output() {
    let mut contexts =
        [AeadContext::default(), record_conn(0xc02f).0.write_aead, record_conn(0x1301).0.write_aead];
    for a in &mut contexts {
        let size = a.ciphertext_len(5, 0).unwrap();
        let mut out = vec![0x54; size - 1];
        assert!(a.seal_scatter(&mut out, 23, TLS12, 0, &[], b"hello", &[]).is_err());
        assert_eq!(out, vec![0x54; size - 1]);
    }
}

#[test]
fn test_alert_desc_string_long() {
    for (code, want) in [
        (0, "close notify"),
        (10, "unexpected_message"),
        (21, "decryption failed"),
        (48, "unknown CA"),
        (90, "user canceled"),
        (115, "unknown PSK identity"),
        (121, "ECH required"),
        (255, "unknown"),
    ] {
        assert_eq!(alert_desc_string_long(code), want, "alert {code}");
    }
}

#[test]
fn test_unexpected_handshake_message() {
    type Read = fn(&mut Handshake, &mut Connection) -> Result<HsWait, Error>;
    let cases: [(Read, u8); 5] = [
        (Handshake::do_read_server_hello_done, MT_SERVER_HELLO_DONE),
        (Handshake::get_finished, MT_FINISHED),
        (Handshake::do_read_encrypted_extensions, MT_ENCRYPTED_EXTENSIONS),
        (Handshake::do_read_server_certificate_tls13, MT_CERTIFICATE),
        (Handshake::do_read_server_finished_tls13, MT_FINISHED),
    ];
    for (read, want) in cases {
        let mut c = test_client_connection(&TestOptions::default(), None, None);
        c.hs_buf = vec![MT_SERVER_HELLO, 0, 0, 0];
        let mut h = c.hs.take().unwrap();
        let err = read(&mut h, &mut c).unwrap_err();
        expect_alert(&err, SSL_AD_UNEXPECTED_MESSAGE);
        assert!(
            c.has_message && c.hs_buf.len() == 4,
            "expected type {want}: unexpected message was consumed"
        );
        let want = format!("UNEXPECTED_MESSAGE: got type {MT_SERVER_HELLO}, wanted type {want}");
        assert_eq!(err.as_alert().unwrap().err.to_string(), want);
    }
}

#[test]
fn test_seal_record_output_bounds() {
    for id in client_cipher_ids(true, false) {
        let mut c = record_conn(id);
        let in_ = b"sample";
        let exact = seal_for_test(&mut c, RECORD_HANDSHAKE, in_).len();
        let mut out = vec![0x64; exact + 1];
        let seq = c.write_seq;
        assert!(c.seal_record(&mut out[..exact - 1], RECORD_HANDSHAKE, in_).is_err());
        assert!(out.iter().all(|&b| b == 0x64) && c.write_seq == seq, "{id:04x}: short output was modified");
        assert_eq!(c.seal_record(&mut out, RECORD_HANDSHAKE, in_), Ok(exact), "{id:04x}");
        assert!(out[exact] == 0x64 && c.write_seq == seq + 1, "{id:04x}");
    }
}

// Go rotates the keys and then uses the previous contexts, which it has copied before. Here the
// context has a single owner, so the new one is swapped out for a moment instead.
#[test]
fn test_traffic_key_context_lifetime() {
    for id in [0x1301, 0x1302] {
        let mut c = record_conn(id);
        let msg = b"application data";
        let mut before = seal_for_test(&mut c, RECORD_APPLICATION_DATA, msg);
        let mut prior_read = record_conn(id).0.read_aead;
        std::mem::swap(&mut prior_read, &mut c.read_aead);
        for direction in [Direction::Open, Direction::Seal] {
            assert_eq!(c.rotate_traffic_key(direction), Ok(()));
        }
        assert_eq!((c.read_seq, c.write_seq), (0, 0), "new traffic key retained a sequence number");
        // The detached flight still belongs to the old key.
        let (header, body) = before.split_at_mut(RECORD_HEADER_LENGTH);
        let range = prior_read.open(RECORD_APPLICATION_DATA, TLS12, 0, header, body).unwrap();
        assert_eq!(body[range], [&msg[..], &[RECORD_APPLICATION_DATA]].concat());
        let mut after = seal_for_test(&mut c, RECORD_APPLICATION_DATA, msg);
        let (_, got, _, status, err) = c.open_record(&mut 0, &mut after);
        assert_eq!((&after[got], status, err), (&msg[..], OpenRecordSuccess, Ok(())));
    }

    // The key must remember that it already sealed sequence number zero.
    let mut c = record_conn(0x1301);
    let mut before = seal_for_test(&mut c, RECORD_APPLICATION_DATA, b"application data");
    let (header, body) = before.split_at_mut(RECORD_HEADER_LENGTH);
    let extra = [RECORD_APPLICATION_DATA];
    let result =
        c.write_aead.seal_scatter(body, RECORD_APPLICATION_DATA, TLS12, 0, header, b"application data", &extra);
    assert!(result.is_err(), "old write key lost nonce state");
    assert!(body.iter().all(|&b| b == 0), "retained failed output");
}

#[test]
fn test_invalid_aead_key_lengths() {
    for id in [0xc013, 0xc014, 0xc02f, 0xc030, 0xcca8] {
        let suite = get_cipher_by_value(id).unwrap();
        let (a, mac_len, iv_len) = suite.get_evp_aead(TLS12);
        let key_len = a.unwrap().key_length() - mac_len;
        for (key, mac, iv) in [
            (key_len - 1, mac_len, iv_len),
            (key_len + 1, mac_len, iv_len),
            (aead::MAX_KEY_LENGTH + 1, mac_len, iv_len),
            (key_len, mac_len + 1, iv_len),
            (key_len, mac_len, iv_len + 1),
        ] {
            let result = create_aead(Direction::Seal, TLS12, suite, &vec![0; key], &vec![0; mac], &vec![0; iv]);
            assert!(result.is_err(), "suite {id:04x} accepted lengths {key}, {mac}, {iv}");
        }
    }
}

#[test]
fn test_record_alert_output() {
    // tls_open_record writes out_type only on success. It sets out_alert
    // only for errors, including the explicit zero for a peer fatal alert.
    #[rustfmt::skip]
    let cases: [(&str, &[u8], OpenRecordResult, u8, u8, usize); 8] = [
        ("partial", &[RECORD_HANDSHAKE, 3], OpenRecordPartial, 0, 0xff, 5),
        ("partial body", &[RECORD_HANDSHAKE, 3, 3, 0, 4], OpenRecordPartial, 0, 0xff, 9),
        ("handshake", &[RECORD_HANDSHAKE, 3, 3, 0, 1, 0], OpenRecordSuccess, RECORD_HANDSHAKE, 0xff, 6),
        ("warning", &[RECORD_ALERT, 3, 3, 0, 2, ALERT_WARNING, SSL_AD_USER_CANCELLED], OpenRecordDiscard, 0, 0xff, 7),
        ("close", &[RECORD_ALERT, 3, 3, 0, 2, ALERT_WARNING, SSL_AD_CLOSE_NOTIFY], OpenRecordCloseNotify, 0, 0xff, 7),
        ("fatal", &[RECORD_ALERT, 3, 3, 0, 2, ALERT_FATAL, SSL_AD_HANDSHAKE_FAILURE], OpenRecordError, 0, 0, 7),
        ("version", &[RECORD_HANDSHAKE, 2, 0, 0, 0], OpenRecordError, 0, SSL_AD_PROTOCOL_VERSION, 0),
        ("short alert", &[RECORD_ALERT, 3, 3, 0, 1, ALERT_FATAL], OpenRecordError, 0, SSL_AD_DECODE_ERROR, 6),
    ];
    for (name, record, want_ret, want_typ, want_alert, consumed) in cases {
        let mut c = Connection::default();
        let mut alert = 0xff;
        let (typ, _, n, ret, err) = c.open_record(&mut alert, &mut record.to_vec());
        assert_eq!((typ, n, ret, alert), (want_typ, consumed, want_ret, want_alert), "{name}: {err:?}");
        if ret == OpenRecordError && alert != 0 {
            expect_alert(&err.unwrap_err(), alert);
        }
    }
}

#[test]
fn test_record_method_alerts() {
    type Open = fn(&mut Connection, &mut [u8]) -> (usize, OpenRecordResult, u8, Result<(), Error>);
    let app_data: Open = |c, b| {
        let (_, n, ret, alert, err) = c.ssl_open_app_data(b);
        (n, ret, alert, err)
    };
    #[rustfmt::skip]
    let cases: [(&str, Open, [u8; 6], u8); 4] = [
        ("handshake", Connection::ssl_open_handshake, [RECORD_APPLICATION_DATA, 3, 3, 0, 1, 1], SSL_AD_UNEXPECTED_MESSAGE),
        ("CCS type", Connection::ssl_open_change_cipher_spec, [RECORD_APPLICATION_DATA, 3, 3, 0, 1, 1], SSL_AD_UNEXPECTED_MESSAGE),
        ("CCS body", Connection::ssl_open_change_cipher_spec, [RECORD_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 2], SSL_AD_ILLEGAL_PARAMETER),
        ("app data", app_data, [RECORD_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1], SSL_AD_UNEXPECTED_MESSAGE),
    ];
    for (name, open, mut input, want_alert) in cases {
        let mut c = Connection::default();
        let (n, ret, alert, err) = open(&mut c, &mut input);
        assert_eq!((n, ret, alert), (input.len(), OpenRecordError, want_alert), "{name}: {err:?}");
        expect_alert(err.as_ref().unwrap_err(), want_alert);
        assert_eq!(open(&mut c, &mut input), (0, OpenRecordError, 0, err), "{name}: retry");
    }
}
