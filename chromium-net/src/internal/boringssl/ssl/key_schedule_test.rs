// Rust-only file: naiveproxy-go checks t1_enc.go and tls13_enc.go through whole handshakes.
//
// The expected values come from the formulas in RFC 5246, RFC 7627, RFC 8446 and RFC 9849 on
// top of ring's hash, HMAC and AEAD.

use ring::{aead, digest, hmac};

use super::extensions_test::{ext_handshake, handshake_message};
use super::ssl_session_test::test_psk;
use super::*;
use crate::internal::boringssl::crypto::aead::Direction;

#[derive(Clone, Copy)]
struct Suite {
    id: u16,
    hmac: hmac::Algorithm,
    aead: &'static aead::Algorithm,
}

fn suites(ids: [u16; 3]) -> [Suite; 3] {
    [
        Suite { id: ids[0], hmac: hmac::HMAC_SHA256, aead: &aead::AES_128_GCM },
        Suite { id: ids[1], hmac: hmac::HMAC_SHA384, aead: &aead::AES_256_GCM },
        Suite { id: ids[2], hmac: hmac::HMAC_SHA256, aead: &aead::CHACHA20_POLY1305 },
    ]
}

impl Suite {
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(self.hmac, key), &parts.concat()).as_ref().to_vec()
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        digest::digest(self.hmac.digest_algorithm(), data).as_ref().to_vec()
    }

    /// HKDF-Extract.
    fn extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        self.mac(salt, &[ikm])
    }

    /// HKDF-Expand-Label for an output of at most one hash.
    fn expand(&self, secret: &[u8], label: &str, context: &[u8], n: usize) -> Vec<u8> {
        let length = (n as u16).to_be_bytes();
        let label = [b"tls13 ", label.as_bytes()].concat();
        let info: [&[u8]; 6] =
            [&length, &[label.len() as u8], &label, &[context.len() as u8], context, &[1]];
        self.mac(secret, &info)[..n].to_vec()
    }

    fn derive(&self, secret: &[u8], label: &str, messages: &[u8]) -> Vec<u8> {
        self.expand(secret, label, &self.hash(messages), secret.len())
    }

    /// The PRF of TLS 1.2.
    fn prf(&self, secret: &[u8], label: &str, seed: &[&[u8]], n: usize) -> Vec<u8> {
        let seed = [label.as_bytes(), &seed.concat()].concat();
        let (mut a, mut out) = (seed.clone(), Vec::new());
        while out.len() < n {
            a = self.mac(secret, &[&a]);
            out.extend(self.mac(secret, &[&a, &seed]));
        }
        out.truncate(n);
        out
    }

    fn open(&self, key: &[u8], nonce: &[u8], ad: &[u8], data: &[u8]) -> Vec<u8> {
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(self.aead, key).unwrap());
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce).unwrap();
        let mut data = data.to_vec();
        key.open_in_place(nonce, aead::Aad::from(ad), &mut data).unwrap().to_vec()
    }
}

/// `iv` XOR the sequence number.
fn xor_nonce(iv: &[u8], seq: u8) -> Vec<u8> {
    let mut nonce = iv.to_vec();
    *nonce.last_mut().unwrap() ^= seq;
    nonce
}

#[test]
fn test_tls13_key_schedule() {
    // The first secrets without a PSK are the same in every SHA-256 handshake (RFC 8448).
    let (_, mut h) = ext_handshake(TLS13);
    assert!(h.transcript.update(b"hello") && h.tls13_init_key_schedule(&[0; 32]));
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(hex(&h.secret), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");

    for suite in suites([0x1301, 0x1302, 0x1303]) {
        let (mut c, mut h) = ext_handshake(TLS13);
        h.new_cipher = get_cipher_by_value(suite.id);
        h.new_session_mut().suite = h.new_cipher;
        let n = h.new_cipher().handshake_digest().hash_func().map(|_| suite.hash(&[]).len()).unwrap();
        let (psk, shared) = (vec![7; n], [9; 32]);

        let mut messages = b"ClientHello".to_vec();
        assert!(h.transcript.update(&messages) && h.tls13_init_key_schedule(&psk));
        let early = suite.extract(&vec![0; n], &psk);
        assert_eq!(h.secret[..], early);
        assert!(h.derive_early_secret());
        assert_eq!(h.early_traffic_secret[..], suite.derive(&early, "c e traffic", &messages));

        messages.extend(b"ServerHello");
        assert!(h.transcript.update(b"ServerHello") && h.advance_key_schedule(&shared));
        let handshake = suite.extract(&suite.derive(&early, "derived", &[]), &shared);
        assert_eq!(h.secret[..], handshake);
        assert!(h.derive_handshake_secrets());
        let client_hs = suite.derive(&handshake, "c hs traffic", &messages);
        let server_hs = suite.derive(&handshake, "s hs traffic", &messages);
        assert_eq!(h.client_handshake_secret[..], client_hs);
        assert_eq!(h.server_handshake_secret[..], server_hs);

        messages.extend(b"CertificateVerify");
        assert!(h.transcript.update(b"CertificateVerify"));
        for (server, secret) in [(false, &client_hs), (true, &server_hs)] {
            let want = suite.mac(&suite.expand(secret, "finished", &[], n), &[&suite.hash(&messages)]);
            assert_eq!(h.tls13_finished_mac(server), Some(want), "server={server}");
        }

        assert!(h.advance_key_schedule(&vec![0; n]));
        let master = suite.extract(&suite.derive(&handshake, "derived", &[]), &vec![0; n]);
        assert!(h.derive_application_secrets(&mut c) && h.derive_resumption_secret());
        let client_ap = suite.derive(&master, "c ap traffic", &messages);
        assert_eq!(h.client_traffic_secret_0[..], client_ap);
        assert_eq!(h.server_traffic_secret_0[..], suite.derive(&master, "s ap traffic", &messages));
        assert_eq!(c.exporter_secret[..], suite.derive(&master, "exp master", &messages));
        assert_eq!(h.new_session().secret[..], suite.derive(&master, "res master", &messages));

        // Open the records of the first key and of the one after a KeyUpdate.
        let (level, session) = (EncryptionApplication, h.new_session());
        assert_eq!(c.set_traffic_key(level, Direction::Seal, session, &client_ap), Ok(()));
        c.established = h.new_session.take().map(std::rc::Rc::new);
        let mut secret = client_ap;
        for _ in 0..2 {
            let key = suite.expand(&secret, "key", &[], suite.aead.key_len());
            let iv = suite.expand(&secret, "iv", &[], 12);
            for seq in 0..2 {
                let mut record = [0; 64];
                let n = c.seal_record(&mut record, RECORD_HANDSHAKE, b"message").unwrap();
                let plain = suite.open(&key, &xor_nonce(&iv, seq), &record[..5], &record[5..n]);
                assert_eq!(plain, [b"message", &[RECORD_HANDSHAKE][..]].concat());
            }
            assert_eq!(c.rotate_traffic_key(Direction::Seal), Ok(()));
            secret = suite.expand(&secret, "traffic upd", &[], n);
            assert_eq!(c.write_secret[..], secret);
        }
    }
}

#[test]
fn test_psk_binder() {
    for suite in &suites([0x1301, 0x1302, 0x1303])[..2] {
        let session = Session { suite: get_cipher_by_value(suite.id), ..test_psk() };
        let hello = [5; 300];
        let prefix = b"message_hash and HelloRetryRequest";
        let mut transcript = Transcript::default();
        transcript.init();
        assert!(transcript.update(prefix) && transcript.init_hash(session.suite()));
        let binder_key = suite.derive(&suite.extract(&[], &session.secret), "res binder", &[]);
        // The secret is shorter than the hash of the second suite.
        let n = suite.hash(&[]).len();
        let binder_key = if binder_key.len() == n {
            binder_key
        } else {
            suite.expand(&suite.extract(&[], &session.secret), "res binder", &suite.hash(&[]), n)
        };
        let message = [&prefix[..], &handshake_message(MT_CLIENT_HELLO, &[&hello])[..4 + 300 - 35]].concat();
        let want = suite.mac(&suite.expand(&binder_key, "finished", &[], n), &[&suite.hash(&message)]);
        assert_eq!(transcript.psk_binder(&session, &hello, 35), Ok(want));
        assert!(transcript.psk_binder(&session, &hello, 301).is_err());
    }
}

#[test]
fn test_ech_accept_confirmation() {
    let suite = suites([0x1301, 0x1302, 0x1303])[1];
    let (random, prefix) = ([6; 32], b"ClientHelloInner");
    let mut transcript = Transcript::default();
    transcript.init();
    assert!(transcript.update(prefix) && transcript.init_hash(get_cipher_by_value(suite.id).unwrap()));
    let msg: Vec<u8> = (1..=90).collect();
    let offset = ech_confirmation_signal_hello_offset();
    assert_eq!(offset, 30);
    let mut zeroed = msg.clone();
    zeroed[offset..offset + 8].fill(0);
    let hash = suite.hash(&[prefix, &zeroed[..]].concat());
    let secret = suite.extract(&[0; 48], &random);
    for (is_hrr, label) in [(false, "ech accept confirmation"), (true, "hrr ech accept confirmation")] {
        let got = ech_accept_confirmation(&random, &transcript, is_hrr, &msg, offset);
        assert_eq!(got, Some(suite.expand(&secret, label, &hash, 8)));
    }
    for bad in [0, 3, 83, 90, 91] {
        assert_eq!(ech_accept_confirmation(&random, &transcript, false, &msg, bad), None, "offset {bad}");
    }
    assert!(ech_accept_confirmation(&random, &transcript, false, &msg, 82).is_some());
}

#[test]
fn test_tls12_key_block() {
    for suite in suites([0xc02f, 0xc030, 0xcca8]) {
        let (mut c, mut h) = ext_handshake(TLS12);
        (c.client_random, c.server_random) = ([1; 32], [2; 32]);
        h.new_cipher = get_cipher_by_value(suite.id);
        let premaster = [3; 32];
        let messages = b"ClientHello to ClientKeyExchange";
        assert!(h.transcript.update(messages) && h.transcript.init_hash(h.new_cipher()));
        h.extended_master_secret = false;
        let master = h.generate_master_secret(&c, &premaster).unwrap();
        assert_eq!(master[..], suite.prf(&premaster, "master secret", &[&[1; 32], &[2; 32]], 48));
        h.extended_master_secret = true;
        let master = h.generate_master_secret(&c, &premaster).unwrap();
        let want = suite.prf(&premaster, "extended master secret", &[&suite.hash(messages)], 48);
        assert_eq!(master[..], want);
        for (from_server, label) in [(false, "client finished"), (true, "server finished")] {
            let want = suite.prf(&master, label, &[&suite.hash(messages)], 12);
            assert_eq!(h.transcript.get_finished_mac(&master, from_server), Some(want));
        }

        let new_cipher = h.new_cipher;
        let session = h.new_session_mut();
        (session.suite, session.secret) = (new_cipher, master);
        assert_eq!(h.change_cipher_state(&mut c, Direction::Seal), Ok(()));
        let (key_len, chacha) = (suite.aead.key_len(), suite.id == 0xcca8);
        let iv_len = if chacha { 12 } else { 4 };
        let master = &h.new_session().secret;
        let block = suite.prf(master, "key expansion", &[&[2; 32], &[1; 32]], 2 * (key_len + iv_len));
        assert_eq!(h.key_block[..], block);
        let iv = &block[2 * key_len..2 * key_len + iv_len];
        for seq in 0..2 {
            let mut record = [0; 64];
            let n = c.seal_record(&mut record, RECORD_APPLICATION_DATA, b"message").unwrap();
            let ad = [0, 0, 0, 0, 0, 0, 0, seq, RECORD_APPLICATION_DATA, 3, 3, 0, 7];
            let (nonce, body) = if chacha {
                (xor_nonce(iv, seq), &record[5..n])
            } else {
                ([iv, &record[5..13]].concat(), &record[13..n])
            };
            assert_eq!(suite.open(&block[..key_len], &nonce, &ad, body), b"message");
        }
    }
}
