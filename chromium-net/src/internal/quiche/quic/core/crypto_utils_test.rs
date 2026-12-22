// Rust translation of internal/quiche/quic/core/crypto_utils_test.go (naiveproxy-go e610e492).

use super::quiche_data_test::{hex_encode, unhex};
use super::*;
use crate::internal::boringssl::crypto::chacha::{chacha20, AeadChaCha20Poly1305};
use crate::internal::boringssl::crypto::digest::new_sha256;
use crate::internal::boringssl::crypto::fipsmodule::aes::{
    aes_encrypt, aes_gcm_seal_in_place, aes_set_encrypt_key, AesKey, Gcm128Key,
};
use crate::internal::boringssl::crypto::fipsmodule::sha::sha256;

/// EncryptPacket into a separate output of the given size.
fn encrypt_packet(c: &PacketCrypter, pn: u64, ad: &[u8], plaintext: &[u8], output_size: usize) -> Option<Vec<u8>> {
    let mut output = vec![0u8; output_size.max(plaintext.len())];
    output[..plaintext.len()].copy_from_slice(plaintext);
    let n = c.encrypt_packet(pn, ad, &mut output, plaintext.len())?;
    output.truncate(n);
    Some(output)
}

fn decrypt_packet(c: &PacketCrypter, pn: u64, ad: &[u8], ciphertext: &[u8], output_size: usize) -> Option<Vec<u8>> {
    let mut output = vec![0u8; output_size];
    let n = c.decrypt_packet(pn, ad, ciphertext, &mut output)?;
    output.truncate(n);
    Some(output)
}

/// RFC 9001 A.1, A.2, A.3, A.4, A.5.
#[test]
fn test_initial_obfuscators() {
    let cid = ConnectionID::new(&unhex("8394c8f03e515708"));
    let (enc, dec) = create_initial_obfuscators(&cid).unwrap();
    assert_eq!(hex_encode(&enc.iv), "fa044b2f42a3fd3b46fb255c", "client IV");
    assert_eq!(hex_encode(&dec.iv), "0ac1493ca1905853b0bba03e", "server IV");
    let hp = enc.generate_header_protection_mask(&unhex("d1b1c98dd7689fb8ec11d242b123dc9b")).unwrap();
    assert_eq!(hex_encode(&hp[..5]), "437b9aec36", "client mask");
    let h = unhex("c1000000010008f067a5502a4262b50040750001");
    let c = unhex(
        "5a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f\
         5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73\
         cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850\
         abbdca3d20398c276456cbc42158407dd074ee",
    );
    let hp = dec.generate_header_protection_mask(&c[2..18]).unwrap();
    assert_eq!(hex_encode(&hp[..5]), "2ec0d8356a", "server mask");
    let expected = unhex(
        "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739\
         88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94\
         0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304",
    );
    assert_eq!(decrypt_packet(&dec, 1, &h, &c, c.len()), Some(expected), "server decrypt");
    let mut retry = unhex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
    let n = retry.len() - 16;
    assert!(validate_retry_integrity_tag(&cid, &retry[..n], &retry[n..]), "retry");
    retry[4] ^= 2;
    assert!(!validate_retry_integrity_tag(&cid, &retry[..n], &retry[n..]), "bad retry");
}

#[test]
fn test_cha_cha20_packet() {
    let secret = unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    let c = test_crypter(TLS_CHACHA20_POLY1305_SHA256, &secret).unwrap();
    assert_eq!(hex_encode(&c.iv), "e0459b3474bdd0e44a41c144");
    let next = c.generate_next_key_phase_secret(&secret).unwrap();
    assert_eq!(hex_encode(&next), "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9");
    let ad = unhex("4200bff4");
    let out = encrypt_packet(&c, 654360564, &ad, &[1], 17).unwrap();
    assert_eq!(hex_encode(&out), "655e5cd55c41f69080575d7999c25a5bfb");
    let hp = c.generate_header_protection_mask(&out[1..]).unwrap();
    assert_eq!(hex_encode(&hp[..5]), "aefefe7d03");
    assert_eq!(decrypt_packet(&c, 654360564, &ad, &out, 1), Some(vec![1]));
}

#[test]
fn test_packet_crypto() {
    for suite in [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256] {
        let n = if suite == TLS_AES_256_GCM_SHA384 { 48 } else { 32 };
        let secret = vec![1u8; n];
        let c = test_crypter(suite, &secret).unwrap();
        assert!(test_crypter(suite, &secret[..n - 1]).is_err(), "invalid secret");
        let msg = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ".repeat(39);
        let input = sha256(&msg);
        for pn in [0, 1, (1u64 << 32) + 1, (1 << 62) - 1] {
            let encrypted = encrypt_packet(&c, pn, &input, &msg, msg.len() + 16).expect("encrypt");
            assert!(decrypt_packet(&c, pn ^ 1, &input, &encrypted, msg.len()).is_none(), "wrong pn");
            assert_eq!(decrypt_packet(&c, pn, &input, &encrypted, msg.len()).as_ref(), Some(&msg), "decrypt");
        }
    }
}

pub(super) fn test_crypter(suite: u16, secret: &[u8]) -> Result<PacketCrypter, QuicError> {
    let mut c = create_from_cipher_suite(suite)?;
    c.initialize_crypter_secrets(secret)?;
    Ok(c)
}

#[test]
fn test_packet_crypto_boundaries() {
    assert!(create_from_cipher_suite(0xffff).is_err(), "accepted unsupported suite");
    assert!(hkdf_expand_label(new_sha256, &[1], "elevenbytes", 16).is_none(), "overlong HKDF label");
    for suite in [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256] {
        let mut c = create_from_cipher_suite(suite).unwrap();
        let secret = vec![0u8; (c.hash)().size()];
        c.initialize_crypter_secrets(&secret).unwrap();
        let (key_size, iv_size) = (c.get_key_size(), c.iv.len());
        assert!(
            c.set_key(&vec![0; key_size - 1]).is_err()
                && c.set_header_protection_key(&vec![0; key_size + 1]).is_err()
                && !c.set_iv(&vec![0; iv_size - 1]),
            "incorrect key length accepted"
        );
        assert!(
            c.max_plaintext_size(15) == 0 && c.max_plaintext_size(16) == 0 && c.max_plaintext_size(17) == 1,
            "max plaintext"
        );
        assert!(c.generate_header_protection_mask(&[0; HP_SAMPLE_LEN + 1]).is_none(), "oversized sample");
        let data = [0; HP_SAMPLE_LEN + 1];
        let mut reader = QuicDataReader::new(&data[..HP_SAMPLE_LEN - 1]);
        assert!(c.read_header_protection_mask(&mut reader).is_none(), "short sample");
        let mut reader = QuicDataReader::new(&data);
        assert!(
            c.read_header_protection_mask(&mut reader).is_some() && reader.bytes_remaining() == 1,
            "wrong sample read length"
        );
        assert!(encrypt_packet(&c, 1, &[], &[0], 16).is_none(), "short output on encrypt");
        let ciphertext = encrypt_packet(&c, 1, &[], &[0], 32).unwrap();
        assert_eq!(ciphertext.len(), 17, "returned ciphertext length");
        assert!(decrypt_packet(&c, 1, &[], &ciphertext, 0).is_none(), "short output on decrypt");
        assert!(decrypt_packet(&c, 1, &[], &ciphertext[..15], 0).is_none(), "short ciphertext");
        // Go decrypts into the ciphertext's own buffer here; the Rust output is always separate.
        assert_eq!(decrypt_packet(&c, 1, &[], &ciphertext, 1), Some(vec![0]));
    }
}

/// The packet and header protection of ring against the translated BoringSSL
/// primitives, with pseudorandom keys, samples and packets.
#[test]
fn test_packet_crypto_matches_translation() {
    let mut seed = [0u8; 32];
    let mut random = |n: usize| {
        let mut out = Vec::new();
        while out.len() < n {
            seed = sha256(&seed);
            out.extend_from_slice(&seed);
        }
        out.truncate(n);
        out
    };
    for suite in [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256] {
        let mut c = create_from_cipher_suite(suite).unwrap();
        assert!(c.generate_header_protection_mask(&[0; HP_SAMPLE_LEN]).is_none(), "mask without a key");
        for round in 0..200usize {
            let key = random(c.get_key_size());
            c.set_header_protection_key(&key).unwrap();
            let sample = random(HP_SAMPLE_LEN);
            let mut mask = [0u8; 16];
            if suite == TLS_CHACHA20_POLY1305_SHA256 {
                let counter = u32::from_le_bytes(sample[..4].try_into().unwrap());
                chacha20(&mut mask[..HP_MASK_LEN], &[0; HP_MASK_LEN], &key, &sample[4..], counter);
            } else {
                let mut aes = AesKey::default();
                assert!(aes_set_encrypt_key(&key, &mut aes));
                aes_encrypt(sample[..].try_into().unwrap(), &mut mask, &aes);
            }
            assert_eq!(c.generate_header_protection_mask(&sample).unwrap(), mask[..HP_MASK_LEN]);

            let key = random(c.get_key_size());
            c.set_key(&key).unwrap();
            assert!(c.set_iv(&random(12)));
            let (pn, ad, plaintext) = (round as u64 * 0x1_0000_0001, random(round % 47), random(round * 7));
            let mut want = plaintext.clone();
            want.resize(plaintext.len() + AUTH_TAG_SIZE, 0);
            let mut nonce = c.iv;
            nonce[4..].iter_mut().zip(pn.to_be_bytes()).for_each(|(n, b)| *n ^= b);
            if suite == TLS_CHACHA20_POLY1305_SHA256 {
                let aead = AeadChaCha20Poly1305::new(&key).unwrap();
                aead.seal_into_in_place(&mut want, &nonce, plaintext.len(), &ad).unwrap();
            } else {
                let (body, tag) = want.split_at_mut(plaintext.len());
                assert!(aes_gcm_seal_in_place(&Gcm128Key::new(&key).unwrap(), &nonce, &ad, body, tag));
            }
            let sealed = encrypt_packet(&c, pn, &ad, &plaintext, want.len()).unwrap();
            assert_eq!(sealed, want);
            assert_eq!(decrypt_packet(&c, pn, &ad, &sealed, plaintext.len()), Some(plaintext.clone()));
            // A forged packet leaves nothing of the plaintext behind.
            want[round * 7 / 2] ^= 1;
            let mut output = vec![0xff; plaintext.len()];
            assert!(c.decrypt_packet(pn, &ad, &want, &mut output).is_none());
            assert!(output.iter().all(|&b| b == 0));
        }
    }
}

/// Nanoseconds per packet. Run it with --release --ignored --nocapture.
#[test]
#[ignore = "benchmark"]
fn bench_packet_crypter() {
    fn median(mut run: impl FnMut()) -> f64 {
        let mut times: Vec<f64> = (0..31)
            .map(|_| {
                let start = std::time::Instant::now();
                (0..2000).for_each(|_| run());
                start.elapsed().as_nanos() as f64 / 2000.0
            })
            .collect();
        times.sort_by(f64::total_cmp);
        times[times.len() / 2]
    }
    for (name, suite, n) in [
        ("AES-128-GCM", TLS_AES_128_GCM_SHA256, 32),
        ("AES-256-GCM", TLS_AES_256_GCM_SHA384, 48),
        ("ChaCha20-Poly1305", TLS_CHACHA20_POLY1305_SHA256, 32),
    ] {
        let c = test_crypter(suite, &vec![1; n]).unwrap();
        let mut packet = [7u8; 1250];
        let mask = median(|| {
            std::hint::black_box(c.generate_header_protection_mask(std::hint::black_box(&[9; HP_SAMPLE_LEN])));
        });
        let seal = median(|| {
            c.encrypt_packet(1, &[0; 9], std::hint::black_box(&mut packet), 1234).unwrap();
        });
        let sealed = encrypt_packet(&c, 1, &[0; 9], &[7; 1234], 1250).unwrap();
        let open = median(|| {
            c.decrypt_packet(1, &[0; 9], std::hint::black_box(&sealed), &mut packet).unwrap();
        });
        println!("{name}: header mask {mask:.0} ns, seal {seal:.0} ns, open {open:.0} ns");
    }
}
