// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of the self-tests in BoringSSL crypto/fipsmodule/mlkem/mlkem.cc.inc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: the Go package only has reference_test.go. The tests after
// `test_decap_self_test` have no upstream counterpart.

use super::fips_known_values::*;
use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

#[test]
fn test_keygen_self_test() {
    let mut pub_key = [0u8; PUBLIC_KEY_BYTES];
    let mut r#priv = PrivateKey768::new();
    generate_key_external_seed(&mut pub_key, &mut r#priv, &TEST_ENTROPY);
    let mut cbb = CBB::default();
    cbb.init_fixed(vec![0; 2400]);
    assert!(marshal_private_key(&mut cbb, &r#priv));
    let mut priv_bytes = Vec::new();
    assert!(cbb.finish(&mut priv_bytes));
    assert!(priv_bytes == EXPECTED_PRIVATE_KEY_BYTES, "ML-KEM keygen private key");
    assert!(pub_key == EXPECTED_PUBLIC_KEY_BYTES, "ML-KEM keygen public key");
}

#[test]
fn test_encap_self_test() {
    let mut r#pub = PublicKey768::new();
    assert!(parse_public_key768(&mut r#pub, &mut CBS::new(&EXPECTED_PUBLIC_KEY_BYTES)));
    let mut ciphertext = [0u8; CIPHERTEXT_BYTES];
    let mut shared_secret = [0u8; SHARED_SECRET_BYTES];
    let entropy = TEST_ENTROPY[..ENCAP_ENTROPY].try_into().unwrap();
    encap768_external_entropy(&mut ciphertext, &mut shared_secret, &r#pub, entropy);
    assert!(ciphertext == EXPECTED_CIPHERTEXT, "ML-KEM encap ciphertext");
    assert_eq!(shared_secret, EXPECTED_SHARED_SECRET, "ML-KEM encap shared secret");
}

#[test]
fn test_decap_self_test() {
    let mut r#priv = PrivateKey768::new();
    assert!(parse_private_key(&mut r#priv, &mut CBS::new(&EXPECTED_PRIVATE_KEY_BYTES)));
    let mut shared_secret = [0u8; SHARED_SECRET_BYTES];
    assert!(decap768(&mut shared_secret, &EXPECTED_CIPHERTEXT, &r#priv));
    assert_eq!(shared_secret, EXPECTED_SHARED_SECRET, "ML-KEM decap shared secret");

    // The C test decapsulates the first bytes of the private key.
    assert!(decap768(&mut shared_secret, &EXPECTED_PRIVATE_KEY_BYTES[..CIPHERTEXT_BYTES], &r#priv));
    assert_eq!(
        shared_secret, EXPECTED_IMPLICIT_REJECTION_SHARED_SECRET,
        "ML-KEM decap implicit rejection shared secret"
    );
}

#[test]
fn test_round_trip() {
    for _ in 0..16 {
        let mut encoded = [0u8; PUBLIC_KEY_BYTES];
        let mut r#priv = PrivateKey768::new();
        generate_key768(&mut encoded, &mut r#priv);
        let mut r#pub = PublicKey768::new();
        assert!(parse_public_key768(&mut r#pub, &mut CBS::new(&encoded)));
        let mut ciphertext = [0u8; CIPHERTEXT_BYTES];
        let mut sent = [0u8; SHARED_SECRET_BYTES];
        encap768(&mut ciphertext, &mut sent, &r#pub);
        let mut received = [0u8; SHARED_SECRET_BYTES];
        assert!(decap768(&mut received, &ciphertext, &r#priv));
        assert_eq!(sent, received);
    }
}

#[test]
fn test_implicit_rejection() {
    let mut encoded = [0u8; PUBLIC_KEY_BYTES];
    let mut r#priv = PrivateKey768::new();
    generate_key768(&mut encoded, &mut r#priv);
    let mut r#pub = PublicKey768::new();
    assert!(parse_public_key768(&mut r#pub, &mut CBS::new(&encoded)));
    let mut ciphertext = [0u8; CIPHERTEXT_BYTES];
    let mut sent = [0u8; SHARED_SECRET_BYTES];
    encap768(&mut ciphertext, &mut sent, &r#pub);
    // Both halves of the ciphertext, and both ends of each.
    for i in [0, 1, COMPRESSED_VECTOR_SIZE - 1, COMPRESSED_VECTOR_SIZE, CIPHERTEXT_BYTES - 1] {
        for bit in [0x01, 0x80] {
            ciphertext[i] ^= bit;
            let mut received = [0u8; SHARED_SECRET_BYTES];
            assert!(decap768(&mut received, &ciphertext, &r#priv));
            assert_ne!(sent, received, "byte {i} bit {bit:#x}");
            // The rejection secret is J(fo_failure_secret || ciphertext).
            let mut failure_key = [0u8; SHARED_SECRET_BYTES];
            kdf(&mut failure_key, &r#priv.fo_failure_secret, &ciphertext);
            assert_eq!(received, failure_key, "byte {i} bit {bit:#x}");
            ciphertext[i] ^= bit;
        }
    }
    for wrong in [&ciphertext[..0], &ciphertext[1..], &[0; CIPHERTEXT_BYTES + 1]] {
        assert!(!decap768(&mut [0; SHARED_SECRET_BYTES], wrong, &r#priv));
    }
}

#[test]
fn test_invalid_public_key() {
    let parse = |encoded: &[u8]| parse_public_key768(&mut PublicKey768::new(), &mut CBS::new(encoded));
    let valid = EXPECTED_PUBLIC_KEY_BYTES;
    assert!(parse(&valid));
    // Wrong lengths.
    assert!(!parse(&[]));
    assert!(!parse(&valid[..PUBLIC_KEY_BYTES - 1]));
    assert!(!parse(&[&valid[..], &[0]].concat()));
    // Unreduced coefficients: every position, with PRIME itself and with 4095.
    for value in [PRIME, 4095] {
        for i in 0..RANK * DEGREE {
            let mut bad = valid;
            let b = i / 2 * 3;
            if i % 2 == 0 {
                bad[b] = value as u8;
                bad[b + 1] = bad[b + 1] & 0xf0 | (value >> 8) as u8;
            } else {
                bad[b + 1] = bad[b + 1] & 0x0f | (value << 4) as u8;
                bad[b + 2] = (value >> 4) as u8;
            }
            assert!(!parse(&bad), "coefficient {i} = {value}");
        }
    }
    // PRIME - 1 is the largest valid coefficient.
    let mut good = valid;
    good[0] = (PRIME - 1) as u8;
    good[1] = good[1] & 0xf0 | ((PRIME - 1) >> 8) as u8;
    assert!(parse(&good));
}

// Checks the Barrett and rounding shortcuts against plain integer arithmetic
// for every input.
#[test]
fn test_compress_decompress_exhaustive() {
    for bits in [1, DV, DU] {
        for x in 0..PRIME {
            // round(2^bits / PRIME * x) mod 2^bits
            let want = (((x as u32) << (bits + 1)) + PRIME as u32) / (2 * PRIME as u32) & ((1 << bits) - 1);
            assert_eq!(compress(x, bits) as u32, want, "compress({x}, {bits})");
        }
        for x in 0..1u16 << bits {
            // round(PRIME / 2^bits * x)
            let want = (x as u32 * PRIME as u32 * 2 + (1 << bits)) >> (bits + 1);
            assert_eq!(decompress(x, bits) as u32, want, "decompress({x}, {bits})");
        }
    }
}
