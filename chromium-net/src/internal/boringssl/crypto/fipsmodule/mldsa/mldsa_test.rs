// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of the verification self-test in BoringSSL crypto/fipsmodule/mldsa/mldsa.cc.inc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: the Go package has no tests. The tests after `test_verify_self_test`
// have no upstream counterpart.

use super::fips_known_values::*;
use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

fn parse(encoded: &[u8], k: usize) -> Option<PublicKey> {
    let mut r#pub = PublicKey::new();
    let mut cbs = CBS::new(encoded);
    if !parse_public_key(&mut r#pub, &mut cbs, k) {
        return None;
    }
    assert_eq!(cbs.len(), 0);
    Some(r#pub)
}

struct Vector {
    k: usize,
    public_key: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    let mut out: Vec<Vector> = Vec::new();
    for line in include_str!("testdata/mldsa_verify_tests.txt").lines() {
        let Some((key, value)) = line.split_once(" =") else {
            continue;
        };
        let value = value.trim();
        if key == "Algorithm" {
            let k = match value {
                "ML-DSA-44" => 4,
                "ML-DSA-65" => 6,
                "ML-DSA-87" => 8,
                _ => panic!("{value}"),
            };
            let empty = Vec::new;
            out.push(Vector { k, public_key: empty(), message: empty(), context: empty(), signature: empty() });
            continue;
        }
        let v = out.last_mut().unwrap();
        let bytes = (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect();
        match key {
            "PublicKey" => v.public_key = bytes,
            "Message" => v.message = bytes,
            "Context" => v.context = bytes,
            "Signature" => v.signature = bytes,
            _ => panic!("{key}"),
        }
    }
    out
}

#[test]
fn test_verify_self_test() {
    let r#pub = parse(&SIGN_PUBLIC_KEY, 6).unwrap();
    // The self-tests call the internal functions, without a context prefix.
    for (signature, message) in [
        (&EXPECTED_VERIFY_SIGNATURE, [1, 0, 0, 0]),
        (&EXPECTED_CASE1_SIGNATURE, [0, 0, 0, 0]),
        (&EXPECTED_CASE2_SIGNATURE, [123, 0, 0, 0]),
    ] {
        assert!(PARAMS_65.verify_internal_no_self_test(&r#pub, signature, &message, &[], &[]));
        assert!(!PARAMS_65.verify_internal_no_self_test(&r#pub, signature, &[2, 0, 0, 0], &[], &[]));
        // The public entry point adds the prefix of FIPS 204, Algorithm 3.
        assert!(!verify(&r#pub, signature, &message, &[]));
    }
}

#[test]
fn test_verify_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 9);
    for (i, v) in vectors.iter().enumerate() {
        let r#pub = parse(&v.public_key, v.k).unwrap();
        assert!(verify(&r#pub, &v.signature, &v.message, &v.context), "vector {i}");

        // Flip one bit of the signature: in c_tilde, all over z, and in the hints.
        let n = v.signature.len();
        for at in (0..n).step_by(n / 12).chain(n - 12..n) {
            let mut bad = v.signature.clone();
            bad[at] ^= 1 << (at % 8);
            assert!(!verify(&r#pub, &bad, &v.message, &v.context), "vector {i} signature byte {at}");
        }
        // Flip one bit of the message or the context, or move the boundary.
        for at in 0..v.message.len().min(3) {
            let mut bad = v.message.clone();
            bad[at] ^= 0x10;
            assert!(!verify(&r#pub, &v.signature, &bad, &v.context), "vector {i} message byte {at}");
        }
        assert!(!verify(&r#pub, &v.signature, &[&v.message[..], &[0]].concat(), &v.context), "vector {i}");
        if v.context.is_empty() {
            assert!(!verify(&r#pub, &v.signature, &v.message, &[0]), "vector {i}");
        } else {
            assert!(!verify(&r#pub, &v.signature, &v.message, &v.context[1..]), "vector {i}");
            assert!(!verify(&r#pub, &v.signature, &v.message, &[]), "vector {i}");
        }
        // Flip one bit of the public key: in rho, and all over t1.
        let n = v.public_key.len();
        for at in (0..n).step_by(n / 8).chain([n - 1]) {
            let mut bad = v.public_key.clone();
            bad[at] ^= 1 << (at % 8);
            let bad = parse(&bad, v.k).unwrap();
            assert!(!verify(&bad, &v.signature, &v.message, &v.context), "vector {i} public key byte {at}");
        }
        // Lengths.
        assert!(!verify(&r#pub, &v.signature[1..], &v.message, &v.context));
        assert!(!verify(&r#pub, &[&v.signature[..], &[0]].concat(), &v.message, &v.context));
        assert!(!verify(&r#pub, &[], &v.message, &v.context));
        assert!(!verify(&r#pub, &v.signature, &v.message, &[0; 256]));
        assert!(!verify(&PublicKey::new(), &v.signature, &v.message, &v.context));
    }
}

#[test]
fn test_public_key_encoding() {
    for (k, len, signature_len) in [
        (4, PUBLIC_KEY_BYTES_44, SIGNATURE_BYTES_44),
        (6, PUBLIC_KEY_BYTES_65, SIGNATURE_BYTES_65),
        (8, PUBLIC_KEY_BYTES_87, SIGNATURE_BYTES_87),
    ] {
        let v = vectors().into_iter().find(|v| v.k == k).unwrap();
        assert_eq!((v.public_key.len(), v.signature.len()), (len, signature_len));
        let mut cbb = CBB::default();
        assert!(cbb.init(0) && marshal_public_key(&mut cbb, &parse(&v.public_key, k).unwrap()));
        let mut encoded = Vec::new();
        assert!(cbb.finish(&mut encoded));
        assert!(encoded == v.public_key);

        assert!(parse(&v.public_key[..len - 1], k).is_none());
        assert!(parse(&v.public_key[..31], k).is_none());
        assert!(parse(&[&v.public_key[..], &[0]].concat(), k).is_none());
        for wrong in [0, 5, 7, 9].into_iter().chain([4, 6, 8].into_iter().filter(|&other| other != k)) {
            assert!(parse(&v.public_key, wrong).is_none());
        }
    }
    assert!(parse(&EXPECTED_PUBLIC_KEY, 6).is_some());
}

// The hint encoding must be canonical, or signatures would be malleable.
#[test]
fn test_hint_bit_unpack() {
    let p = &PARAMS_65;
    let mut h = vec![[0u32; DEGREE]; p.k];
    let mut unpack = |positions: &[u8], limits: [u8; 6]| {
        let mut r#in = vec![0u8; p.omega + p.k];
        r#in[..positions.len()].copy_from_slice(positions);
        r#in[p.omega..].copy_from_slice(&limits);
        p.hint_bit_unpack(&mut h, &r#in).then(|| h.iter().flatten().sum::<u32>())
    };
    assert_eq!(unpack(&[], [0; 6]), Some(0));
    assert_eq!(unpack(&[0, 255, 7], [2, 2, 3, 3, 3, 3]), Some(3));
    // Positions restart with each polynomial.
    assert_eq!(unpack(&[9, 9], [1, 2, 2, 2, 2, 2]), Some(2));
    // Repeated or decreasing positions.
    assert_eq!(unpack(&[9, 9], [2; 6]), None);
    assert_eq!(unpack(&[9, 8], [2; 6]), None);
    // Decreasing limits, and a limit above omega.
    assert_eq!(unpack(&[1, 2], [2, 1, 2, 2, 2, 2]), None);
    assert_eq!(unpack(&[1], [1, 1, 1, 1, 1, 56]), None);
    // Nonzero padding.
    assert_eq!(unpack(&[1, 2], [1; 6]), None);
    // The largest hint.
    let positions: Vec<u8> = (0..55).collect();
    assert_eq!(unpack(&positions, [55; 6]), Some(55));
}

// Checks `high_bits` and `decompose` against the definitions in FIPS 204 for
// every input.
#[test]
fn test_decompose_exhaustive() {
    for p in [&PARAMS_44, &PARAMS_65] {
        let gamma2 = ((PRIME - 1) / p.gamma2_divisor) as i32;
        for r in 0..PRIME {
            // r0 = r mod+- (2 * gamma2)
            let mut r0 = r as i32 % (2 * gamma2);
            if r0 > gamma2 {
                r0 -= 2 * gamma2;
            }
            let mut r1 = (r as i32 - r0) / (2 * gamma2);
            if r as i32 - r0 == PRIME as i32 - 1 {
                (r1, r0) = (0, r0 - 1);
            }
            assert!(p.decompose(r) == (r1 as u32, r0), "{r}");
        }
    }
}

#[test]
fn test_vector_max() {
    let mut a = vec![[0u32; DEGREE]; 2];
    assert_eq!(vector_max(&a), 0);
    a[0][3] = 7;
    assert_eq!(vector_max(&a), 7);
    // PRIME - x stands for -x.
    a[1][255] = PRIME - 9;
    assert_eq!(vector_max(&a), 9);
    a[1][0] = (PRIME - 1) / 2;
    assert_eq!(vector_max(&a), (PRIME - 1) / 2);
    a[1][0] = (PRIME - 1) / 2 + 1;
    assert_eq!(vector_max(&a), (PRIME - 1) / 2);
}
