// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of the tests for crypto/ecdsa in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::ec;

static GROUPS: [&ec::Group; 3] = [&ec::P256, &ec::P384, &ec::P521];

fn word(v: BnUlong) -> BigNum {
    let mut out = BigNum::new();
    assert!(bn_set_word(&mut out, v));
    out
}

// 1 << n
fn bit(n: u32) -> BigNum {
    let mut out = BigNum::new();
    assert!(bn_set_bit(&mut out, n as i32));
    out
}

fn sub(a: &BigNum, b: &BigNum) -> BigNum {
    let mut out = BigNum::new();
    assert!(bn_sub(&mut out, a, b));
    out
}

#[test]
fn test_digest_to_scalar() {
    for group in GROUPS {
        let params = group.params();
        let got = digest_to_scalar(group, &[1, 2]);
        assert!(bn_cmp(&got, &word(258)) == 0, "{group:?}: short digest = {got:?}");
        let full = [0xff; 80];
        let want = sub(&sub(&bit(bn_num_bits(&params.n)), &word(1)), &params.n);
        let got = digest_to_scalar(group, &full);
        assert!(bn_cmp(&got, &want) == 0, "{group:?}: full digest = {got:x?}, want {want:x?}");
    }
}

#[test]
fn test_verify_fixed_scalars() {
    for group in GROUPS {
        let params = group.params();
        // With digest zero and r == s, the verification point equals the public key.
        let key = ec::PublicKey {
            group: Some(group),
            x: Some(params.gx.clone()),
            y: Some(params.gy.clone()),
            conv_form: 0,
        };
        let sig = Signature { r: params.gx.clone(), s: params.gx.clone() };
        let der = sig_to_bytes(&sig).unwrap();
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(
            verify(&[], &der, &key) && !verify(&[1], &der, &key) && !verify(&[], &trailing, &key),
            "{group:?}: DER verification or length check failed"
        );
        let scalar_len = (bn_num_bits(&params.n) as usize + 7) / 8;
        let mut fixed = vec![0u8; 2 * scalar_len];
        let fixed_len = fixed.len();
        let mut n = usize::MAX;
        assert!(!sig_to_fixed(&key, &mut fixed[..fixed_len - 1], &mut n, &sig) && n == usize::MAX);
        assert!(sig_to_fixed(&key, &mut fixed, &mut n, &sig) && n == fixed_len);
        assert!(
            verify_fixed(&[], &fixed, &key) && !verify_fixed(&[], &fixed[1..], &key),
            "{group:?}: fixed-length conversion or verification failed"
        );
        for offset in [0, scalar_len] {
            for invalid in [&BigNum::new(), &params.n] {
                let mut bad = fixed.clone();
                assert!(to_bin_padded(&mut bad[offset..offset + scalar_len], invalid));
                assert!(
                    !verify_fixed(&[], &bad, &key),
                    "{group:?}: invalid scalar {invalid:x?} at {offset} passed verification"
                );
            }
        }
    }
}

#[test]
fn test_ecdsa_size() {
    assert_eq!(size(&ec::PublicKey::default()), 0, "empty key returned signature size");
    for (group, want) in [(&ec::P256, 72), (&ec::P384, 104), (&ec::P521, 141)] {
        let key = ec::PublicKey { group: Some(group), ..Default::default() };
        assert_eq!(size(&key), want, "{group:?} signature size");
    }
    let max = usize::MAX;
    for n in [max, max / 2, max / 2 - (2 + der_len_len(max / 2))] {
        assert_eq!(sig_max_len(n), 0, "sizing overflow at {n}");
    }
}

#[test]
fn test_signature_encoding_order() {
    let key = ec::PublicKey { group: Some(&ec::P256), ..Default::default() };
    const WIDTH: usize = 32;
    let mut minus_one = word(1);
    bn_set_negative(&mut minus_one, true);
    for invalid in [minus_one, bit(8 * WIDTH as u32)] {
        let sig = Signature { r: word(1), s: invalid };
        let mut fixed = [0xa5u8; 2 * WIDTH];
        let mut want = fixed;
        assert!(to_bin_padded(&mut want[..WIDTH], &sig.r));
        let mut n = usize::MAX;
        assert!(
            !sig_to_fixed(&key, &mut fixed, &mut n, &sig) && n == usize::MAX && fixed == want,
            "second component {:?}: length {n}, output {fixed:x?}",
            sig.s
        );
        if bn_is_negative(&sig.s) {
            assert!(sig_to_bytes(&sig).is_none(), "negative component encoded");
        }
    }
}
