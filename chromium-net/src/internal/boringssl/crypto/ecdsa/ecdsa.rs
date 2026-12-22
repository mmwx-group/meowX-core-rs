// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/ecdsa/ecdsa.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package ecdsa parses and verifies ECDSA signatures.
//
// Go computes on `big.Int`, whose operations cannot fail. Their `bn_*`
// counterparts only fail for numbers that do not fit in memory, hence the
// assertions.

use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::ec;

pub(super) const MAX_FIXED_LEN: usize = 2 * ec::MAX_BYTES;

pub(super) fn digest_to_scalar(group: &ec::Group, digest: &[u8]) -> BigNum {
    let mut digest = digest;
    let order = &group.params().n;
    let num_bits = bn_num_bits(order) as usize;
    let num_bytes = (num_bits + 7) / 8;
    if digest.len() > num_bytes {
        digest = &digest[..num_bytes];
    }
    let mut out = BigNum::new();
    assert!(bn_bin2bn(digest, &mut out));
    if 8 * digest.len() > num_bits {
        let mut tmp = BigNum::new();
        assert!(bn_rshift(&mut tmp, &out, (8 - (num_bits & 7)) as i32));
        out = tmp;
    }
    if bn_cmp(&out, order) >= 0 {
        let mut tmp = BigNum::new();
        assert!(bn_sub(&mut tmp, &out, order));
        out = tmp;
    }
    out
}

// Go's `new(big.Int).ModInverse(a, order)` for `a` in [1, order). The order is
// prime, so this is a^(order-2), which is how C inverts scalars.
fn mod_inverse(group: &ec::Group, a: &BigNum) -> BigNum {
    let order = &group.params().n;
    let mut two = BigNum::new();
    let mut exponent = BigNum::new();
    let mut out = BigNum::new();
    assert!(
        bn_set_word(&mut two, 2)
            && bn_sub(&mut exponent, order, &two)
            && bn_mod_exp_mont(&mut out, a, &exponent, order, Some(&group.curve().order))
    );
    out
}

fn mod_mul(a: &BigNum, b: &BigNum, m: &BigNum) -> BigNum {
    let mut tmp = BigNum::new();
    let mut out = BigNum::new();
    assert!(bn_mul(&mut tmp, a, b) && bn_nnmod(&mut out, &tmp, m));
    out
}

// Only public data reaches this function. Scalar arithmetic uses `BigNum`,
// and the two point multiplications use the named-curve primitives.
fn verify_fixed_no_self_test(digest: &[u8], sig: &[u8], key: &ec::PublicKey) -> bool {
    let Some(group) = key.group else { return false };
    if key.x.is_none() || key.y.is_none() {
        return false;
    }
    let order = &group.params().n;
    let scalar_len = num_bytes(order);
    let mut r = BigNum::new();
    let mut s = BigNum::new();
    if sig.len() != 2 * scalar_len
        || !ec::scalar_from_bytes(group, &mut r, &sig[..scalar_len])
        || bn_is_zero(&r)
        || !ec::scalar_from_bytes(group, &mut s, &sig[scalar_len..])
        || bn_is_zero(&s)
    {
        return false;
    }
    let s_inv = mod_inverse(group, &s);
    let m = digest_to_scalar(group, digest);
    let u1 = mod_mul(&m, &s_inv, order);
    let u2 = mod_mul(&r, &s_inv, order);

    let Some((x, y)) = ec::point_mul_scalar_public(group, &u1, key, &u2) else {
        return false;
    };
    if !ec::cmp_x_coordinate(group, &x, &y, &r) {
        return false;
    }
    true
}

pub fn verify_fixed(digest: &[u8], sig: &[u8], key: &ec::PublicKey) -> bool {
    verify_fixed_no_self_test(digest, sig, key)
}
