// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/felem.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh here. (felem.rs is the
// translation of the Go file, which works on public big integers.)

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::internal::{constant_time_is_zero_w, value_barrier_w};

pub fn ec_felem_one(group: &EcGroup) -> &EcFelem {
    // We reuse generator.z as a cache for 1 in the field.
    &group.generator.z
}

/// ec_bignum_to_felem converts `input` to an `EcFelem`. It returns `None` if
/// `input` is out of range.
pub fn ec_bignum_to_felem(group: &EcGroup, input: &BigNum) -> Option<EcFelem> {
    let mut bytes = [0u8; EC_MAX_BYTES];
    let len = bn_num_bytes(&group.field.n) as usize;
    debug_assert!(bytes.len() >= len);
    if bn_is_negative(input)
        || bn_cmp(input, &group.field.n) >= 0
        || !bn_bn2bin_padded(&mut bytes[..len], input)
    {
        return None;
    }

    ec_felem_from_bytes(group, &bytes[..len])
}

/// ec_felem_to_bignum converts `input` to a `BigNum`.
pub fn ec_felem_to_bignum(group: &EcGroup, input: &EcFelem) -> BigNum {
    let mut bytes = [0u8; EC_MAX_BYTES];
    let len = ec_felem_to_bytes(group, &mut bytes, input);
    let mut out = BigNum::new();
    // This only fails for numbers that do not fit in memory.
    assert!(bn_bin2bn(&bytes[..len], &mut out));
    out
}

/// ec_felem_to_bytes serializes `input` as a big-endian bytestring to the front
/// of `out` and returns the number of bytes written, which is
/// `bn_num_bytes(&group.field.n)` and at most `EC_MAX_BYTES`.
pub fn ec_felem_to_bytes(group: &EcGroup, out: &mut [u8], input: &EcFelem) -> usize {
    let tmp = ec_felem_from_montgomery(group, input);
    let len = bn_num_bytes(&group.field.n) as usize;
    bn_words_to_big_endian(&mut out[..len], &tmp.words[..group.field.n.width]);
    len
}

/// ec_felem_from_bytes deserializes `input` as a big-endian field element. It
/// returns `None` if `input` is invalid.
pub fn ec_felem_from_bytes(group: &EcGroup, input: &[u8]) -> Option<EcFelem> {
    if input.len() != bn_num_bytes(&group.field.n) as usize {
        return None;
    }

    let mut out = EcFelem::default();
    let width = group.field.n.width;
    bn_big_endian_to_words(&mut out.words[..width], input);
    if bn_less_than_words(&out.words, &group.field.n.d, width) == 0 {
        return None;
    }

    Some(ec_felem_to_montgomery(group, &out))
}

/// ec_felem_neg returns -`a`.
pub fn ec_felem_neg(group: &EcGroup, a: &EcFelem) -> EcFelem {
    // -a is zero if a is zero and p-a otherwise. Unlike C, hide the mask from the
    // compiler: LLVM otherwise turns the loop below into a branch on it.
    let mask = value_barrier_w(ec_felem_non_zero_mask(group, a));
    let mut out = EcFelem::default();
    let borrow = bn_sub_words(&mut out.words, &group.field.n.d, &a.words, group.field.n.width);
    debug_assert!(borrow == 0);
    let _ = borrow;
    for i in 0..group.field.n.width {
        out.words[i] &= mask;
    }
    out
}

/// ec_felem_add returns `a` + `b`.
pub fn ec_felem_add(group: &EcGroup, a: &EcFelem, b: &EcFelem) -> EcFelem {
    let mut out = EcFelem::default();
    let mut tmp = EcFelem::default();
    bn_mod_add_words(
        &mut out.words,
        &a.words,
        &b.words,
        &group.field.n.d,
        &mut tmp.words,
        group.field.n.width,
    );
    out
}

/// ec_felem_sub returns `a` - `b`.
pub fn ec_felem_sub(group: &EcGroup, a: &EcFelem, b: &EcFelem) -> EcFelem {
    let mut out = EcFelem::default();
    let mut tmp = EcFelem::default();
    bn_mod_sub_words(
        &mut out.words,
        &a.words,
        &b.words,
        &group.field.n.d,
        &mut tmp.words,
        group.field.n.width,
    );
    out
}

/// ec_felem_non_zero_mask returns all ones if `a` is non-zero and all zeros
/// otherwise.
pub fn ec_felem_non_zero_mask(group: &EcGroup, a: &EcFelem) -> BnUlong {
    let mut mask: BnUlong = 0;
    for i in 0..group.field.n.width {
        mask |= a.words[i];
    }
    !constant_time_is_zero_w(mask)
}

/// ec_felem_select, in constant time, returns `a` if `mask` is all ones and `b`
/// if `mask` is all zeros.
pub fn ec_felem_select(group: &EcGroup, mask: BnUlong, a: &EcFelem, b: &EcFelem) -> EcFelem {
    let mut out = EcFelem::default();
    bn_select_words(&mut out.words, mask, &a.words, &b.words, group.field.n.width);
    out
}

/// ec_felem_equal returns true if `a` and `b` are equal and false otherwise. The
/// comparison itself runs in constant time.
pub fn ec_felem_equal(group: &EcGroup, a: &EcFelem, b: &EcFelem) -> bool {
    // CRYPTO_memcmp on the words.
    let mut x: BnUlong = 0;
    for i in 0..group.field.n.width {
        x |= a.words[i] ^ b.words[i];
    }
    value_barrier_w(x) == 0
}

/// ec_felem_mul returns `a` * `b`.
pub fn ec_felem_mul(group: &EcGroup, a: &EcFelem, b: &EcFelem) -> EcFelem {
    let mut out = EcFelem::default();
    bn_mod_mul_montgomery_small(&mut out.words, &a.words, &b.words, group.field.n.width, &group.field);
    out
}

/// ec_felem_sqr returns `a`^2.
pub fn ec_felem_sqr(group: &EcGroup, a: &EcFelem) -> EcFelem {
    let mut out = EcFelem::default();
    bn_mod_mul_montgomery_small(&mut out.words, &a.words, &a.words, group.field.n.width, &group.field);
    out
}

/// ec_felem_to_montgomery returns `a` converted to Montgomery form.
pub fn ec_felem_to_montgomery(group: &EcGroup, a: &EcFelem) -> EcFelem {
    let mut out = EcFelem::default();
    bn_to_montgomery_small(&mut out.words, &a.words, group.field.n.width, &group.field);
    out
}

/// ec_felem_from_montgomery returns `a` converted from Montgomery form.
pub fn ec_felem_from_montgomery(group: &EcGroup, a: &EcFelem) -> EcFelem {
    let mut out = EcFelem::default();
    let width = group.field.n.width;
    bn_from_montgomery_small(&mut out.words[..width], &a.words[..width], &group.field);
    out
}
