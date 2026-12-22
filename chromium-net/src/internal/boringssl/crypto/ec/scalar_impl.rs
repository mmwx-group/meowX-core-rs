// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/scalar.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh here. (scalar.rs is the
// translation of the Go file, which works on public big integers.)

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::internal::constant_time_declassify_w;

/// ec_bignum_to_scalar converts `input` to an `EcScalar`. It returns `None` if
/// `input` is out of range.
pub fn ec_bignum_to_scalar(group: &EcGroup, input: &BigNum) -> Option<EcScalar> {
    // Scalars, which are often secret, must be reduced modulo the order. Those
    // that are not will be discarded, so leaking the result of the comparison is
    // safe.
    let mut out = EcScalar::default();
    let width = group.order.n.width;
    if !bn_copy_words(&mut out.words[..width], input)
        || constant_time_declassify_w(bn_less_than_words(&out.words, &group.order.n.d, width)) == 0
    {
        return None;
    }
    Some(out)
}

/// ec_scalar_is_zero returns true if `a` is zero and false otherwise.
pub fn ec_scalar_is_zero(group: &EcGroup, a: &EcScalar) -> bool {
    let mut mask: BnUlong = 0;
    for i in 0..group.order.n.width {
        mask |= a.words[i];
    }
    mask == 0
}

/// ec_random_nonzero_scalar sets `out` to a uniformly selected random value from
/// 1 to order - 1. It returns true on success and false on error.
pub fn ec_random_nonzero_scalar(group: &EcGroup, out: &mut EcScalar) -> bool {
    bn_rand_range_words(&mut out.words, 1, &group.order.n.d, group.order.n.width)
}

/// ec_scalar_from_bytes deserializes `input` and stores the resulting scalar
/// over `group` to `out`. It returns true on success and false if `input` is
/// invalid.
pub fn ec_scalar_from_bytes(group: &EcGroup, out: &mut EcScalar, input: &[u8]) -> bool {
    if input.len() != bn_num_bytes(&group.order.n) as usize {
        return false;
    }

    let width = group.order.n.width;
    bn_big_endian_to_words(&mut out.words[..width], input);

    if bn_less_than_words(&out.words, &group.order.n.d, width) == 0 {
        return false;
    }

    true
}
