// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/cmp.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::*;
use crate::internal::boringssl::crypto::internal::{
    constant_time_eq_w, constant_time_is_zero_w, constant_time_lt_w, constant_time_select_int, CryptoWord,
};

fn bn_cmp_words_consttime(a: &[BnUlong], b: &[BnUlong]) -> i32 {
    let mut ret: i32 = 0;
    // Process the common words in little-endian order.
    let min = if a.len() < b.len() { a.len() } else { b.len() };
    for i in 0..min {
        let eq = constant_time_eq_w(a[i], b[i]);
        let lt = constant_time_lt_w(a[i], b[i]);
        ret = constant_time_select_int(eq, ret, constant_time_select_int(lt, -1, 1));
    }

    // If `a` or `b` has non-zero words beyond `min`, they take precedence.
    if a.len() < b.len() {
        let mut mask: CryptoWord = 0;
        for i in a.len()..b.len() {
            mask |= b[i];
        }
        ret = constant_time_select_int(constant_time_is_zero_w(mask), ret, -1);
    } else if b.len() < a.len() {
        let mut mask: CryptoWord = 0;
        for i in b.len()..a.len() {
            mask |= a[i];
        }
        ret = constant_time_select_int(constant_time_is_zero_w(mask), ret, 1);
    }

    ret
}

/// BN_ucmp returns a value less than, equal to or greater than zero if the
/// absolute value of `a` is less than, equal to or greater than the absolute
/// value of `b`, respectively.
pub fn bn_ucmp(a: &BigNum, b: &BigNum) -> i32 {
    bn_cmp_words_consttime(&a.d[..a.width], &b.d[..b.width])
}

/// BN_cmp returns a value less than, equal to or greater than zero if `a` is
/// less than, equal to or greater than `b`, respectively.
pub fn bn_cmp(a: &BigNum, b: &BigNum) -> i32 {
    // We do not attempt to process the sign bit in constant time. Negative
    // `BIGNUM`s should never occur in crypto, only calculators.
    if a.neg != b.neg {
        if a.neg {
            return -1;
        }
        return 1;
    }

    let ret = bn_ucmp(a, b);
    if a.neg {
        -ret
    } else {
        ret
    }
}

/// bn_less_than_words returns one if `a` < `b` and zero otherwise, where `a`
/// and `b` both are `len` words long. It runs in constant time.
///
/// The result is a word rather than a `bool` because callers turn it into a mask
/// when it is secret.
pub fn bn_less_than_words(a: &[BnUlong], b: &[BnUlong], len: usize) -> CryptoWord {
    // `x < 0` on an `int` is its sign bit.
    (bn_cmp_words_consttime(&a[..len], &b[..len]) as u32 >> 31) as CryptoWord
}

/// BN_abs_is_word returns true if the absolute value of `bn` is `w` and false
/// otherwise.
pub fn bn_abs_is_word(bn: &BigNum, w: BnUlong) -> bool {
    if bn.width == 0 {
        return w == 0;
    }
    let mut mask = bn.d[0] ^ w;
    for i in 1..bn.width {
        mask |= bn.d[i];
    }
    mask == 0
}

pub fn bn_is_zero(bn: &BigNum) -> bool {
    bn_fits_in_words(bn, 0)
}

pub fn bn_is_odd(bn: &BigNum) -> bool {
    bn.width > 0 && (bn.d[0] & 1) == 1
}
