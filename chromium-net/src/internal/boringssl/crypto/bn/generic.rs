// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/generic.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

// This is the `BN_ULLONG` path of the C file, which covers both word sizes:
// `BnUllong` is `u128` on 64-bit targets and `u64` on 32-bit targets. (The
// `BN_UMULT_LOHI` path is only for MSVC, which has no 128-bit integer.)

use super::*;

#[inline(always)]
fn mul_add(r: &mut BnUlong, a: BnUlong, w: BnUlong, c: &mut BnUlong) {
    let t = (w as BnUllong) * (a as BnUllong) + (*r as BnUllong) + (*c as BnUllong);
    *r = t as BnUlong;
    *c = (t >> BN_BITS2) as BnUlong;
}

#[inline(always)]
fn mul(r: &mut BnUlong, a: BnUlong, w: BnUlong, c: &mut BnUlong) {
    let t = (w as BnUllong) * (a as BnUllong) + (*c as BnUllong);
    *r = t as BnUlong;
    *c = (t >> BN_BITS2) as BnUlong;
}

#[inline(always)]
fn sqr(r0: &mut BnUlong, r1: &mut BnUlong, a: BnUlong) {
    let t = (a as BnUllong) * (a as BnUllong);
    *r0 = t as BnUlong;
    *r1 = (t >> BN_BITS2) as BnUlong;
}

/// bn_mul_add_words multiples `ap` by `w`, adds the result to `rp`, and places
/// the result in `rp`. `ap` and `rp` must both be `num` words long. It returns
/// the carry word of the operation.
pub fn bn_mul_add_words(rp: &mut [BnUlong], ap: &[BnUlong], num: usize, w: BnUlong) -> BnUlong {
    let mut c1: BnUlong = 0;

    if num == 0 {
        return c1;
    }

    let mut rp = &mut rp[..num];
    let mut ap = &ap[..num];
    let mut num = num;
    while num & !3 != 0 {
        mul_add(&mut rp[0], ap[0], w, &mut c1);
        mul_add(&mut rp[1], ap[1], w, &mut c1);
        mul_add(&mut rp[2], ap[2], w, &mut c1);
        mul_add(&mut rp[3], ap[3], w, &mut c1);
        ap = &ap[4..];
        rp = &mut rp[4..];
        num -= 4;
    }

    while num != 0 {
        mul_add(&mut rp[0], ap[0], w, &mut c1);
        ap = &ap[1..];
        rp = &mut rp[1..];
        num -= 1;
    }

    c1
}

/// bn_mul_words multiples `ap` by `w` and places the result in `rp`. `ap` and
/// `rp` must both be `num` words long. It returns the carry word of the
/// operation.
pub fn bn_mul_words(rp: &mut [BnUlong], ap: &[BnUlong], num: usize, w: BnUlong) -> BnUlong {
    let mut c1: BnUlong = 0;

    if num == 0 {
        return c1;
    }

    let mut rp = &mut rp[..num];
    let mut ap = &ap[..num];
    let mut num = num;
    while num & !3 != 0 {
        mul(&mut rp[0], ap[0], w, &mut c1);
        mul(&mut rp[1], ap[1], w, &mut c1);
        mul(&mut rp[2], ap[2], w, &mut c1);
        mul(&mut rp[3], ap[3], w, &mut c1);
        ap = &ap[4..];
        rp = &mut rp[4..];
        num -= 4;
    }
    while num != 0 {
        mul(&mut rp[0], ap[0], w, &mut c1);
        ap = &ap[1..];
        rp = &mut rp[1..];
        num -= 1;
    }
    c1
}

/// bn_sqr_add_words computes `tmp` where `tmp[2*i]` and `tmp[2*i+1]` are
/// `a[i]`'s square, for all `i` up to `n`, and adds the result to `r`. If
/// the result does not fit in `2*n` words, the final carry bit is truncated.
/// `a` is an array of `n` words and `r` an array of `2*n` words.
///
/// This gives the contribution of the `a[i]*a[i]` terms when squaring `a`.
pub fn bn_sqr_add_words(r: &mut [BnUlong], a: &[BnUlong], n: usize) {
    if n == 0 {
        return;
    }

    let mut r = &mut r[..2 * n];
    let mut a = &a[..n];
    let mut n = n;
    let mut carry: BnUlong = 0;
    let (mut lo, mut hi): (BnUlong, BnUlong) = (0, 0);
    while n & !3 != 0 {
        sqr(&mut lo, &mut hi, a[0]);
        r[0] = crypto_addc_w(r[0], lo, carry, &mut carry);
        r[1] = crypto_addc_w(r[1], hi, carry, &mut carry);
        sqr(&mut lo, &mut hi, a[1]);
        r[2] = crypto_addc_w(r[2], lo, carry, &mut carry);
        r[3] = crypto_addc_w(r[3], hi, carry, &mut carry);
        sqr(&mut lo, &mut hi, a[2]);
        r[4] = crypto_addc_w(r[4], lo, carry, &mut carry);
        r[5] = crypto_addc_w(r[5], hi, carry, &mut carry);
        sqr(&mut lo, &mut hi, a[3]);
        r[6] = crypto_addc_w(r[6], lo, carry, &mut carry);
        r[7] = crypto_addc_w(r[7], hi, carry, &mut carry);
        a = &a[4..];
        r = &mut r[8..];
        n -= 4;
    }
    while n != 0 {
        sqr(&mut lo, &mut hi, a[0]);
        r[0] = crypto_addc_w(r[0], lo, carry, &mut carry);
        r[1] = crypto_addc_w(r[1], hi, carry, &mut carry);
        a = &a[1..];
        r = &mut r[2..];
        n -= 1;
    }
}

#[inline(always)]
fn mul_add_c(a: BnUlong, b: BnUlong, c0: &mut BnUlong, c1: &mut BnUlong, c2: &mut BnUlong) {
    let mut t = (a as BnUllong) * (b as BnUllong);
    t += *c0 as BnUllong; // no carry
    *c0 = t as BnUlong;
    let hi = (t >> BN_BITS2) as BnUlong;
    *c1 = c1.wrapping_add(hi);
    *c2 = c2.wrapping_add((*c1 < hi) as BnUlong);
}

#[inline(always)]
fn mul_add_c2(a: BnUlong, b: BnUlong, c0: &mut BnUlong, c1: &mut BnUlong, c2: &mut BnUlong) {
    let mut t = (a as BnUllong) * (b as BnUllong);
    let tt = t + *c0 as BnUllong; // no carry
    *c0 = tt as BnUlong;
    let mut hi = (tt >> BN_BITS2) as BnUlong;
    *c1 = c1.wrapping_add(hi);
    *c2 = c2.wrapping_add((*c1 < hi) as BnUlong);
    t += *c0 as BnUllong; // no carry
    *c0 = t as BnUlong;
    hi = (t >> BN_BITS2) as BnUlong;
    *c1 = c1.wrapping_add(hi);
    *c2 = c2.wrapping_add((*c1 < hi) as BnUlong);
}

#[inline(always)]
fn sqr_add_c(a: &[BnUlong], i: usize, c0: &mut BnUlong, c1: &mut BnUlong, c2: &mut BnUlong) {
    let mut t = (a[i] as BnUllong) * (a[i] as BnUllong);
    t += *c0 as BnUllong; // no carry
    *c0 = t as BnUlong;
    let hi = (t >> BN_BITS2) as BnUlong;
    *c1 = c1.wrapping_add(hi);
    *c2 = c2.wrapping_add((*c1 < hi) as BnUlong);
}

#[inline(always)]
fn sqr_add_c2(a: &[BnUlong], i: usize, j: usize, c0: &mut BnUlong, c1: &mut BnUlong, c2: &mut BnUlong) {
    mul_add_c2(a[i], a[j], c0, c1, c2)
}

/// bn_mul_comba8 sets `r` to the product of `a` and `b`.
pub fn bn_mul_comba8(r: &mut [BnUlong; 16], a: &[BnUlong; 8], b: &[BnUlong; 8]) {
    let (mut c1, mut c2, mut c3): (BnUlong, BnUlong, BnUlong);

    c1 = 0;
    c2 = 0;
    c3 = 0;
    mul_add_c(a[0], b[0], &mut c1, &mut c2, &mut c3);
    r[0] = c1;
    c1 = 0;
    mul_add_c(a[0], b[1], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[1], b[0], &mut c2, &mut c3, &mut c1);
    r[1] = c2;
    c2 = 0;
    mul_add_c(a[2], b[0], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[1], b[1], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[0], b[2], &mut c3, &mut c1, &mut c2);
    r[2] = c3;
    c3 = 0;
    mul_add_c(a[0], b[3], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[1], b[2], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[2], b[1], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[3], b[0], &mut c1, &mut c2, &mut c3);
    r[3] = c1;
    c1 = 0;
    mul_add_c(a[4], b[0], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[3], b[1], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[2], b[2], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[1], b[3], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[0], b[4], &mut c2, &mut c3, &mut c1);
    r[4] = c2;
    c2 = 0;
    mul_add_c(a[0], b[5], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[1], b[4], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[2], b[3], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[3], b[2], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[4], b[1], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[5], b[0], &mut c3, &mut c1, &mut c2);
    r[5] = c3;
    c3 = 0;
    mul_add_c(a[6], b[0], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[5], b[1], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[4], b[2], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[3], b[3], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[2], b[4], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[1], b[5], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[0], b[6], &mut c1, &mut c2, &mut c3);
    r[6] = c1;
    c1 = 0;
    mul_add_c(a[0], b[7], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[1], b[6], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[2], b[5], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[3], b[4], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[4], b[3], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[5], b[2], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[6], b[1], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[7], b[0], &mut c2, &mut c3, &mut c1);
    r[7] = c2;
    c2 = 0;
    mul_add_c(a[7], b[1], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[6], b[2], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[5], b[3], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[4], b[4], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[3], b[5], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[2], b[6], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[1], b[7], &mut c3, &mut c1, &mut c2);
    r[8] = c3;
    c3 = 0;
    mul_add_c(a[2], b[7], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[3], b[6], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[4], b[5], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[5], b[4], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[6], b[3], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[7], b[2], &mut c1, &mut c2, &mut c3);
    r[9] = c1;
    c1 = 0;
    mul_add_c(a[7], b[3], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[6], b[4], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[5], b[5], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[4], b[6], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[3], b[7], &mut c2, &mut c3, &mut c1);
    r[10] = c2;
    c2 = 0;
    mul_add_c(a[4], b[7], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[5], b[6], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[6], b[5], &mut c3, &mut c1, &mut c2);
    mul_add_c(a[7], b[4], &mut c3, &mut c1, &mut c2);
    r[11] = c3;
    c3 = 0;
    mul_add_c(a[7], b[5], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[6], b[6], &mut c1, &mut c2, &mut c3);
    mul_add_c(a[5], b[7], &mut c1, &mut c2, &mut c3);
    r[12] = c1;
    c1 = 0;
    mul_add_c(a[6], b[7], &mut c2, &mut c3, &mut c1);
    mul_add_c(a[7], b[6], &mut c2, &mut c3, &mut c1);
    r[13] = c2;
    c2 = 0;
    mul_add_c(a[7], b[7], &mut c3, &mut c1, &mut c2);
    r[14] = c3;
    r[15] = c1;
}

/// bn_sqr_comba8 sets `r` to `a`^2.
pub fn bn_sqr_comba8(r: &mut [BnUlong; 16], a: &[BnUlong; 8]) {
    let (mut c1, mut c2, mut c3): (BnUlong, BnUlong, BnUlong);

    c1 = 0;
    c2 = 0;
    c3 = 0;
    sqr_add_c(a, 0, &mut c1, &mut c2, &mut c3);
    r[0] = c1;
    c1 = 0;
    sqr_add_c2(a, 1, 0, &mut c2, &mut c3, &mut c1);
    r[1] = c2;
    c2 = 0;
    sqr_add_c(a, 1, &mut c3, &mut c1, &mut c2);
    sqr_add_c2(a, 2, 0, &mut c3, &mut c1, &mut c2);
    r[2] = c3;
    c3 = 0;
    sqr_add_c2(a, 3, 0, &mut c1, &mut c2, &mut c3);
    sqr_add_c2(a, 2, 1, &mut c1, &mut c2, &mut c3);
    r[3] = c1;
    c1 = 0;
    sqr_add_c(a, 2, &mut c2, &mut c3, &mut c1);
    sqr_add_c2(a, 3, 1, &mut c2, &mut c3, &mut c1);
    sqr_add_c2(a, 4, 0, &mut c2, &mut c3, &mut c1);
    r[4] = c2;
    c2 = 0;
    sqr_add_c2(a, 5, 0, &mut c3, &mut c1, &mut c2);
    sqr_add_c2(a, 4, 1, &mut c3, &mut c1, &mut c2);
    sqr_add_c2(a, 3, 2, &mut c3, &mut c1, &mut c2);
    r[5] = c3;
    c3 = 0;
    sqr_add_c(a, 3, &mut c1, &mut c2, &mut c3);
    sqr_add_c2(a, 4, 2, &mut c1, &mut c2, &mut c3);
    sqr_add_c2(a, 5, 1, &mut c1, &mut c2, &mut c3);
    sqr_add_c2(a, 6, 0, &mut c1, &mut c2, &mut c3);
    r[6] = c1;
    c1 = 0;
    sqr_add_c2(a, 7, 0, &mut c2, &mut c3, &mut c1);
    sqr_add_c2(a, 6, 1, &mut c2, &mut c3, &mut c1);
    sqr_add_c2(a, 5, 2, &mut c2, &mut c3, &mut c1);
    sqr_add_c2(a, 4, 3, &mut c2, &mut c3, &mut c1);
    r[7] = c2;
    c2 = 0;
    sqr_add_c(a, 4, &mut c3, &mut c1, &mut c2);
    sqr_add_c2(a, 5, 3, &mut c3, &mut c1, &mut c2);
    sqr_add_c2(a, 6, 2, &mut c3, &mut c1, &mut c2);
    sqr_add_c2(a, 7, 1, &mut c3, &mut c1, &mut c2);
    r[8] = c3;
    c3 = 0;
    sqr_add_c2(a, 7, 2, &mut c1, &mut c2, &mut c3);
    sqr_add_c2(a, 6, 3, &mut c1, &mut c2, &mut c3);
    sqr_add_c2(a, 5, 4, &mut c1, &mut c2, &mut c3);
    r[9] = c1;
    c1 = 0;
    sqr_add_c(a, 5, &mut c2, &mut c3, &mut c1);
    sqr_add_c2(a, 6, 4, &mut c2, &mut c3, &mut c1);
    sqr_add_c2(a, 7, 3, &mut c2, &mut c3, &mut c1);
    r[10] = c2;
    c2 = 0;
    sqr_add_c2(a, 7, 4, &mut c3, &mut c1, &mut c2);
    sqr_add_c2(a, 6, 5, &mut c3, &mut c1, &mut c2);
    r[11] = c3;
    c3 = 0;
    sqr_add_c(a, 6, &mut c1, &mut c2, &mut c3);
    sqr_add_c2(a, 7, 5, &mut c1, &mut c2, &mut c3);
    r[12] = c1;
    c1 = 0;
    sqr_add_c2(a, 7, 6, &mut c2, &mut c3, &mut c1);
    r[13] = c2;
    c2 = 0;
    sqr_add_c(a, 7, &mut c3, &mut c1, &mut c2);
    r[14] = c3;
    r[15] = c1;
}

/// bn_sqr_comba4 sets `r` to `a`^2.
pub fn bn_sqr_comba4(r: &mut [BnUlong; 8], a: &[BnUlong; 4]) {
    let (mut c1, mut c2, mut c3): (BnUlong, BnUlong, BnUlong);

    c1 = 0;
    c2 = 0;
    c3 = 0;
    sqr_add_c(a, 0, &mut c1, &mut c2, &mut c3);
    r[0] = c1;
    c1 = 0;
    sqr_add_c2(a, 1, 0, &mut c2, &mut c3, &mut c1);
    r[1] = c2;
    c2 = 0;
    sqr_add_c(a, 1, &mut c3, &mut c1, &mut c2);
    sqr_add_c2(a, 2, 0, &mut c3, &mut c1, &mut c2);
    r[2] = c3;
    c3 = 0;
    sqr_add_c2(a, 3, 0, &mut c1, &mut c2, &mut c3);
    sqr_add_c2(a, 2, 1, &mut c1, &mut c2, &mut c3);
    r[3] = c1;
    c1 = 0;
    sqr_add_c(a, 2, &mut c2, &mut c3, &mut c1);
    sqr_add_c2(a, 3, 1, &mut c2, &mut c3, &mut c1);
    r[4] = c2;
    c2 = 0;
    sqr_add_c2(a, 3, 2, &mut c3, &mut c1, &mut c2);
    r[5] = c3;
    c3 = 0;
    sqr_add_c(a, 3, &mut c1, &mut c2, &mut c3);
    r[6] = c1;
    r[7] = c2;
}

/// bn_add_words adds `a` to `b` and places the result in `r`, each of which
/// are `n` words long. It returns the carry bit, which is one if the operation
/// overflowed and zero otherwise.
pub fn bn_add_words(r: &mut [BnUlong], a: &[BnUlong], b: &[BnUlong], n: usize) -> BnUlong {
    if n == 0 {
        return 0;
    }

    let mut r = &mut r[..n];
    let mut a = &a[..n];
    let mut b = &b[..n];
    let mut n = n;
    let mut carry: BnUlong = 0;
    while n & !3 != 0 {
        r[0] = crypto_addc_w(a[0], b[0], carry, &mut carry);
        r[1] = crypto_addc_w(a[1], b[1], carry, &mut carry);
        r[2] = crypto_addc_w(a[2], b[2], carry, &mut carry);
        r[3] = crypto_addc_w(a[3], b[3], carry, &mut carry);
        a = &a[4..];
        b = &b[4..];
        r = &mut r[4..];
        n -= 4;
    }
    while n != 0 {
        r[0] = crypto_addc_w(a[0], b[0], carry, &mut carry);
        a = &a[1..];
        b = &b[1..];
        r = &mut r[1..];
        n -= 1;
    }
    carry
}

/// bn_sub_words subtracts `b` from `a` and places the result in `r`. It
/// returns the borrow bit, which is one if the computation underflowed and zero
/// otherwise.
pub fn bn_sub_words(r: &mut [BnUlong], a: &[BnUlong], b: &[BnUlong], n: usize) -> BnUlong {
    if n == 0 {
        return 0;
    }

    let mut r = &mut r[..n];
    let mut a = &a[..n];
    let mut b = &b[..n];
    let mut n = n;
    let mut borrow: BnUlong = 0;
    while n & !3 != 0 {
        r[0] = crypto_subc_w(a[0], b[0], borrow, &mut borrow);
        r[1] = crypto_subc_w(a[1], b[1], borrow, &mut borrow);
        r[2] = crypto_subc_w(a[2], b[2], borrow, &mut borrow);
        r[3] = crypto_subc_w(a[3], b[3], borrow, &mut borrow);
        a = &a[4..];
        b = &b[4..];
        r = &mut r[4..];
        n -= 4;
    }
    while n != 0 {
        r[0] = crypto_subc_w(a[0], b[0], borrow, &mut borrow);
        a = &a[1..];
        b = &b[1..];
        r = &mut r[1..];
        n -= 1;
    }
    borrow
}

// The C functions above allow `r` to be the same array as `a` or `b`. Rust's
// borrows do not, so the aliased calls go through the following functions.

/// bn_add_words_in_place is `bn_add_words(r, r, b, n)`.
pub fn bn_add_words_in_place(r: &mut [BnUlong], b: &[BnUlong], n: usize) -> BnUlong {
    let r = &mut r[..n];
    let b = &b[..n];
    let mut carry: BnUlong = 0;
    for i in 0..n {
        r[i] = crypto_addc_w(r[i], b[i], carry, &mut carry);
    }
    carry
}

/// bn_double_words_in_place is `bn_add_words(r, r, r, n)`.
pub fn bn_double_words_in_place(r: &mut [BnUlong], n: usize) -> BnUlong {
    let r = &mut r[..n];
    let mut carry: BnUlong = 0;
    for i in 0..n {
        r[i] = crypto_addc_w(r[i], r[i], carry, &mut carry);
    }
    carry
}

/// bn_sub_words_in_place is `bn_sub_words(r, r, b, n)`.
pub fn bn_sub_words_in_place(r: &mut [BnUlong], b: &[BnUlong], n: usize) -> BnUlong {
    let r = &mut r[..n];
    let b = &b[..n];
    let mut borrow: BnUlong = 0;
    for i in 0..n {
        r[i] = crypto_subc_w(r[i], b[i], borrow, &mut borrow);
    }
    borrow
}
