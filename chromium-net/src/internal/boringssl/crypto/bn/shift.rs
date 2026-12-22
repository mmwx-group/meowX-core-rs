// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/shift.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::*;

/// BN_lshift sets `r` equal to `a` << n. It returns true on success and false if
/// `n` is negative or the result is too large.
pub fn bn_lshift(r: &mut BigNum, a: &BigNum, n: i32) -> bool {
    if n < 0 {
        return false;
    }

    r.neg = a.neg;
    let nw = n as usize / BN_BITS2;
    if !bn_wexpand(r, a.width + nw + 1) {
        return false;
    }
    let lb = n as usize % BN_BITS2;
    let rb = BN_BITS2 - lb;
    let f = &a.d;
    let t = &mut r.d;
    t[a.width + nw] = 0;
    if lb == 0 {
        for i in (0..a.width).rev() {
            t[nw + i] = f[i];
        }
    } else {
        for i in (0..a.width).rev() {
            let l = f[i];
            t[nw + i + 1] |= l >> rb;
            t[nw + i] = l << lb;
        }
    }
    t[..nw].fill(0);
    r.width = a.width + nw + 1;
    bn_set_minimal_width(r);

    true
}

/// bn_rshift_words sets `r` to `a` >> `shift`, where both arrays are `num` words
/// wide.
pub fn bn_rshift_words(r: &mut [BnUlong], a: &[BnUlong], shift: u32, num: usize) {
    let shift_bits = shift as usize % BN_BITS2;
    let shift_words = shift as usize / BN_BITS2;
    if shift_words >= num {
        r[..num].fill(0);
        return;
    }
    if shift_bits == 0 {
        r[..num - shift_words].copy_from_slice(&a[shift_words..num]);
    } else {
        for i in shift_words..num - 1 {
            r[i - shift_words] = (a[i] >> shift_bits) | (a[i + 1] << (BN_BITS2 - shift_bits));
        }
        r[num - 1 - shift_words] = a[num - 1] >> shift_bits;
    }
    r[num - shift_words..num].fill(0);
}

/// BN_rshift sets `r` equal to `a` >> n, where `n` is non-negative. It returns
/// true on success and false if `n` is negative.
pub fn bn_rshift(r: &mut BigNum, a: &BigNum, n: i32) -> bool {
    if n < 0 {
        return false;
    }

    if !bn_wexpand(r, a.width) {
        return false;
    }
    bn_rshift_words(&mut r.d, &a.d, n as u32, a.width);
    r.neg = a.neg;
    r.width = a.width;
    bn_set_minimal_width(r);
    true
}

/// BN_set_bit sets the `n`th, least-significant bit in `a`. For example, if `a`
/// is 2 then setting bit zero will make it 3.
pub fn bn_set_bit(a: &mut BigNum, n: i32) -> bool {
    if n < 0 {
        return false;
    }

    let i = n as usize / BN_BITS2;
    let j = n as usize % BN_BITS2;
    if a.width <= i {
        if !bn_wexpand(a, i + 1) {
            return false;
        }
        for k in a.width..i + 1 {
            a.d[k] = 0;
        }
        a.width = i + 1;
    }

    a.d[i] |= (1 as BnUlong) << j;

    true
}

/// bn_is_bit_set_words returns one if bit `bit` is set in `a` and zero
/// otherwise.
///
/// The result is a word rather than a `bool` because the bits of a secret scalar
/// are used as data, not as a condition.
pub fn bn_is_bit_set_words(a: &[BnUlong], num: usize, bit: usize) -> BnUlong {
    let i = bit / BN_BITS2;
    let j = bit % BN_BITS2;
    if i >= num {
        return 0;
    }
    (a[i] >> j) & 1
}

/// BN_is_bit_set returns true if the `n`th least-significant bit in `a` exists
/// and is set.
pub fn bn_is_bit_set(a: &BigNum, n: i32) -> bool {
    if n < 0 {
        return false;
    }
    bn_is_bit_set_words(&a.d, a.width, n as usize) != 0
}
