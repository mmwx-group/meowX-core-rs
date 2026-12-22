// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/bn.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::*;
use crate::internal::boringssl::crypto::internal::constant_time_select_w;

// BN_MAX_WORDS is the maximum number of words a `BIGNUM` may have.
const BN_MAX_WORDS: usize = i32::MAX as usize / (4 * BN_BITS2);

/// BIGNUM
///
/// `d.len()` plays the part of C's `dmax`: it is at least `width`, and words of
/// `d` beyond `width` have no meaning. `width` may be larger than necessary (see
/// `bn_minimal_width`): functions for secret values keep it independent of the
/// value. There is deliberately no `PartialEq`; use `bn_cmp`.
#[derive(Clone, Debug, Default)]
pub struct BigNum {
    /// d is a pointer to an array of `width` `BN_BITS2`-bit chunks in
    /// little-endian order.
    pub d: Vec<BnUlong>,
    /// width is the number of elements of `d` which are valid.
    pub width: usize,
    /// neg is true if the number if negative.
    pub neg: bool,
}

impl BigNum {
    /// BN_new / BN_init
    pub fn new() -> BigNum {
        BigNum::default()
    }
}

/// BN_free. `OPENSSL_free` zeroes every allocation before releasing it, so a
/// `BIGNUM` holding a secret does not leave a copy behind.
impl Drop for BigNum {
    fn drop(&mut self) {
        bn_cleanse_words(&mut self.d);
    }
}

pub fn bn_copy(dest: &mut BigNum, src: &BigNum) -> bool {
    if !bn_wexpand(dest, src.width) {
        return false;
    }

    dest.d[..src.width].copy_from_slice(&src.d[..src.width]);

    dest.width = src.width;
    dest.neg = src.neg;
    true
}

pub fn bn_num_bits_word(l: BnUlong) -> u32 {
    // `BN_num_bits` is often called on RSA prime factors. These have public bit
    // lengths, but all bits beyond the high bit are secret, so count bits in
    // constant time.
    let mut l = l;
    let mut x: BnUlong;
    let mut mask: BnUlong;
    let mut bits = (l != 0) as BnUlong;

    #[cfg(target_pointer_width = "64")]
    {
        // Look at the upper half of `x`. `x` is at most 64 bits long.
        x = l >> 32;
        // Set `mask` to all ones if `x` (the top 32 bits of `l`) is non-zero and all
        // all zeros otherwise.
        mask = (0 as BnUlong).wrapping_sub(x);
        mask = (0 as BnUlong).wrapping_sub(mask >> (BN_BITS2 - 1));
        // If `x` is non-zero, the lower half is included in the bit count in full,
        // and we count the upper half. Otherwise, we count the lower half.
        bits += 32 & mask;
        l ^= (x ^ l) & mask; // `l` is `x` if `mask` and remains `l` otherwise.
    }

    // The remaining blocks are analogous iterations at lower powers of two.
    x = l >> 16;
    mask = (0 as BnUlong).wrapping_sub(x);
    mask = (0 as BnUlong).wrapping_sub(mask >> (BN_BITS2 - 1));
    bits += 16 & mask;
    l ^= (x ^ l) & mask;

    x = l >> 8;
    mask = (0 as BnUlong).wrapping_sub(x);
    mask = (0 as BnUlong).wrapping_sub(mask >> (BN_BITS2 - 1));
    bits += 8 & mask;
    l ^= (x ^ l) & mask;

    x = l >> 4;
    mask = (0 as BnUlong).wrapping_sub(x);
    mask = (0 as BnUlong).wrapping_sub(mask >> (BN_BITS2 - 1));
    bits += 4 & mask;
    l ^= (x ^ l) & mask;

    x = l >> 2;
    mask = (0 as BnUlong).wrapping_sub(x);
    mask = (0 as BnUlong).wrapping_sub(mask >> (BN_BITS2 - 1));
    bits += 2 & mask;
    l ^= (x ^ l) & mask;

    x = l >> 1;
    mask = (0 as BnUlong).wrapping_sub(x);
    mask = (0 as BnUlong).wrapping_sub(mask >> (BN_BITS2 - 1));
    bits += 1 & mask;

    bits as u32
}

pub fn bn_num_bits(bn: &BigNum) -> u32 {
    let width = bn_minimal_width(bn);
    if width == 0 {
        return 0;
    }

    ((width - 1) * BN_BITS2) as u32 + bn_num_bits_word(bn.d[width - 1])
}

pub fn bn_num_bytes(bn: &BigNum) -> u32 {
    (bn_num_bits(bn) + 7) / 8
}

pub fn bn_zero(bn: &mut BigNum) {
    bn.width = 0;
    bn.neg = false;
}

pub fn bn_one(bn: &mut BigNum) -> bool {
    bn_set_word(bn, 1)
}

pub fn bn_set_word(bn: &mut BigNum, value: BnUlong) -> bool {
    if value == 0 {
        bn_zero(bn);
        return true;
    }

    if !bn_wexpand(bn, 1) {
        return false;
    }

    bn.neg = false;
    bn.d[0] = value;
    bn.width = 1;
    true
}

pub fn bn_set_u64(bn: &mut BigNum, value: u64) -> bool {
    #[cfg(target_pointer_width = "64")]
    {
        bn_set_word(bn, value)
    }
    #[cfg(target_pointer_width = "32")]
    {
        if value <= BN_MASK2 as u64 {
            return bn_set_word(bn, value as BnUlong);
        }

        if !bn_wexpand(bn, 2) {
            return false;
        }

        bn.neg = false;
        bn.d[0] = value as BnUlong;
        bn.d[1] = (value >> 32) as BnUlong;
        bn.width = 2;
        true
    }
}

/// bn_set_words sets `bn` to the value encoded in `words`, least significant
/// word first.
pub fn bn_set_words(bn: &mut BigNum, words: &[BnUlong]) -> bool {
    if !bn_wexpand(bn, words.len()) {
        return false;
    }
    bn.d[..words.len()].copy_from_slice(words);
    bn.width = words.len();
    bn.neg = false;
    true
}

/// bn_fits_in_words returns true if `bn` may be represented in `num` words, plus
/// a sign bit, and false otherwise.
pub fn bn_fits_in_words(bn: &BigNum, num: usize) -> bool {
    // All words beyond `num` must be zero.
    let mut mask: BnUlong = 0;
    for i in num..bn.width {
        mask |= bn.d[i];
    }
    mask == 0
}

/// bn_copy_words copies the value of `bn` to `out` and returns true if the value
/// is representable in `out.len()` words. Otherwise, it returns false.
pub fn bn_copy_words(out: &mut [BnUlong], bn: &BigNum) -> bool {
    if bn.neg {
        return false;
    }

    let num = out.len();
    let mut width = bn.width;
    if width > num {
        if !bn_fits_in_words(bn, num) {
            return false;
        }
        width = num;
    }

    out.fill(0);
    out[..width].copy_from_slice(&bn.d[..width]);
    true
}

pub fn bn_is_negative(bn: &BigNum) -> bool {
    bn.neg
}

pub fn bn_set_negative(bn: &mut BigNum, sign: bool) {
    if sign && !bn_is_zero(bn) {
        bn.neg = true;
    } else {
        bn.neg = false;
    }
}

/// bn_wexpand ensures that `bn` has at least `words` works of space without
/// altering its value. It returns true on success or false if `words` is too
/// large.
pub fn bn_wexpand(bn: &mut BigNum, words: usize) -> bool {
    if words <= bn.d.len() {
        return true;
    }

    if words > BN_MAX_WORDS {
        return false;
    }

    // Not `Vec::resize`: it could free the old words without zeroing them.
    let mut a: Vec<BnUlong> = vec![0; words];
    a[..bn.width].copy_from_slice(&bn.d[..bn.width]);
    bn_cleanse_words(&mut bn.d);
    bn.d = a;
    true
}

/// bn_resize_words adjusts `bn.width` to be `words`. It returns true on success
/// and false if `words` or `bn`'s value is too large.
pub fn bn_resize_words(bn: &mut BigNum, words: usize) -> bool {
    if bn.width <= words {
        if !bn_wexpand(bn, words) {
            return false;
        }
        bn.d[bn.width..words].fill(0);
        bn.width = words;
        return true;
    }

    // All words beyond the new width must be zero.
    if !bn_fits_in_words(bn, words) {
        return false;
    }
    bn.width = words;
    true
}

/// bn_select_words sets `r` to `a` if `mask` is all ones or `b` if `mask` is
/// all zeros.
pub fn bn_select_words(r: &mut [BnUlong], mask: BnUlong, a: &[BnUlong], b: &[BnUlong], num: usize) {
    for i in 0..num {
        r[i] = constant_time_select_w(mask, a[i], b[i]);
    }
}

/// bn_minimal_width returns the minimal number of words needed to represent
/// `bn`.
pub fn bn_minimal_width(bn: &BigNum) -> usize {
    let mut ret = bn.width;
    while ret > 0 && bn.d[ret - 1] == 0 {
        ret -= 1;
    }
    ret
}

/// bn_set_minimal_width sets `bn.width` to `bn_minimal_width(bn)`. If `bn` is
/// zero, `bn.neg` is set to false.
pub fn bn_set_minimal_width(bn: &mut BigNum) {
    bn.width = bn_minimal_width(bn);
    if bn.width == 0 {
        bn.neg = false;
    }
}
