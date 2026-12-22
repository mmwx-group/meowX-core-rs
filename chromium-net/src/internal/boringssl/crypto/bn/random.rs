// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/random.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/ecdh and crypto/rand here.

use super::*;
use crate::internal::boringssl::crypto::internal::{
    constant_time_declassify_w, constant_time_is_zero_w, constant_time_lt_w, constant_time_select_w,
    rand_bytes,
    CryptoWord, CONSTTIME_FALSE_W, CONSTTIME_TRUE_W,
};

// rand_words is `BCM_rand_bytes((uint8_t *)out, len * sizeof(BN_ULONG))`.
fn rand_words(out: &mut [BnUlong]) {
    let len = std::mem::size_of_val(out);
    // SAFETY: the pointer and length describe exactly the memory of `out`, `u8`
    // has no alignment requirement, and every byte pattern is a valid word.
    let bytes = unsafe { std::slice::from_raw_parts_mut(out.as_mut_ptr() as *mut u8, len) };
    rand_bytes(bytes);
}

fn bn_less_than_word_mask(a: &[BnUlong], b: BnUlong) -> CryptoWord {
    if b == 0 {
        return CONSTTIME_FALSE_W;
    }
    if a.is_empty() {
        return CONSTTIME_TRUE_W;
    }

    // |a| < |b| iff a[1..len-1] are all zero and a[0] < b.
    let mut mask: CryptoWord = 0;
    for i in 1..a.len() {
        mask |= a[i];
    }
    // `mask` is now zero iff a[1..len-1] are all zero.
    mask = constant_time_is_zero_w(mask);
    mask &= constant_time_lt_w(a[0], b);
    mask
}

/// bn_in_range_words returns one if `min_inclusive` <= `a` < `max_exclusive`,
/// and zero otherwise, where `a` and `max_exclusive` both are `len` words long.
/// `a` and `max_exclusive` are treated as secret.
pub fn bn_in_range_words(
    a: &[BnUlong],
    min_inclusive: BnUlong,
    max_exclusive: &[BnUlong],
    len: usize,
) -> CryptoWord {
    let mask = !bn_less_than_word_mask(&a[..len], min_inclusive);
    mask & bn_less_than_words(a, max_exclusive, len)
}

fn bn_range_to_mask(
    out_words: &mut usize,
    out_mask: &mut BnUlong,
    min_inclusive: BnUlong,
    max_exclusive: &[BnUlong],
) -> bool {
    // The magnitude of `max_exclusive` is assumed public.
    let mut words = max_exclusive.len();
    while words > 0 && max_exclusive[words - 1] == 0 {
        words -= 1;
    }
    if words == 0 || (words == 1 && max_exclusive[0] <= min_inclusive) {
        return false;
    }
    let mut mask = max_exclusive[words - 1];
    // This sets all bits in `mask` below the most significant bit.
    mask |= mask >> 1;
    mask |= mask >> 2;
    mask |= mask >> 4;
    mask |= mask >> 8;
    mask |= mask >> 16;
    #[cfg(target_pointer_width = "64")]
    {
        mask |= mask >> 32;
    }

    *out_words = words;
    *out_mask = mask;
    true
}

/// bn_rand_range_words sets `out` to a uniformly distributed random number from
/// `min_inclusive` to `max_exclusive`. Both `out` and `max_exclusive` are `len`
/// words long.
///
/// This function runs in time independent of the result, but `min_inclusive` and
/// `max_exclusive` are public data. (Information about the range is unavoidably
/// leaked by how many iterations it took to select a number.)
///
/// C also takes `additional_data`, which ECDSA signing mixes into the random
/// number generator. `rand_bytes` has no such input and nothing here signs.
pub fn bn_rand_range_words(
    out: &mut [BnUlong],
    min_inclusive: BnUlong,
    max_exclusive: &[BnUlong],
    len: usize,
) -> bool {
    // This function implements the equivalent of steps 1 through 4 of FIPS 186-5
    // appendices A.2.2 and A.3.2, repeating the process on failure. When called
    // in those contexts, `max_exclusive` is n and `min_inclusive` is one.

    // Compute the bit length of `max_exclusive` (step 1), in terms of a number of
    // `words` worth of entropy to fill and a mask of bits to clear in the top
    // word.
    let mut words: usize = 0;
    let mut mask: BnUlong = 0;
    if !bn_range_to_mask(&mut words, &mut mask, min_inclusive, &max_exclusive[..len]) {
        return false;
    }

    // Fill any unused words with zero.
    out[words..len].fill(0);

    let mut count: u32 = 100;
    loop {
        count -= 1;
        if count == 0 {
            return false;
        }

        // Use `words` and `mask` together to obtain a string of N bits, where N is
        // the bit length of `max_exclusive`.
        rand_words(&mut out[..words]);
        out[words - 1] &= mask;

        // If out >= max_exclusive or out < min_inclusive, retry. The result of this
        // comparison may be treated as public. It only reveals how many attempts
        // were needed before we found a value in range. This is independent of the
        // final secret output, and has a distribution that depends only on
        // `min_inclusive` and `max_exclusive`, both of which are public.
        if constant_time_declassify_w(bn_in_range_words(out, min_inclusive, max_exclusive, words)) != 0 {
            break;
        }
    }
    true
}

/// BN_rand_range_ex sets `r` to a random value in
/// [`min_inclusive`..`max_exclusive`).
pub fn bn_rand_range_ex(r: &mut BigNum, min_inclusive: BnUlong, max_exclusive: &BigNum) -> bool {
    if !bn_wexpand(r, max_exclusive.width)
        || !bn_rand_range_words(&mut r.d, min_inclusive, &max_exclusive.d, max_exclusive.width)
    {
        return false;
    }

    r.neg = false;
    r.width = max_exclusive.width;
    true
}

/// bn_rand_secret_range behaves like `BN_rand_range_ex`, but treats
/// `max_exclusive` as secret. Because of this constraint, the distribution of
/// values returned is more complex.
///
/// Rather than repeatedly generating values until one is in range, which would
/// leak information, it generates one value. If the value is in range, it sets
/// `*out_is_uniform` to one. Otherwise, it sets `*out_is_uniform` to zero,
/// fixing up the value to force it in range.
///
/// The subset of calls to `bn_rand_secret_range` which set `*out_is_uniform` to
/// one are uniformly distributed in the target range. Calls overall are not.
/// This function is intended for use in situations where the extra values are
/// still usable and where the number of iterations needed to reach the target
/// number of uniform outputs may be blinded for negligible probabilities of
/// timing leaks.
///
/// Although this function treats `max_exclusive` as secret, it treats the number
/// of bits in `max_exclusive` as public.
pub fn bn_rand_secret_range(
    r: &mut BigNum,
    out_is_uniform: &mut CryptoWord,
    min_inclusive: BnUlong,
    max_exclusive: &BigNum,
) -> bool {
    let mut words: usize = 0;
    let mut mask: BnUlong = 0;
    if !bn_range_to_mask(&mut words, &mut mask, min_inclusive, &max_exclusive.d[..max_exclusive.width])
        || !bn_wexpand(r, words)
    {
        return false;
    }

    debug_assert!(words > 0);
    debug_assert!(mask != 0);
    // The range must be large enough for bit tricks to fix invalid values.
    if words == 1 && min_inclusive > mask >> 1 {
        return false;
    }

    // Select a uniform random number with num_bits(max_exclusive) bits.
    rand_words(&mut r.d[..words]);
    r.d[words - 1] &= mask;

    // Check, in constant-time, if the value is in range.
    *out_is_uniform = bn_in_range_words(&r.d, min_inclusive, &max_exclusive.d, words);
    let mut in_range = *out_is_uniform;
    in_range = (0 as CryptoWord).wrapping_sub(in_range);

    // If the value is not in range, force it to be in range.
    r.d[0] |= constant_time_select_w(in_range, 0, min_inclusive);
    r.d[words - 1] &= constant_time_select_w(in_range, BN_MASK2, mask >> 1);
    debug_assert!(bn_in_range_words(&r.d, min_inclusive, &max_exclusive.d, words) != 0);

    r.neg = false;
    r.width = words;
    true
}
