// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/exponentiation.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::*;
use crate::internal::boringssl::crypto::internal::constant_time_declassify_int;

// BN_window_bits_for_exponent_size returns sliding window size for mod_exp with
// a `b` bit exponent.
//
// For window size 'w' (w >= 2) and a random 'b' bits exponent, the number of
// multiplications is a constant plus on average
//
//    2^(w-1) + (b-w)/(w+1);
//
// here 2^(w-1)  is for precomputing the table (we actually need entries only
// for windows that have the lowest bit set), and (b-w)/(w+1)  is an
// approximation for the expected number of w-bit windows, not counting the
// first one.
//
// Thus we should use
//
//    w >= 6  if        b > 671
//     w = 5  if  671 > b > 239
//     w = 4  if  239 > b >  79
//     w = 3  if   79 > b >  23
//    w <= 2  if   23 > b
//
// (with draws in between).  Very small exponents are often selected
// with low Hamming weight, so we use  w = 1  for b <= 23.
fn bn_window_bits_for_exponent_size(b: usize) -> i32 {
    if b > 671 {
        return 6;
    }
    if b > 239 {
        return 5;
    }
    if b > 79 {
        return 4;
    }
    if b > 23 {
        return 3;
    }
    1
}

// TABLE_SIZE is the maximum precomputation table size for *variable* sliding
// windows. This must be 2^(max_window - 1), where max_window is the largest
// value returned from `BN_window_bits_for_exponent_size`.
const TABLE_SIZE: usize = 32;

// TABLE_BITS_SMALL is the smallest value returned from
// `BN_window_bits_for_exponent_size` when `b` is at most `BN_BITS2` *
// `BN_SMALL_MAX_WORDS` words.
const TABLE_BITS_SMALL: u32 = 5;

// TABLE_SIZE_SMALL is the same as `TABLE_SIZE`, but when `b` is at most
// `BN_BITS2` * `BN_SMALL_MAX_WORDS`.
const TABLE_SIZE_SMALL: usize = 1 << (TABLE_BITS_SMALL - 1);

/// BN_mod_exp_mont sets `rr` equal to `a`^{`p`} mod `m`, where `a` is in
/// [0, `m`) and `m` is odd. Input and output are outside the Montgomery domain.
/// If `mont` is `None`, a context is computed for `m`; otherwise it must be the
/// context of `m`.
///
/// The exponent `p` and the modulus `m` are public. `a` is treated as secret,
/// apart from whether it is less than `m`.
pub fn bn_mod_exp_mont(
    rr: &mut BigNum,
    a: &BigNum,
    p: &BigNum,
    m: &BigNum,
    mont: Option<&BnMontCtx>,
) -> bool {
    if !bn_is_odd(m) {
        return false;
    }
    if m.neg {
        return false;
    }
    // `a` is secret, but `a < m` is not.
    if a.neg || constant_time_declassify_int(bn_ucmp(a, m)) >= 0 {
        return false;
    }

    let bits = bn_num_bits(p) as i32;
    if bits == 0 {
        // x**0 mod 1 is still zero.
        if bn_abs_is_word(m, 1) {
            bn_zero(rr);
            return true;
        }
        return bn_one(rr);
    }

    let mut val: [BigNum; TABLE_SIZE] = std::array::from_fn(|_| BigNum::new());
    let mut r = BigNum::new();
    // C passes `r` as both input and output of `BN_mod_mul_montgomery`. Here the
    // product goes to `t`, which is then swapped with `r`.
    let mut t = BigNum::new();

    // Allocate a montgomery context if it was not supplied by the caller.
    let new_mont;
    let mont = match mont {
        Some(mont) => mont,
        None => {
            new_mont = match bn_mont_ctx_new_consttime(m) {
                Some(new_mont) => new_mont,
                None => return false,
            };
            &new_mont
        }
    };

    // We exponentiate by looking at sliding windows of the exponent and
    // precomputing powers of `a`. Windows may be shifted so they always end on a
    // set bit, so only precompute odd powers. We compute val[i] = a^(2*i + 1)
    // for i = 0 to 2^(window-1), all in Montgomery form.
    let window = bn_window_bits_for_exponent_size(bits as usize);
    if !bn_to_montgomery(&mut val[0], a, mont) {
        return false;
    }
    if window > 1 {
        let mut d = BigNum::new();
        if !bn_mod_mul_montgomery(&mut d, &val[0], &val[0], mont) {
            return false;
        }
        for i in 1..1usize << (window - 1) {
            let (prev, cur) = val.split_at_mut(i);
            if !bn_mod_mul_montgomery(&mut cur[0], &prev[i - 1], &d, mont) {
                return false;
            }
        }
    }

    // `p` is non-zero, so at least one window is non-zero. To save some
    // multiplications, defer initializing `r` until then.
    let mut r_is_one = true;
    let mut wstart = bits - 1; // The top bit of the window.
    loop {
        if !bn_is_bit_set(p, wstart) {
            if !r_is_one {
                if !bn_mod_mul_montgomery(&mut t, &r, &r, mont) {
                    return false;
                }
                std::mem::swap(&mut r, &mut t);
            }
            if wstart == 0 {
                break;
            }
            wstart -= 1;
            continue;
        }

        // We now have wstart on a set bit. Find the largest window we can use.
        let mut wvalue: usize = 1;
        let mut wsize = 0;
        let mut i = 1;
        while i < window && i <= wstart {
            if bn_is_bit_set(p, wstart - i) {
                wvalue <<= i - wsize;
                wvalue |= 1;
                wsize = i;
            }
            i += 1;
        }

        // Shift `r` to the end of the window.
        if !r_is_one {
            for _ in 0..wsize + 1 {
                if !bn_mod_mul_montgomery(&mut t, &r, &r, mont) {
                    return false;
                }
                std::mem::swap(&mut r, &mut t);
            }
        }

        debug_assert!(wvalue & 1 != 0);
        debug_assert!(wvalue < (1 << window));
        if r_is_one {
            if !bn_copy(&mut r, &val[wvalue >> 1]) {
                return false;
            }
        } else {
            if !bn_mod_mul_montgomery(&mut t, &r, &val[wvalue >> 1], mont) {
                return false;
            }
            std::mem::swap(&mut r, &mut t);
        }

        r_is_one = false;
        if wstart == wsize {
            break;
        }
        wstart -= wsize + 1;
    }

    // `p` is non-zero, so `r_is_one` must be cleared at some point.
    debug_assert!(!r_is_one);

    bn_from_montgomery(rr, &r, mont)
}

/// bn_mod_exp_mont_small sets `r` to `a`^`p` mod `mont.n`. Both inputs and
/// outputs are in the Montgomery domain. `r` and `a` are `num` words long, which
/// must be `mont.n.width` and at most `BN_SMALL_MAX_WORDS`. `a` must be
/// fully-reduced. This function runs in time independent of `a`, but `p` and
/// `mont.n` are public values.
///
/// Note this function differs from `BN_mod_exp_mont` which uses Montgomery
/// reduction but takes input and output outside the Montgomery domain. Combine
/// this function with `bn_from_montgomery_small` and `bn_to_montgomery_small`
/// if necessary.
pub fn bn_mod_exp_mont_small(r: &mut [BnUlong], a: &[BnUlong], num: usize, p: &[BnUlong], mont: &BnMontCtx) {
    let mut num_p = p.len();
    assert!(num == mont.n.width && num <= BN_SMALL_MAX_WORDS && num_p <= usize::MAX / BN_BITS2);
    debug_assert!(bn_is_odd(&mont.n));

    // Count the number of bits in `p`, skipping leading zeros. Note this function
    // treats `p` as public.
    while num_p != 0 && p[num_p - 1] == 0 {
        num_p -= 1;
    }
    if num_p == 0 {
        bn_from_montgomery_small(&mut r[..num], &mont.rr.d[..num], mont);
        return;
    }
    let bits = bn_num_bits_word(p[num_p - 1]) as usize + (num_p - 1) * BN_BITS2;
    debug_assert!(bits != 0);

    // We exponentiate by looking at sliding windows of the exponent and
    // precomputing powers of `a`. Windows may be shifted so they always end on a
    // set bit, so only precompute odd powers. We compute val[i] = a^(2*i + 1) for
    // i = 0 to 2^(window-1), all in Montgomery form.
    let mut window = bn_window_bits_for_exponent_size(bits) as u32;
    if window > TABLE_BITS_SMALL {
        window = TABLE_BITS_SMALL; // Tolerate excessively large `p`.
    }
    let mut val: [[BnUlong; BN_SMALL_MAX_WORDS]; TABLE_SIZE_SMALL] =
        [[0; BN_SMALL_MAX_WORDS]; TABLE_SIZE_SMALL];
    val[0][..num].copy_from_slice(&a[..num]);
    if window > 1 {
        let mut d: [BnUlong; BN_SMALL_MAX_WORDS] = [0; BN_SMALL_MAX_WORDS];
        bn_mod_mul_montgomery_small(&mut d, &val[0], &val[0], num, mont);
        for i in 1..1usize << (window - 1) {
            let (prev, cur) = val.split_at_mut(i);
            bn_mod_mul_montgomery_small(&mut cur[0], &prev[i - 1], &d, num, mont);
        }
    }

    // `p` is non-zero, so at least one window is non-zero. To save some
    // multiplications, defer initializing `r` until then.
    let mut r_is_one = true;
    let mut wstart = bits - 1; // The top bit of the window.
    loop {
        if bn_is_bit_set_words(p, num_p, wstart) == 0 {
            if !r_is_one {
                bn_mod_sqr_montgomery_small_in_place(r, num, mont);
            }
            if wstart == 0 {
                break;
            }
            wstart -= 1;
            continue;
        }

        // We now have wstart on a set bit. Find the largest window we can use.
        let mut wvalue: usize = 1;
        let mut wsize: usize = 0;
        let mut i: usize = 1;
        while i < window as usize && i <= wstart {
            if bn_is_bit_set_words(p, num_p, wstart - i) != 0 {
                wvalue <<= i - wsize;
                wvalue |= 1;
                wsize = i;
            }
            i += 1;
        }

        // Shift `r` to the end of the window.
        if !r_is_one {
            for _ in 0..wsize + 1 {
                bn_mod_sqr_montgomery_small_in_place(r, num, mont);
            }
        }

        debug_assert!(wvalue & 1 != 0);
        debug_assert!(wvalue < (1 << window));
        if r_is_one {
            r[..num].copy_from_slice(&val[wvalue >> 1][..num]);
        } else {
            bn_mod_mul_montgomery_small_in_place(r, &val[wvalue >> 1], num, mont);
        }
        r_is_one = false;
        if wstart == wsize {
            break;
        }
        wstart -= wsize + 1;
    }

    // `p` is non-zero, so `r_is_one` must be cleared at some point.
    debug_assert!(!r_is_one);
    for v in val.iter_mut() {
        bn_cleanse_words(v);
    }
}

/// bn_mod_inverse0_prime_mont_small sets `r` to `a`^-1 mod `mont.n`. If `a` is
/// zero, `r` is set to zero. `mont.n` must be a prime. `r` and `a` are `num`
/// words long, which must be `mont.n.width` and at most `BN_SMALL_MAX_WORDS`.
/// `a` must be fully-reduced. This function runs in time independent of `a`, but
/// `mont.n` is a public value. Both inputs and outputs are in the Montgomery
/// domain.
pub fn bn_mod_inverse0_prime_mont_small(r: &mut [BnUlong], a: &[BnUlong], num: usize, mont: &BnMontCtx) {
    assert!(num == mont.n.width && num <= BN_SMALL_MAX_WORDS && num != 0);

    // Per Fermat's Little Theorem, a^-1 = a^(p-2) (mod p) for p prime.
    let mut p_minus_two: [BnUlong; BN_SMALL_MAX_WORDS] = [0; BN_SMALL_MAX_WORDS];
    let p = &mont.n.d;
    p_minus_two[..num].copy_from_slice(&p[..num]);
    if p_minus_two[0] >= 2 {
        p_minus_two[0] -= 2;
    } else {
        p_minus_two[0] = p_minus_two[0].wrapping_sub(2);
        for i in 1..num {
            let old = p_minus_two[i];
            p_minus_two[i] = old.wrapping_sub(1);
            if old != 0 {
                break;
            }
        }
    }

    bn_mod_exp_mont_small(r, a, num, &p_minus_two[..num], mont);
}
