// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/div.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::*;
use crate::internal::boringssl::crypto::internal::constant_time_select_w;

// bn_div_rem_words divides a double-width word (`nh`,`nl`) by `d` and sets
// `*quotient_out` to be the quotient and `*rem_out` to be the remainder. `nh`
// must be less than `d`, so that the quotient fits.
fn bn_div_rem_words(
    quotient_out: &mut BnUlong,
    rem_out: &mut BnUlong,
    nh: BnUlong,
    nl: BnUlong,
    d: BnUlong,
) {
    debug_assert!(nh < d);
    // C uses the x86 DIV instruction where it can; this is the path for all other
    // CPUs (`BN_CAN_DIVIDE_ULLONG`).
    let n = ((nh as BnUllong) << BN_BITS2) | nl as BnUllong;
    *quotient_out = (n / d as BnUllong) as BnUlong;
    *rem_out = nl.wrapping_sub(quotient_out.wrapping_mul(d));
}

/// BN_div divides `numerator` by `divisor` and places the result in `quotient`
/// and the remainder in `rem`. Either of `quotient` or `rem` may be `None`, in
/// which case the respective value is not returned. It returns true on success
/// or false if `divisor` is zero or the result is too large.
///
/// The result is rounded towards zero, so the remainder has the sign of
/// `numerator`.
pub fn bn_div(
    quotient: Option<&mut BigNum>,
    rem: Option<&mut BigNum>,
    numerator: &BigNum,
    divisor: &BigNum,
) -> bool {
    // This function implements long division, per Knuth, The Art of Computer
    // Programming, Volume 2, Chapter 4.3.1, Algorithm D. This algorithm only
    // divides non-negative integers, but we round towards zero, so we divide
    // absolute values and adjust the signs separately.
    //
    // Inputs to this function are assumed public and may be leaked by timing and
    // cache side channels. Division with secret inputs should use other
    // implementation strategies such as Montgomery reduction.
    if bn_is_zero(divisor) {
        return false;
    }

    let mut tmp = BigNum::new();
    let mut snum = BigNum::new();
    let mut sdiv = BigNum::new();
    let mut unused_quotient = BigNum::new();
    let res = match quotient {
        None => &mut unused_quotient,
        Some(quotient) => quotient,
    };

    // Knuth step D1: Normalise the numbers such that the divisor's MSB is set.
    // This ensures, in Knuth's terminology, that v1 >= b/2, needed for the
    // quotient estimation step.
    let norm_shift = (BN_BITS2 - (bn_num_bits(divisor) as usize % BN_BITS2)) as i32;
    if !bn_lshift(&mut sdiv, divisor, norm_shift) || !bn_lshift(&mut snum, numerator, norm_shift) {
        return false;
    }

    // This algorithm relies on `sdiv` being minimal width. We do not use this
    // function on secret inputs, so leaking this is fine. Also minimize `snum` to
    // avoid looping on leading zeros, as we're not trying to be leak-free.
    bn_set_minimal_width(&mut sdiv);
    bn_set_minimal_width(&mut snum);
    let div_n = sdiv.width;
    let d0 = sdiv.d[div_n - 1];
    let d1 = if div_n == 1 { 0 } else { sdiv.d[div_n - 2] };
    debug_assert!(d0 & ((1 as BnUlong) << (BN_BITS2 - 1)) != 0);

    // Extend `snum` with zeros to satisfy the long division invariants:
    // - `snum` must have at least `div_n` + 1 words.
    // - `snum`'s most significant word must be zero to guarantee the first loop
    //   iteration works with a prefix greater than `sdiv`. (This is the extra u0
    //   digit in Knuth step D1.)
    let num_n = if snum.width <= div_n { div_n + 1 } else { snum.width + 1 };
    if !bn_resize_words(&mut snum, num_n) {
        return false;
    }

    // Knuth step D2: The quotient's width is the difference between numerator and
    // denominator. Also set up its sign and size a temporary for the loop.
    let loop_ = num_n - div_n;
    res.neg = snum.neg ^ sdiv.neg;
    if !bn_wexpand(res, loop_) || !bn_wexpand(&mut tmp, div_n + 1) {
        return false;
    }
    res.width = loop_;

    // Knuth steps D2 through D7: Compute the quotient with a word-by-word long
    // division. Note that Knuth indexes words from most to least significant, so
    // our index is reversed. Each loop iteration computes res->d[i] of the
    // quotient and updates snum with the running remainder. Before each loop
    // iteration, the div_n words beginning at snum->d[i+1] must be less than
    // snum.
    for i in (0..loop_).rev() {
        // The next word of the quotient, q, is floor(wnum / sdiv), where wnum is
        // the div_n + 1 words beginning at snum->d[i]. i starts at
        // num_n - div_n - 1, so there are at least div_n + 1 words available.
        //
        // Knuth step D3: Compute q', an estimate of q by looking at the top words
        // of wnum and sdiv. We must estimate such that q' = q or q' = q + 1.
        let mut q: BnUlong = 0;
        let mut rm: BnUlong = 0;
        let wnum = &mut snum.d[i..];
        let n0 = wnum[div_n];
        let n1 = wnum[div_n - 1];
        if n0 == d0 {
            // Estimate q' = b - 1, where b is the base.
            q = BN_MASK2;
            // Knuth also runs the fixup routine in this case, but this would require
            // computing rm and is unnecessary. q' is already close enough. That is,
            // the true quotient, q is either b - 1 or b - 2.
            //
            // By the loop invariant, q <= b - 1, so we must show that q >= b - 2. We
            // do this by showing wnum / sdiv >= b - 2. Suppose wnum / sdiv < b - 2.
            // wnum and sdiv have the same most significant word, so:
            //
            //    wnum >= n0 * b^div_n
            //    sdiv <  (n0 + 1) * b^(d_div - 1)
            //
            // Thus:
            //
            //    b - 2 > wnum / sdiv
            //          > (n0 * b^div_n) / (n0 + 1) * b^(div_n - 1)
            //          = (n0 * b) / (n0 + 1)
            //
            //         (n0 + 1) * (b - 2) > n0 * b
            //    n0 * b + b - 2 * n0 - 2 > n0 * b
            //                      b - 2 > 2 * n0
            //                    b/2 - 1 > n0
            //
            // This contradicts the normalization condition, so q >= b - 2 and our
            // estimate is close enough.
        } else {
            // Estimate q' = floor(n0n1 / d0). Per Theorem B, q' - 2 <= q <= q', which
            // is slightly outside of our bounds.
            debug_assert!(n0 < d0);
            bn_div_rem_words(&mut q, &mut rm, n0, n1, d0);

            // Fix the estimate by examining one more word and adjusting q' as needed.
            // This is the second half of step D3 and is sufficient per exercises 19,
            // 20, and 21. Although only one iteration is needed to correct q + 2 to
            // q + 1, Knuth uses a loop. A loop will often also correct q + 1 to q,
            // saving the slightly more expensive underflow handling below.
            if div_n > 1 {
                let n2 = wnum[div_n - 2];
                let mut t2 = d1 as BnUllong * q as BnUllong;
                loop {
                    if t2 <= (((rm as BnUllong) << BN_BITS2) | n2 as BnUllong) {
                        break;
                    }
                    q = q.wrapping_sub(1);
                    rm = rm.wrapping_add(d0);
                    if rm < d0 {
                        // If rm overflows, the true value exceeds BN_ULONG and the next
                        // t2 comparison should exit the loop.
                        break;
                    }
                    t2 = t2.wrapping_sub(d1 as BnUllong);
                }
            }
        }

        // Knuth step D4 through D6: Now q' = q or q' = q + 1, and
        // -sdiv < wnum - sdiv * q < sdiv. If q' = q + 1, the subtraction will
        // underflow, and we fix it up below.
        tmp.d[div_n] = bn_mul_words(&mut tmp.d, &sdiv.d, div_n, q);
        if bn_sub_words_in_place(wnum, &tmp.d, div_n + 1) != 0 {
            q = q.wrapping_sub(1);
            // The final addition is expected to overflow, canceling the underflow.
            let carry = bn_add_words_in_place(wnum, &sdiv.d, div_n);
            wnum[div_n] = wnum[div_n].wrapping_add(carry);
        }

        // q is now correct, and wnum has been updated to the running remainder.
        res.d[i] = q;
    }

    // Trim leading zeros and correct any negative zeros.
    bn_set_minimal_width(&mut snum);
    bn_set_minimal_width(res);

    // Knuth step D8: Unnormalize. snum now contains the remainder.
    if let Some(rem) = rem {
        if !bn_rshift(rem, &snum, norm_shift) {
            return false;
        }
    }

    true
}

/// BN_mod sets `rem` to `numerator` mod `divisor`, with the sign of `numerator`.
/// (A macro around `BN_div` in include/openssl/bn.h.)
pub fn bn_mod(rem: &mut BigNum, numerator: &BigNum, divisor: &BigNum) -> bool {
    bn_div(None, Some(rem), numerator, divisor)
}

/// BN_nnmod is a non-negative modulo function. It acts like `BN_mod`, but
/// 0 <= `rem` < |`divisor`| is always true.
pub fn bn_nnmod(r: &mut BigNum, m: &BigNum, d: &BigNum) -> bool {
    if !bn_mod(r, m, d) {
        return false;
    }
    if !r.neg {
        return true;
    }

    // now -d < r < 0, so we have to set r := r + d. Ignoring the sign bits, this
    // is r = d - r.
    let rem = std::mem::take(r);
    bn_usub(r, d, &rem)
}

/// bn_reduce_once sets `r` to `a` mod `m` where 0 <= `a` < 2*`m`. It returns
/// zero if `a` >= `m` and a mask of all ones if `a` < `m`. Each array is `num`
/// words long, but `a` has an additional word specified by `carry`. `carry` must
/// be zero or one, as implied by the bounds on `a`.
///
/// (The comment in fipsmodule/bn/internal.h has the two return values swapped.
/// The code, and its use in `bn_div_consttime`, are as described here.)
///
/// Use `bn_reduce_once_in_place` if `r` and `a` must alias.
pub fn bn_reduce_once(
    r: &mut [BnUlong],
    a: &[BnUlong],
    carry: BnUlong,
    m: &[BnUlong],
    num: usize,
) -> BnUlong {
    // `r` = `a` - `m`. `bn_sub_words` performs the bulk of the subtraction, and
    // then we apply the borrow to `carry`.
    let carry = carry.wrapping_sub(bn_sub_words(r, a, m, num));
    // We know 0 <= `a` < 2*`m`, so -`m` <= `r` < `m`.
    //
    // If 0 <= `r` < `m`, `r` fits in `num` words and `carry` is zero. We then
    // wish to select `r` as the answer. Otherwise -m <= r < 0 and we wish to
    // return `r` + `m`, or `a`. `carry` must then be -1 or all ones. In both
    // cases, `carry` is a suitable input to `bn_select_words`.
    //
    // Although `carry` may be one if it was one on input and `bn_sub_words`
    // returns zero, this would give `r` > `m`, violating our input assumptions.
    debug_assert!(carry.wrapping_add(1) <= 1);
    // bn_select_words(r, carry, a /* r < 0 */, r /* r >= 0 */, num)
    for i in 0..num {
        r[i] = constant_time_select_w(carry, a[i], r[i]);
    }
    carry
}

/// bn_reduce_once_in_place behaves like `bn_reduce_once` but acts in-place on
/// `r`, using `tmp` as scratch space.
pub fn bn_reduce_once_in_place(
    r: &mut [BnUlong],
    carry: BnUlong,
    m: &[BnUlong],
    tmp: &mut [BnUlong],
    num: usize,
) -> BnUlong {
    // See `bn_reduce_once` for why this logic works.
    let carry = carry.wrapping_sub(bn_sub_words(tmp, r, m, num));
    debug_assert!(carry.wrapping_add(1) <= 1);
    // bn_select_words(r, carry, r /* tmp < 0 */, tmp /* tmp >= 0 */, num)
    for i in 0..num {
        r[i] = constant_time_select_w(carry, r[i], tmp[i]);
    }
    carry
}

/// bn_mod_sub_words sets `r` to `a` - `b` (mod `m`), using `tmp` as scratch
/// space. Each array is `num` words long. `a` and `b` must be < `m`.
pub fn bn_mod_sub_words(
    r: &mut [BnUlong],
    a: &[BnUlong],
    b: &[BnUlong],
    m: &[BnUlong],
    tmp: &mut [BnUlong],
    num: usize,
) {
    // r = a - b
    let borrow = bn_sub_words(r, a, b, num);
    // tmp = a - b + m
    bn_add_words(tmp, r, m, num);
    // bn_select_words(r, 0 - borrow, tmp /* r < 0 */, r /* r >= 0 */, num)
    let mask = (0 as BnUlong).wrapping_sub(borrow);
    for i in 0..num {
        r[i] = constant_time_select_w(mask, tmp[i], r[i]);
    }
}

/// bn_mod_add_words sets `r` to `a` + `b` (mod `m`), using `tmp` as scratch
/// space. Each array is `num` words long. `a` and `b` must be < `m`.
pub fn bn_mod_add_words(
    r: &mut [BnUlong],
    a: &[BnUlong],
    b: &[BnUlong],
    m: &[BnUlong],
    tmp: &mut [BnUlong],
    num: usize,
) {
    let carry = bn_add_words(r, a, b, num);
    bn_reduce_once_in_place(r, carry, m, tmp, num);
}

/// bn_mod_lshift_consttime acts like `BN_mod_lshift_quick`: it sets `r` to `a` *
/// 2^`n` mod `m`, where 0 <= `a` < `m`. `n` and the width of `m` are public.
pub fn bn_mod_lshift_consttime(r: &mut BigNum, a: &BigNum, n: i32, m: &BigNum) -> bool {
    if !bn_copy(r, a) || !bn_resize_words(r, m.width) {
        return false;
    }

    let mut tmp = BigNum::new();
    if !bn_wexpand(&mut tmp, m.width) {
        return false;
    }
    for _ in 0..n {
        // bn_mod_add_words(r->d, r->d, r->d, m->d, tmp->d, m->width)
        let carry = bn_double_words_in_place(&mut r.d, m.width);
        bn_reduce_once_in_place(&mut r.d, carry, &m.d, &mut tmp.d, m.width);
    }
    r.neg = false;
    true
}
