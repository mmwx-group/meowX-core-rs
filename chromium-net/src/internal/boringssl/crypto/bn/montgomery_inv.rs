// Copyright 2016 Brian Smith.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/montgomery_inv.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::*;

const _: () = assert!(
    BN_BYTES * BN_MONT_CTX_N0_LIMBS == size_of::<u64>(),
    "uint64_t is insufficient precision for n0"
);

pub fn bn_mont_n0(n: &BigNum) -> u64 {
    // These conditions are checked by the caller, `BN_MONT_CTX_set` or
    // `BN_MONT_CTX_new_consttime`.
    debug_assert!(!bn_is_zero(n));
    debug_assert!(!bn_is_negative(n));
    debug_assert!(bn_is_odd(n));

    // r == 2**(BN_MONT_CTX_N0_LIMBS * BN_BITS2) ensures that we can do integer
    // division by `r` by simply ignoring `BN_MONT_CTX_N0_LIMBS` limbs. Similarly,
    // we can calculate values modulo `r` by just looking at the lowest
    // `BN_MONT_CTX_N0_LIMBS` limbs. This is what makes Montgomery multiplication
    // efficient.
    //
    // As shown in Algorithm 1 of "Fast Prime Field Elliptic Curve Cryptography
    // with 256 Bit Primes" by Shay Gueron and Vlad Krasnov, in the loop of a
    // multi-limb Montgomery multiplication of `a * b (mod n)`, given the
    // unreduced product `t == a * b`, we repeatedly calculate:
    //
    //    t1 := t % r         `t1` is `t`'s lowest limb (see previous paragraph).
    //    t2 := t1*n0*n
    //    t3 := t + t2
    //    t := t3 / r         copy all limbs of `t3` except the lowest to `t`.
    //
    // In the last step, it would only make sense to ignore the lowest limb of
    // `t3` if it were zero. The middle steps ensure that this is the case:
    //
    //                            t3 ==  0 (mod r)
    //                        t + t2 ==  0 (mod r)
    //                   t + t1*n0*n ==  0 (mod r)
    //                       t1*n0*n == -t (mod r)
    //                        t*n0*n == -t (mod r)
    //                          n0*n == -1 (mod r)
    //                            n0 == -1/n (mod r)
    //
    // Thus, in each iteration of the loop, we multiply by the constant factor
    // `n0`, the negative inverse of n (mod r).

    // n_mod_r = n % r. As explained above, this is done by taking the lowest
    // `BN_MONT_CTX_N0_LIMBS` limbs of `n`.
    #[cfg(target_pointer_width = "64")]
    let n_mod_r = n.d[0];
    #[cfg(target_pointer_width = "32")]
    let n_mod_r = {
        let mut n_mod_r = n.d[0] as u64;
        if n.width > 1 {
            n_mod_r |= (n.d[1] as u64) << BN_BITS2;
        }
        n_mod_r
    };

    // A 64-bit inverse is enough precision to invert by r. (r is also currently
    // always 2^64.)
    bn_neg_inv_mod_u64(n_mod_r)
}

// bn_neg_inv_mod_u64 calculates -1/n mod 2^64. `n` must be odd.
fn bn_neg_inv_mod_u64(n: u64) -> u64 {
    // This is a modified version of the technique described in
    // https://crypto.stackexchange.com/a/47496 and
    // https://bearssl.org/bigint.html#montgomery-reduction-and-multiplication. We
    // modify it to compute the negative inverse directly so that, on 32-bit,
    // negation happens before we go to double-word precision, instead of at the
    // end.
    //
    // If r = -n^-1 (mod m), then r * (r*n + 2) is -n^(-1) (mod m^2). This is
    // because, for some k, r*n = k*m - 1. Then:
    //
    //     r*n * (r*n + 2) = (k*m - 1) * (k*m + 1) = k^2*m^2 - 1 = -1 (mod m^2)
    //
    // We start with the negative inverse mod some small power of 2 and square the
    // modulus up to 2^64. n = n^-1 (mod 8) for all odd n, so r = -n (mod 8). From
    // there, four iterations are enough for 2^32 and five for 2^64.
    debug_assert!(n % 2 == 1);
    #[cfg(target_pointer_width = "32")]
    {
        // Compute the result mod 2^32 first.
        let n32 = n as u32;
        let mut r = 0u32.wrapping_sub(n32);
        for _ in 0..4 {
            r = r.wrapping_mul(r.wrapping_mul(n32).wrapping_add(2));
        }
        // Run one more double-word iteration to get the result mod 2^64.
        let r = r as u64;
        r.wrapping_mul(r.wrapping_mul(n).wrapping_add(2))
    }
    #[cfg(target_pointer_width = "64")]
    {
        let mut r = 0u64.wrapping_sub(n);
        for _ in 0..5 {
            r = r.wrapping_mul(r.wrapping_mul(n).wrapping_add(2));
        }
        r
    }
}

/// bn_mont_ctx_set_RR_consttime initializes `mont.rr`. It returns true on
/// success and false on error. `mont.n` and `mont.n0` must have been
/// initialized already. The bit width of `mont.n` is assumed public, but
/// `mont.n` is otherwise treated as secret.
pub fn bn_mont_ctx_set_rr_consttime(mont: &mut BnMontCtx) -> bool {
    debug_assert!(!bn_is_zero(&mont.n));
    debug_assert!(!bn_is_negative(&mont.n));
    debug_assert!(bn_is_odd(&mont.n));
    debug_assert!(bn_minimal_width(&mont.n) == mont.n.width);

    let n_bits = bn_num_bits(&mont.n);
    debug_assert!(n_bits != 0);
    if n_bits == 1 {
        bn_zero(&mut mont.rr);
        return bn_resize_words(&mut mont.rr, mont.n.width);
    }

    let lg_big_r = (mont.n.width * BN_BITS2) as u32;
    debug_assert!(lg_big_r >= n_bits);

    // RR is R, or 2^lgBigR, in the Montgomery domain. We can compute 2 in the
    // Montgomery domain, 2R or 2^(lgBigR+1), and then use Montgomery
    // square-and-multiply to exponentiate.
    //
    // The square steps take 2^n R to (2^n)*(2^n) R = 2^2n R. This is the same as
    // doubling 2^n R, n times (doubling any x, n times, computes 2^n * x). When n
    // is below some threshold, doubling is faster; when above, squaring is
    // faster. From benchmarking various 32-bit and 64-bit architectures, the word
    // count seems to work well as a threshold. (Doubling scales linearly and
    // Montgomery reduction scales quadratically, so the threshold should scale
    // roughly linearly.)
    //
    // The multiply steps take 2^n R to 2*2^n R = 2^(n+1) R. It is faster to
    // double the value instead, so the square-and-multiply exponentiation would
    // become square-and-double. However, when using the word count as the
    // threshold, it turns out that no multiply/double steps will be needed at
    // all, because squaring any x, i times, computes x^(2^i):
    //
    //   (2^threshold)^(2^BN_BITS2_LG) R
    //   (2^mont->N.width)^BN_BITS2 R
    // = 2^(mont->N.width*BN_BITS2) R
    // = 2^lgBigR R
    // = RR
    let threshold = mont.n.width as u32;

    // Calculate 2^threshold R = 2^(threshold + lgBigR) by doubling. The
    // first n_bits - 1 doubles can be skipped because we don't need to reduce.
    //
    // As in C, `mont.rr` must be zero on entry.
    let mut rr = BigNum::new();
    if !bn_set_bit(&mut mont.rr, n_bits as i32 - 1)
        || !bn_mod_lshift_consttime(
            &mut rr,
            &mont.rr,
            (threshold + (lg_big_r - (n_bits - 1))) as i32,
            &mont.n,
        )
    {
        return false;
    }

    // The above steps are the same regardless of the threshold. The steps below
    // need to be modified if the threshold changes.
    debug_assert!(threshold as usize == mont.n.width);
    let mut tmp = BigNum::new();
    for _ in 0..BN_BITS2_LG {
        // BN_mod_mul_montgomery(&mont->RR, &mont->RR, &mont->RR, mont, ctx)
        if !bn_mod_mul_montgomery(&mut tmp, &rr, &rr, mont) {
            return false;
        }
        std::mem::swap(&mut rr, &mut tmp);
    }

    mont.rr = rr;
    bn_resize_words(&mut mont.rr, mont.n.width)
}
