// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/montgomery.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

// There is no assembly here, so this follows the C code with
// `OPENSSL_BN_ASM_MONT` undefined: multiply, then reduce.

use super::*;

impl BnMontCtx {
    /// BN_MONT_CTX_new / bn_mont_ctx_init
    pub fn new() -> BnMontCtx {
        BnMontCtx::default()
    }
}

fn bn_mont_ctx_set_n_and_n0(mont: &mut BnMontCtx, mod_: &BigNum) -> bool {
    if bn_is_zero(mod_) {
        return false;
    }
    if !bn_is_odd(mod_) {
        return false;
    }
    if bn_is_negative(mod_) {
        return false;
    }
    if !bn_fits_in_words(mod_, BN_MONTGOMERY_MAX_WORDS) {
        return false;
    }

    // Save the modulus.
    if !bn_copy(&mut mont.n, mod_) {
        return false;
    }
    // `mont->N` is always stored minimally. Computing RR efficiently leaks the
    // size of the modulus. While the modulus may be private in RSA (one of the
    // primes), their sizes are public, so this is fine.
    bn_set_minimal_width(&mut mont.n);

    // Find n0 such that n0 * N == -1 (mod r).
    //
    // Only certain BN_BITS2<=32 platforms actually make use of n0[1]. For the
    // others, we could use a shorter R value and use faster `BN_ULONG`-based
    // math instead of `uint64_t`-based math, which would be double-precision.
    // However, currently only the assembler files know which is which.
    let n0 = bn_mont_n0(&mont.n);
    mont.n0[0] = n0 as BnUlong;
    #[cfg(target_pointer_width = "32")]
    {
        mont.n0[1] = (n0 >> BN_BITS2) as BnUlong;
    }
    true
}

/// BN_MONT_CTX_set sets up a Montgomery context given the modulus, `mod_`. The
/// modulus is public. It returns true on success and false if `mod_` is zero,
/// even, negative or longer than `BN_MONTGOMERY_MAX_WORDS`.
pub fn bn_mont_ctx_set(mont: &mut BnMontCtx, mod_: &BigNum) -> bool {
    if !bn_mont_ctx_set_n_and_n0(mont, mod_) {
        return false;
    }

    // Save RR = R**2 (mod N). R is the smallest power of 2**BN_BITS2 such that R
    // > mod. Even though the assembly on some 32-bit platforms works with 64-bit
    // values, using `BN_BITS2` here, rather than
    // `BN_MONT_CTX_N0_LIMBS * BN_BITS2`, is correct because R**2 will still be a
    // multiple of the latter as `BN_MONT_CTX_N0_LIMBS` is either one or two.
    let lg_big_r = (mont.n.width * BN_BITS2) as i32;
    let mut r_squared = BigNum::new();
    bn_set_bit(&mut r_squared, lg_big_r * 2)
        && bn_mod(&mut mont.rr, &r_squared, &mont.n)
        && bn_resize_words(&mut mont.rr, mont.n.width)
}

/// BN_MONT_CTX_new_for_modulus returns a fresh `BN_MONT_CTX` given the modulus,
/// `mod_`. The modulus is public. It returns `None` on error; see
/// `bn_mont_ctx_set`.
pub fn bn_mont_ctx_new_for_modulus(mod_: &BigNum) -> Option<BnMontCtx> {
    let mut mont = BnMontCtx::new();
    if !bn_mont_ctx_set(&mut mont, mod_) {
        return None;
    }
    Some(mont)
}

/// BN_MONT_CTX_new_consttime behaves like `BN_MONT_CTX_new_for_modulus` but
/// treats `mod_` as secret, except for its bit width.
pub fn bn_mont_ctx_new_consttime(mod_: &BigNum) -> Option<BnMontCtx> {
    let mut mont = BnMontCtx::new();
    if !bn_mont_ctx_set_n_and_n0(&mut mont, mod_) || !bn_mont_ctx_set_rr_consttime(&mut mont) {
        return None;
    }
    Some(mont)
}

/// BN_to_montgomery sets `ret` equal to `a` in the Montgomery domain. `a` is
/// assumed to be in the range [0, n), where `n` is the Montgomery modulus.
pub fn bn_to_montgomery(ret: &mut BigNum, a: &BigNum, mont: &BnMontCtx) -> bool {
    bn_mod_mul_montgomery(ret, a, &mont.rr, mont)
}

fn bn_from_montgomery_in_place(r: &mut [BnUlong], a: &mut [BnUlong], mont: &BnMontCtx) -> bool {
    let n = &mont.n.d;
    let num_n = mont.n.width;
    if r.len() != num_n || a.len() != 2 * num_n {
        return false;
    }

    // Add multiples of `n` to `r` until R = 2^(nl * BN_BITS2) divides it. On
    // input, we had `r` < `n` * R, so now `r` < 2 * `n` * R. Note that `r`
    // includes `carry` which is stored separately.
    let n0 = mont.n0[0];
    let mut carry: BnUlong = 0;
    for i in 0..num_n {
        let w = a[i].wrapping_mul(n0);
        let v = bn_mul_add_words(&mut a[i..], n, num_n, w);
        a[i + num_n] = crypto_addc_w(a[i + num_n], v, carry, &mut carry);
    }

    // Shift `num_n` words to divide by R. We have `a` < 2 * `n`. Note that `a`
    // includes `carry` which is stored separately.
    let a = &a[num_n..];

    // `a` thus requires at most one additional subtraction `n` to be reduced.
    bn_reduce_once(r, a, carry, n, num_n);
    true
}

fn bn_from_montgomery_word(ret: &mut BigNum, r: &mut BigNum, mont: &BnMontCtx) -> bool {
    if r.neg {
        return false;
    }

    let n = &mont.n;
    if n.width == 0 {
        ret.width = 0;
        return true;
    }

    let max = 2 * n.width; // carry is stored separately
    if !bn_resize_words(r, max) || !bn_wexpand(ret, n.width) {
        return false;
    }

    ret.width = n.width;
    ret.neg = false;
    bn_from_montgomery_in_place(&mut ret.d[..n.width], &mut r.d[..max], mont)
}

/// BN_from_montgomery sets `r` equal to `a` * R^-1, i.e. translates values out
/// of the Montgomery domain. `a` is assumed to be in the range [0, n*R), where
/// `n` is the Montgomery modulus.
pub fn bn_from_montgomery(r: &mut BigNum, a: &BigNum, mont: &BnMontCtx) -> bool {
    let mut t = BigNum::new();
    if !bn_copy(&mut t, a) {
        return false;
    }

    bn_from_montgomery_word(r, &mut t, mont)
}

fn bn_mod_mul_montgomery_fallback(r: &mut BigNum, a: &BigNum, b: &BigNum, mont: &BnMontCtx) -> bool {
    let mut tmp = BigNum::new();

    if std::ptr::eq(a, b) {
        if !bn_sqr_consttime(&mut tmp, a) {
            return false;
        }
    } else {
        if !bn_mul_consttime(&mut tmp, a, b) {
            return false;
        }
    }

    // reduce from aRR to aR
    if !bn_from_montgomery_word(r, &mut tmp, mont) {
        return false;
    }

    true
}

/// BN_mod_mul_montgomery set `r` equal to `a` * `b`, in the Montgomery domain.
/// Both `a` and `b` must already be in the Montgomery domain (by
/// `BN_to_montgomery`). In particular, `a` and `b` are assumed to be in the
/// range [0, n), where `n` is the Montgomery modulus.
///
/// Passing the same `BigNum` as `a` and `b` selects the faster squaring code.
pub fn bn_mod_mul_montgomery(r: &mut BigNum, a: &BigNum, b: &BigNum, mont: &BnMontCtx) -> bool {
    if a.neg || b.neg {
        return false;
    }

    bn_mod_mul_montgomery_fallback(r, a, b, mont)
}

/// bn_to_montgomery_small sets `r` to `a` translated to the Montgomery domain.
/// `r` and `a` are `num` words long, which must be `mont.n.width`. `a` must be
/// fully reduced.
pub fn bn_to_montgomery_small(r: &mut [BnUlong], a: &[BnUlong], num: usize, mont: &BnMontCtx) {
    bn_mod_mul_montgomery_small(r, a, &mont.rr.d, num, mont);
}

/// bn_from_montgomery_small sets `r` to `a` translated out of the Montgomery
/// domain. `r.len()` must be `mont.n.width`. `a` must be at most `mont.n`^2.
///
/// Unlike most of these functions, only `r.len()` is bounded by
/// `BN_SMALL_MAX_WORDS`. `a.len()` may exceed it, but must be at most
/// 2 * `r.len()`.
pub fn bn_from_montgomery_small(r: &mut [BnUlong], a: &[BnUlong], mont: &BnMontCtx) {
    let num_r = r.len();
    let num_a = a.len();
    assert!(num_r == mont.n.width && num_r <= BN_SMALL_MAX_WORDS && num_a <= 2 * num_r);
    let mut tmp: [BnUlong; BN_SMALL_MAX_WORDS * 2] = [0; BN_SMALL_MAX_WORDS * 2];
    tmp[..num_a].copy_from_slice(a);
    assert!(bn_from_montgomery_in_place(r, &mut tmp[..2 * num_r], mont));
    bn_cleanse_words(&mut tmp[..2 * num_r]);
}

/// bn_mod_mul_montgomery_small sets `r` to `a` * `b` mod `mont.n`. Both inputs
/// and outputs are in the Montgomery domain. Each array is `num` words long,
/// which must be `mont.n.width`. `a` and `b` may alias, which selects the faster
/// squaring code. `a` and `b` must be reduced on input.
pub fn bn_mod_mul_montgomery_small(
    r: &mut [BnUlong],
    a: &[BnUlong],
    b: &[BnUlong],
    num: usize,
    mont: &BnMontCtx,
) {
    assert!(num == mont.n.width && num <= BN_SMALL_MAX_WORDS);

    // Compute the product.
    let mut tmp: [BnUlong; 2 * BN_SMALL_MAX_WORDS] = [0; 2 * BN_SMALL_MAX_WORDS];
    if std::ptr::eq(a.as_ptr(), b.as_ptr()) {
        bn_sqr_small(&mut tmp[..2 * num], &a[..num]);
    } else {
        bn_mul_small(&mut tmp[..2 * num], &a[..num], &b[..num]);
    }

    // Reduce.
    assert!(bn_from_montgomery_in_place(&mut r[..num], &mut tmp[..2 * num], mont));
    bn_cleanse_words(&mut tmp[..2 * num]);
}

// C allows `r` to alias `a` or `b` above. The product goes to a temporary first,
// so the aliased calls only differ in where Rust sees the borrow of `r` end.

/// bn_mod_mul_montgomery_small_in_place is
/// `bn_mod_mul_montgomery_small(r, r, b, num, mont)`.
pub fn bn_mod_mul_montgomery_small_in_place(r: &mut [BnUlong], b: &[BnUlong], num: usize, mont: &BnMontCtx) {
    assert!(num == mont.n.width && num <= BN_SMALL_MAX_WORDS);

    let mut tmp: [BnUlong; 2 * BN_SMALL_MAX_WORDS] = [0; 2 * BN_SMALL_MAX_WORDS];
    bn_mul_small(&mut tmp[..2 * num], &r[..num], &b[..num]);

    assert!(bn_from_montgomery_in_place(&mut r[..num], &mut tmp[..2 * num], mont));
    bn_cleanse_words(&mut tmp[..2 * num]);
}

/// bn_mod_sqr_montgomery_small_in_place is
/// `bn_mod_mul_montgomery_small(r, r, r, num, mont)`.
pub fn bn_mod_sqr_montgomery_small_in_place(r: &mut [BnUlong], num: usize, mont: &BnMontCtx) {
    assert!(num == mont.n.width && num <= BN_SMALL_MAX_WORDS);

    let mut tmp: [BnUlong; 2 * BN_SMALL_MAX_WORDS] = [0; 2 * BN_SMALL_MAX_WORDS];
    bn_sqr_small(&mut tmp[..2 * num], &r[..num]);

    assert!(bn_from_montgomery_in_place(&mut r[..num], &mut tmp[..2 * num], mont));
    bn_cleanse_words(&mut tmp[..2 * num]);
}
