// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/mldsa/mldsa.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Arithmetic for the verification branch of mldsa.cc.inc.
//
// Where C and Go pass the same object as an output and an input, the functions
// here take one `&mut` parameter.

use super::*;
use crate::internal::boringssl::crypto::internal::{constant_time_select_32, CryptoWord};

// 2^23 - 2^13 + 1
pub(super) const PRIME: u32 = 8380417;
// Inverse of -PRIME modulo 2^32
const PRIME_NEG_INVERSE: u32 = 4236238847;
const DROPPED_BITS: u32 = 13;
const HALF_PRIME: u32 = (PRIME - 1) / 2;
// 256^-1 * R^2 mod PRIME. This is not 256^-1 in Montgomery form, but 256^-1
// doubly-converted to Montgomery form.
const INVERSE_DEGREE_DOUBLE_MONTGOMERY: u64 = 41978;

// Serialized lengths from include/openssl/mldsa.h.
pub const PUBLIC_KEY_BYTES_65: usize = 1952;
pub const SIGNATURE_BYTES_65: usize = 3309;
pub const PUBLIC_KEY_BYTES_87: usize = 2592;
pub const SIGNATURE_BYTES_87: usize = 4627;
pub const PUBLIC_KEY_BYTES_44: usize = 1312;
pub const SIGNATURE_BYTES_44: usize = 2420;

pub(super) struct Params {
    pub(super) k: usize,
    pub(super) l: usize,
    pub(super) signature_bytes: usize,
    pub(super) tau: usize,
    pub(super) lambda_bytes: usize,
    pub(super) gamma1_bits: usize,
    pub(super) w1_bits: usize,
    pub(super) gamma2_divisor: u32,
    pub(super) beta: u32,
    pub(super) omega: usize,
}

pub(super) static PARAMS_44: Params = Params {
    k: 4,
    l: 4,
    signature_bytes: SIGNATURE_BYTES_44,
    tau: 39,
    lambda_bytes: 16,
    gamma1_bits: 17,
    w1_bits: 6,
    gamma2_divisor: 88,
    beta: 78,
    omega: 80,
};
pub(super) static PARAMS_65: Params = Params {
    k: 6,
    l: 5,
    signature_bytes: SIGNATURE_BYTES_65,
    tau: 49,
    lambda_bytes: 24,
    gamma1_bits: 19,
    w1_bits: 4,
    gamma2_divisor: 32,
    beta: 196,
    omega: 55,
};
pub(super) static PARAMS_87: Params = Params {
    k: 8,
    l: 7,
    signature_bytes: SIGNATURE_BYTES_87,
    tau: 60,
    lambda_bytes: 32,
    gamma1_bits: 19,
    w1_bits: 4,
    gamma2_divisor: 32,
    beta: 120,
    omega: 75,
};

// The `debug_assert!`s below are `declassify_assert` or `assert` in the C code,
// which are also compiled out of release builds.

// Reduces x mod PRIME in constant time, where 0 <= x < 2*PRIME.
#[inline(always)]
fn reduce_once(x: u32) -> u32 {
    debug_assert!(x < 2 * PRIME);
    // return x < PRIME ? x : x - PRIME;
    let subtracted = x.wrapping_sub(PRIME);
    let mask = 0u32.wrapping_sub(subtracted >> 31);
    // Although this is a constant-time select, we omit a value barrier here.
    // Value barriers impede auto-vectorization (likely because it forces the
    // value to transit through a general-purpose register). This is a difference
    // of 1.4x to 1.5x in signing performance.
    mask & x | !mask & subtracted
}

// reduce_from_u32 returns `x mod PRIME`. `x` can be any `u32`.
#[inline(always)]
fn reduce_from_u32(x: u32) -> u32 {
    // PRIME is 2^23 - 2^13 + 1. We first split `x` into the upper 9 bits and the
    // lower 23 bits:
    let (hi, lo) = (x >> 23, x & ((1 << 23) - 1));
    // 2^23 = 2^13 - 1 mod PRIME
    //    x = hi * 2^23 + lo
    //      = hi * 2^13 - hi + lo mod PRIME
    //
    // This value does not overflow and is below 2 * PRIME. We can `reduce_once`.
    reduce_once((hi << 13).wrapping_sub(hi).wrapping_add(lo))
}

// Returns the absolute value modulo PRIME.
#[inline(always)]
fn abs_mod_prime(x: u32) -> u32 {
    debug_assert!(x < PRIME);
    // return x <= HALF_PRIME ? x : PRIME - x;
    let mut mask = x.wrapping_sub(HALF_PRIME).wrapping_sub(1);
    mask = 0u32.wrapping_sub(mask >> 31);
    constant_time_select_32(mask as CryptoWord, x, PRIME.wrapping_sub(x))
}

// Returns the maximum of two values in constant time. Each value must be less
// than PRIME.
#[inline(always)]
fn maximum_reduced(x: u32, y: u32) -> u32 {
    debug_assert!(x < PRIME);
    debug_assert!(y < PRIME);
    // return x < y ? y : x;
    let mut mask = x.wrapping_sub(y);
    mask = 0u32.wrapping_sub(mask >> 31);
    constant_time_select_32(mask as CryptoWord, y, x)
}

#[inline(always)]
pub(super) fn mod_sub(a: u32, b: u32) -> u32 {
    debug_assert!(a < PRIME);
    debug_assert!(b < PRIME);
    let r = a.wrapping_sub(b);
    // return r < 0 ? r + PRIME : r;
    let mask = 0u32.wrapping_sub(r >> 31);
    // See `reduce_once` for why this does not have a value barrier.
    mask & r.wrapping_add(PRIME) | !mask & r
}

fn scalar_add(lhs: &mut Scalar, rhs: &Scalar) {
    for i in 0..DEGREE {
        lhs[i] = reduce_once(lhs[i].wrapping_add(rhs[i]));
    }
}

fn scalar_sub(lhs: &mut Scalar, rhs: &Scalar) {
    for i in 0..DEGREE {
        lhs[i] = mod_sub(lhs[i], rhs[i]);
    }
}

// reduce_montgomery_partial returns a number equivalent to x * R^-1 mod PRIME.
// The output is less than 2 * PRIME. `x` must be at most PRIME * 2^32.
#[inline(always)]
fn reduce_montgomery_partial(x: u64) -> u32 {
    debug_assert!(x <= (PRIME as u64) << 32);
    let a = (x as u32).wrapping_mul(PRIME_NEG_INVERSE) as u64;
    let b = x.wrapping_add(a.wrapping_mul(PRIME as u64));
    debug_assert!(b & 0xffffffff == 0);
    (b >> 32) as u32
}

// reduce_montgomery returns x * R^-1 mod PRIME, fully reduced. `x` must be at
// most PRIME * 2^32.
#[inline(always)]
fn reduce_montgomery(x: u64) -> u32 {
    reduce_once(reduce_montgomery_partial(x))
}

// Montgomery-multiply two scalars in the number theoretically transformed
// state. Each term gains an extra R^-1 term, which is expected to be canceled
// by `scalar_inverse_ntt_montgomery`.
fn scalar_mult_montgomery(out: &mut Scalar, lhs: &Scalar, rhs: &Scalar) {
    for i in 0..DEGREE {
        out[i] = reduce_montgomery((lhs[i] as u64).wrapping_mul(rhs[i] as u64));
    }
}

// In place number theoretic transform of a given scalar.
//
// FIPS 204, Algorithm 41 (`NTT`).
pub(super) fn scalar_ntt(s: &mut Scalar) {
    // Intermediate values of `s` are not fully reduced. Each iteration of the
    // outer loop writes to every element of `s` exactly once. Each write adds
    // less than 2*PRIME to some value from the previous iteration. After eight
    // iterations, each element will be less than 17*PRIME. This fits in `u32`, so
    // we never overflow.
    let (mut step, mut offset) = (1, 128);
    while step <= 128 {
        let mut k = 0;
        for i in 0..step {
            let step_root = NTT_ROOTS_MONTGOMERY[step + i];
            for j in k..k + offset {
                let even = s[j];
                // `reduce_montgomery_partial` works on values up to PRIME*R.
                // `step_root < PRIME` because it's static data. `s[...] < R`
                // because it's 32-bit.
                let odd = reduce_montgomery_partial((step_root as u64).wrapping_mul(s[j + offset] as u64));
                s[j] = even.wrapping_add(odd);
                s[j + offset] = even.wrapping_add(2 * PRIME).wrapping_sub(odd);
            }
            k += 2 * offset;
        }
        (step, offset) = (step * 2, offset / 2);
    }
    // Now `s` is correct but the elements are not fully reduced. Reduce them.
    for i in 0..DEGREE {
        s[i] = reduce_from_u32(s[i]);
    }
}

// In place inverse number theoretic transform of a given scalar, but with each
// term multiplied by an extra factor of R. This is function is intended to be
// used with products that have gone through `reduce_montgomery` one extra time,
// so the extra R^-1 term is canceled out.
//
// FIPS 204, Algorithm 42 (`NTT^-1`).
fn scalar_inverse_ntt_montgomery(s: &mut Scalar) {
    // Intermediate values of `s` are not fully reduced. Each iteration of the
    // outer loop writes to every element of `s` exactly once. Each write either
    // adds two values from the previous iteration, or is at most 2 * PRIME. After
    // eight iterations, each element will be less than 2^8 * PRIME = 256 * PRIME.
    // This fits in `u32`, so we never overflow.
    let (mut step, mut offset) = (128, 1);
    while step > 0 {
        let mut k = 0;
        for i in 0..step {
            let step_root = PRIME - NTT_ROOTS_MONTGOMERY[step + (step - 1 - i)];
            for j in k..k + offset {
                let (even, odd) = (s[j], s[j + offset]);
                s[j] = odd.wrapping_add(even);
                // `reduce_montgomery_partial` works on values up to PRIME*R.
                // `step_root < PRIME` because it's static data. The other term is
                // less than R because it's 32-bit, and does not overflow because
                // `odd` is at most 128 * PRIME per the above.
                s[j + offset] = reduce_montgomery_partial(
                    (step_root as u64).wrapping_mul((128 * PRIME).wrapping_add(even).wrapping_sub(odd) as u64),
                );
            }
            k += 2 * offset;
        }
        (step, offset) = (step / 2, offset * 2);
    }
    // `INVERSE_DEGREE_DOUBLE_MONTGOMERY` has been double-converted to Montgomery
    // form, so the result is an extra R term in the final result. This also fully
    // reduces the partially-reduced values above.
    for i in 0..DEGREE {
        s[i] = reduce_montgomery((s[i] as u64).wrapping_mul(INVERSE_DEGREE_DOUBLE_MONTGOMERY));
    }
}

pub(super) fn vector_zero(out: &mut [Scalar]) {
    for i in 0..out.len() {
        out[i] = [0; DEGREE];
    }
}

pub(super) fn vector_sub(lhs: &mut [Scalar], rhs: &[Scalar]) {
    for i in 0..lhs.len() {
        scalar_sub(&mut lhs[i], &rhs[i]);
    }
}

pub(super) fn vector_mult_scalar_montgomery(lhs: &mut [Scalar], rhs: &Scalar) {
    for i in 0..lhs.len() {
        let v = lhs[i];
        scalar_mult_montgomery(&mut lhs[i], &v, rhs);
    }
}

pub(super) fn vector_ntt(a: &mut [Scalar]) {
    for i in 0..a.len() {
        scalar_ntt(&mut a[i]);
    }
}

pub(super) fn vector_inverse_ntt_montgomery(a: &mut [Scalar]) {
    for i in 0..a.len() {
        scalar_inverse_ntt_montgomery(&mut a[i]);
    }
}

pub(super) fn matrix_mult_montgomery(out: &mut [Scalar], m: &[Scalar], a: &[Scalar]) {
    vector_zero(out);
    for i in 0..out.len() {
        for j in 0..a.len() {
            let mut product: Scalar = [0; DEGREE];
            scalar_mult_montgomery(&mut product, &m[i * a.len() + j], &a[j]);
            scalar_add(&mut out[i], &product);
        }
    }
}

/* Rounding & hints */

// Scale back previously rounded value.
fn scale_power2_round(r1: u32) -> u32 {
    // Pre-condition: 0 <= r1 <= 2^10 - 1
    debug_assert!(r1 < (1 << 10));
    // Post-condition: 0 <= out <= 2^23 - 2^13 = PRIME - 1
    r1 << DROPPED_BITS
}

impl Params {
    // FIPS 204, Algorithm 37 (`HighBits`).
    pub(super) fn high_bits(&self, x: u32) -> u32 {
        // Reference description (given 0 <= x < q):
        //
        // ```
        // int32_t r0 = x mod+- (2 * gamma2);
        // if (x - r0 == q - 1) {
        //   return 0;
        // } else {
        //   return (x - r0) / (2 * gamma2);
        // }
        // ```
        //
        let mut r1 = (x + 127) >> 7;
        if self.gamma2_divisor == 32 {
            // Below is the formula taken from the reference implementation.
            //
            // Here, Gamma2 == 2^18 - 2^8
            // This returns ((ceil(x / 2^7) * (2^10 + 1) + 2^21) / 2^22) mod 2^4
            r1 = (r1 * 1025 + (1 << 21)) >> 22;
            r1 &= 15;
        } else {
            // 1488/2^24 is close enough to 1/1488 so that r1 becomes x/(2 gamma2)
            // rounded down.
            r1 = (r1 * 11275 + (1 << 23)) >> 24;

            // For corner-case r1 = (Q-1)/(2 gamma2) = 44, we have to set r1=0.
            r1 ^= ((43u32.wrapping_sub(r1) as i32) >> 31) as u32 & r1;
        }
        r1
    }

    // FIPS 204, Algorithm 36 (`Decompose`).
    pub(super) fn decompose(&self, r: u32) -> (u32, i32) {
        let r1 = self.high_bits(r);
        let mut r0 = r as i32 - r1 as i32 * 2 * ((PRIME - 1) / self.gamma2_divisor) as i32;
        r0 -= ((HALF_PRIME as i32 - r0) >> 31) & PRIME as i32;
        (r1, r0)
    }

    // FIPS 204, Algorithm 40 (`UseHint`).
    pub(super) fn use_hint_vartime(&self, h: u32, r: u32) -> u32 {
        let (r1, r0) = self.decompose(r);
        if h != 0 {
            if self.gamma2_divisor == 32 {
                if r0 > 0 {
                    // (Q-1)/(2 gamma2) = m = 16, thus `mod m` in the spec turns into
                    // `& 15`.
                    return (r1 + 1) & 15;
                }
                return r1.wrapping_sub(1) & 15;
            }
            // m = 44
            if r0 > 0 {
                if r1 == 43 {
                    return 0;
                }
                return r1 + 1;
            }
            if r1 == 0 {
                return 43;
            }
            return r1 - 1;
        }
        r1
    }
}

fn scalar_scale_power2_round(out: &mut Scalar, r#in: &Scalar) {
    for i in 0..DEGREE {
        out[i] = scale_power2_round(r#in[i]);
    }
}

fn scalar_max(max: &mut u32, s: &Scalar) {
    for i in 0..DEGREE {
        *max = maximum_reduced(*max, abs_mod_prime(s[i]));
    }
}

impl Params {
    fn scalar_use_hint_vartime(&self, r: &mut Scalar, h: &Scalar) {
        for i in 0..DEGREE {
            r[i] = self.use_hint_vartime(h[i], r[i]);
        }
    }
}

pub(super) fn vector_scale_power2_round(out: &mut [Scalar], r#in: &[Scalar]) {
    for i in 0..out.len() {
        scalar_scale_power2_round(&mut out[i], &r#in[i]);
    }
}

pub(super) fn vector_max(a: &[Scalar]) -> u32 {
    let mut max = 0;
    for i in 0..a.len() {
        scalar_max(&mut max, &a[i]);
    }
    max
}

impl Params {
    pub(super) fn vector_use_hint_vartime(&self, r: &mut [Scalar], h: &[Scalar]) {
        for i in 0..r.len() {
            self.scalar_use_hint_vartime(&mut r[i], &h[i]);
        }
    }
}
