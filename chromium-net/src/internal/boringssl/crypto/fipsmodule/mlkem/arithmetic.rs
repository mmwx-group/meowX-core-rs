// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/mlkem/mlkem.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) const DEGREE: usize = 256;
pub(super) const BARRETT_MULTIPLIER: u64 = 1290167;
pub(super) const BARRETT_SHIFT: u32 = 32;
pub(super) const PRIME: u16 = 3329;
pub(super) const LOG2_PRIME: usize = 12;
pub(super) const HALF_PRIME: u16 = (PRIME - 1) / 2;
// INVERSE_DEGREE is 128^-1 mod 3329; 128 because PRIME does not have a 512th
// root of unity.
pub(super) const INVERSE_DEGREE: u32 = 3303;

// The default Chromium client negotiates X25519MLKEM768.
pub(super) const RANK: usize = 3;
pub(super) const DU: usize = 10;
pub(super) const DV: usize = 4;
pub(super) const ENCODED_VECTOR_SIZE: usize = LOG2_PRIME * DEGREE / 8 * RANK;
pub const PUBLIC_KEY_BYTES: usize = ENCODED_VECTOR_SIZE + 32;
pub(super) const COMPRESSED_VECTOR_SIZE: usize = DU * RANK * DEGREE / 8;
pub const CIPHERTEXT_BYTES: usize = COMPRESSED_VECTOR_SIZE + DV * DEGREE / 8;
pub const SHARED_SECRET_BYTES: usize = 32;
pub const SEED_BYTES: usize = 64;

// On every function entry and exit, 0 <= c < PRIME for each element.
pub(super) type Scalar = [u16; DEGREE];
pub(super) type Vector = [Scalar; RANK];
pub(super) type Matrix = [[Scalar; RANK]; RANK];

// The `debug_assert!`s below are `declassify_assert` in the C code, which is
// also compiled out of release builds.

// reduce_once reduces 0 <= x < 2*PRIME, mod PRIME.
#[inline(always)]
pub(super) fn reduce_once(x: u16) -> u16 {
    debug_assert!(x < 2 * PRIME);
    let subtracted = x.wrapping_sub(PRIME);
    let mask = 0u16.wrapping_sub(subtracted >> 15);
    // Although this is a constant-time select, we omit a value barrier here.
    // Value barriers impede auto-vectorization (likely because it forces the
    // value to transit through a general-purpose register). On AArch64, this is a
    // difference of 2x.
    //
    // We usually add value barriers to selects because Clang turns consecutive
    // selects with the same condition into a branch instead of CMOV/CSEL. This
    // condition does not occur in ML-KEM, so omitting it seems to be safe so far,
    // but see `scalar_centered_binomial_distribution_eta2_with_prf`.
    mask & x | !mask & subtracted
}

// reduce_partial returns a number equivalent to x mod PRIME. The output is
// less than 2 * PRIME. `x` can be any `u32`.
#[inline(always)]
fn reduce_partial(x: u32) -> u32 {
    let product = (x as u64).wrapping_mul(BARRETT_MULTIPLIER);
    let quotient = (product >> BARRETT_SHIFT) as u32;
    x.wrapping_sub(quotient.wrapping_mul(PRIME as u32))
}

// constant time reduce x mod PRIME using Barrett reduction. `x` can be any
// `u32`.
#[inline(always)]
fn reduce(x: u32) -> u16 {
    reduce_once(reduce_partial(x) as u16)
}

// In place number theoretic transform of a given scalar.
// Note that MLKEM's PRIME 3329 does not have a 512th root of unity, so this
// transform leaves off the last iteration of the usual FFT code, with the 128
// relevant roots of unity being stored in `NTT_ROOTS`. This means the output
// should be seen as 128 elements in GF(3329^2), with the coefficients of the
// elements being consecutive entries in `s`.
fn scalar_ntt(s: &mut Scalar) {
    // Intermediate values of `s` are not fully reduced. Each iteration of the
    // outer loop writes to every element of `s` exactly once. Each write adds
    // less than 2*PRIME to some value from the previous iteration. After seven
    // iterations, each element will be less than 15*PRIME. This fits in `u16`, so
    // we never overflow.
    let (mut step, mut offset) = (1, 128);
    while step <= 64 {
        let mut k = 0;
        for i in 0..step {
            let step_root = NTT_ROOTS[step + i] as u32;
            for j in k..k + offset {
                let even = s[j] as u32;
                // `reduce_partial` works on values up to 2^32.
                // `step_root < PRIME` because it's static data. `s[...] < 2^16`
                // because it's 16-bit.
                let odd = reduce_partial(step_root.wrapping_mul(s[j + offset] as u32));
                s[j] = even.wrapping_add(odd) as u16;
                s[j + offset] = even.wrapping_add(2 * PRIME as u32).wrapping_sub(odd) as u16;
            }
            k += 2 * offset;
        }
        (step, offset) = (step * 2, offset / 2);
    }
    // Now `s` is correct but the elements are not fully reduced. Reduce them.
    for i in 0..DEGREE {
        s[i] = reduce(s[i] as u32);
    }
}

pub(super) fn vector_ntt(a: &mut Vector) {
    for i in 0..RANK {
        scalar_ntt(&mut a[i]);
    }
}

// In place inverse number theoretic transform of a given scalar, with pairs of
// entries of s being interpreted as elements of GF(3329^2). Just as with the
// number theoretic transform, this leaves off the first step of the normal iFFT
// to account for the fact that 3329 does not have a 512th root of unity, using
// the precomputed 128 roots of unity stored in `INVERSE_NTT_ROOTS`.
//
// FIPS 203, Algorithm 10 (`NTT^-1`).
pub(super) fn scalar_inverse_ntt(s: &mut Scalar) {
    // Intermediate values are not fully reduced. Each iteration of the outer loop
    // writes to every element exactly once. Each write either adds two values from
    // the previous iteration, or is at most 2 * PRIME. After seven iterations, each
    // element will be less than 2^7 * PRIME = 128 * PRIME. This fits in `u32`, so
    // we never overflow.
    let mut c = [0u32; DEGREE];
    for i in 0..DEGREE {
        c[i] = s[i] as u32;
    }
    let (mut step, mut offset) = (64, 2);
    while step >= 1 {
        let mut k = 0;
        for i in 0..step {
            let step_root = INVERSE_NTT_ROOTS[step + i] as u32;
            for j in k..k + offset {
                let (even, odd) = (c[j], c[j + offset]);
                c[j] = odd.wrapping_add(even);
                // `reduce_partial` works on values up to 2^32.
                // `step_root < PRIME` because it's static data. The other term is
                // less than 2^32, and does not overflow because `odd` is at most
                // 128 * PRIME per the above.
                c[j + offset] = reduce_partial(
                    step_root.wrapping_mul((128 * PRIME as u32).wrapping_add(even).wrapping_sub(odd)),
                );
            }
            k += 2 * offset;
        }
        (step, offset) = (step / 2, offset * 2);
    }
    // The final multiplication by `INVERSE_DEGREE` also fully reduces the
    // partially-reduced values above.
    for i in 0..DEGREE {
        s[i] = reduce(c[i].wrapping_mul(INVERSE_DEGREE));
    }
}

pub(super) fn vector_inverse_ntt(a: &mut Vector) {
    for i in 0..RANK {
        scalar_inverse_ntt(&mut a[i]);
    }
}

pub(super) fn scalar_add(lhs: &mut Scalar, rhs: &Scalar) {
    for i in 0..DEGREE {
        lhs[i] = reduce_once(lhs[i].wrapping_add(rhs[i]));
    }
}

pub(super) fn scalar_sub(lhs: &mut Scalar, rhs: &Scalar) {
    for i in 0..DEGREE {
        lhs[i] = reduce_once(lhs[i].wrapping_sub(rhs[i]).wrapping_add(PRIME));
    }
}

// Multiplying two scalars in the number theoretically transformed state. Since
// 3329 does not have a 512th root of unity, this means we have to interpret
// the 2*ith and (2*i+1)th entries of the scalar as elements of GF(3329)[X]/(X^2
// - 17^(2*bitreverse(i)+1)) The value of 17^(2*bitreverse(i)+1) mod 3329 is
// stored in the precomputed `MOD_ROOTS` table. Note that our Barrett transform
// only allows us to multiply two reduced numbers together, so we need some
// intermediate reduction steps, even if an u64 could hold 3 multiplied numbers.
pub(super) fn scalar_mult(out: &mut Scalar, lhs: &Scalar, rhs: &Scalar) {
    for i in 0..DEGREE / 2 {
        let rr = (lhs[2 * i] as u32).wrapping_mul(rhs[2 * i] as u32);
        let ii = (lhs[2 * i + 1] as u32).wrapping_mul(rhs[2 * i + 1] as u32);
        let ri = (lhs[2 * i] as u32).wrapping_mul(rhs[2 * i + 1] as u32);
        let ir = (lhs[2 * i + 1] as u32).wrapping_mul(rhs[2 * i] as u32);
        out[2 * i] = reduce(rr.wrapping_add((reduce(ii) as u32).wrapping_mul(MOD_ROOTS[i] as u32)));
        out[2 * i + 1] = reduce(ir.wrapping_add(ri));
    }
}

pub(super) fn vector_add(lhs: &mut Vector, rhs: &Vector) {
    for i in 0..RANK {
        scalar_add(&mut lhs[i], &rhs[i]);
    }
}

pub(super) fn matrix_mult(out: &mut Vector, m: &Matrix, a: &Vector) {
    *out = [[0; DEGREE]; RANK];
    for i in 0..RANK {
        for j in 0..RANK {
            let mut product: Scalar = [0; DEGREE];
            scalar_mult(&mut product, &m[i][j], &a[j]);
            scalar_add(&mut out[i], &product);
        }
    }
}

pub(super) fn matrix_mult_transpose(out: &mut Vector, m: &Matrix, a: &Vector) {
    *out = [[0; DEGREE]; RANK];
    for i in 0..RANK {
        for j in 0..RANK {
            let mut product: Scalar = [0; DEGREE];
            scalar_mult(&mut product, &m[j][i], &a[j]);
            scalar_add(&mut out[i], &product);
        }
    }
}

pub(super) fn scalar_inner_product(out: &mut Scalar, lhs: &Vector, rhs: &Vector) {
    *out = [0; DEGREE];
    for i in 0..RANK {
        let mut product: Scalar = [0; DEGREE];
        scalar_mult(&mut product, &lhs[i], &rhs[i]);
        scalar_add(out, &product);
    }
}
