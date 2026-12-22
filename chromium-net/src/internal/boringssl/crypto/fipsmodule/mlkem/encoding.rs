// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/mlkem/mlkem.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::internal::{constant_time_lt_w, CryptoWord};

// scalar_encodeN encodes a scalar of 256 N-bit words into 32*N bytes by
// splitting and joining into bytes using LSB-first bit order (i.e. opposite to
// standard reading order). See below for examples. If an input is >= 1 << N,
// the result is undefined.

// Encodes a scalar of 256 10-bit words into 320 bytes as follows:
// 000000Aaaaaaaaaa 000000Bbbbbbbbbb 000000Cccccccccc 000000Dddddddddd ...
// -> aaaaaaaa bbbbbbAa ccccBbbb ddCccccc Dddddddd ...
fn scalar_encode10(out: &mut [u8], s: &Scalar) {
    let mut out = out;
    for i in (0..DEGREE).step_by(4) {
        let (s0, s1, s2, s3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        debug_assert!((s0 | s1 | s2 | s3) < (1 << 10));
        out[0] = s0 as u8;
        out[1] = (s0 >> 8 | s1 << 2) as u8;
        out[2] = (s1 >> 6 | s2 << 4) as u8;
        out[3] = (s2 >> 4 | s3 << 6) as u8;
        out[4] = (s3 >> 2) as u8;
        out = &mut out[5..];
    }
}

// Encodes a scalar of 256 12-bit words into 384 bytes as follows:
// 0000Aaaaaaaaaaaa 0000Bbbbbbbbbbbb 0000Cccccccccccc 0000Dddddddddddd ...
// -> aaaaaaaa bbbbAaaa Bbbbbbbb cccccccc ddddCccc Dddddddd ....
fn scalar_encode12(out: &mut [u8], s: &Scalar) {
    let mut out = out;
    for i in (0..DEGREE).step_by(2) {
        let (s0, s1) = (s[i], s[i + 1]);
        debug_assert!((s0 | s1) < (1 << 12));
        out[0] = s0 as u8;
        out[1] = (s0 >> 8 | s1 << 4) as u8;
        out[2] = (s1 >> 4) as u8;
        out = &mut out[3..];
    }
}

// Encodes a scalar of 256 4-bit words into 128 bytes as follows:
// 000000000000Aaaa 00000000000Bbbb 000000000000Cccc 000000000000Dddd ...
// -> BbbbAaaa DdddCccc ...
pub(super) fn scalar_encode4(out: &mut [u8], s: &Scalar) {
    let mut out = out;
    for i in (0..DEGREE).step_by(2) {
        debug_assert!((s[i] | s[i + 1]) < (1 << 4));
        out[0] = (s[i] | s[i + 1] << 4) as u8;
        out = &mut out[1..];
    }
}

// Encodes a scalar of 256 1-bit words into 32 bytes.
pub(super) fn scalar_encode1(out: &mut [u8], s: &Scalar) {
    for i in (0..DEGREE).step_by(8) {
        let mut b = 0u8;
        for j in 0..8 {
            debug_assert!(s[i + j] < 2);
            b |= (s[i + j] << j) as u8;
        }
        out[i / 8] = b;
    }
}

pub(super) fn vector_encode10(out: &mut [u8], v: &Vector) {
    for i in 0..RANK {
        scalar_encode10(&mut out[i * 10 * DEGREE / 8..], &v[i]);
    }
}

pub(super) fn vector_encode12(out: &mut [u8], v: &Vector) {
    for i in 0..RANK {
        scalar_encode12(&mut out[i * 12 * DEGREE / 8..], &v[i]);
    }
}

// PRIME is 3329, so 10-bit values are always < PRIME.
fn scalar_decode10(out: &mut Scalar, r#in: &[u8]) {
    let mut r#in = r#in;
    for i in (0..DEGREE).step_by(4) {
        out[i] = r#in[0] as u16 | ((r#in[1] & 3) as u16) << 8;
        out[i + 1] = (r#in[1] >> 2) as u16 | ((r#in[2] & 15) as u16) << 6;
        out[i + 2] = (r#in[2] >> 4) as u16 | ((r#in[3] & 63) as u16) << 4;
        out[i + 3] = (r#in[3] >> 6) as u16 | (r#in[4] as u16) << 2;
        r#in = &r#in[5..];
    }
}

pub(super) fn scalar_decode4(out: &mut Scalar, r#in: &[u8]) {
    let mut r#in = r#in;
    for i in (0..DEGREE).step_by(2) {
        out[i] = (r#in[0] & 15) as u16;
        out[i + 1] = (r#in[0] >> 4) as u16;
        r#in = &r#in[1..];
    }
}

pub(super) fn scalar_decode1(out: &mut Scalar, r#in: &[u8]) {
    for i in (0..DEGREE).step_by(8) {
        let b = r#in[i / 8];
        for j in 0..8 {
            out[i + j] = (b >> j) as u16 & 1;
        }
    }
}

pub(super) fn vector_decode10(out: &mut Vector, r#in: &[u8]) {
    for i in 0..RANK {
        scalar_decode10(&mut out[i], &r#in[i * 10 * DEGREE / 8..]);
    }
}

// Compresses (lossily) an input `x` mod 3329 into `bits` many bits by grouping
// numbers close to each other together. The formula used is
// round(2^`bits`/PRIME*x) mod 2^`bits`.
// Uses Barrett reduction to achieve constant time. Since we need both the
// remainder (for rounding) and the quotient (as the result), we cannot use
// `reduce` here, but need to do the Barrett reduction directly.
#[inline(always)]
pub(super) fn compress(x: u16, bits: usize) -> u16 {
    let shifted = (x as u32) << bits;
    let product = (shifted as u64).wrapping_mul(BARRETT_MULTIPLIER);
    let mut quotient = (product >> BARRETT_SHIFT) as u32;
    let remainder = shifted.wrapping_sub(quotient.wrapping_mul(PRIME as u32));

    // Adjust the quotient to round correctly:
    //   0 <= remainder <= HALF_PRIME round to 0
    //   HALF_PRIME < remainder <= PRIME + HALF_PRIME round to 1
    //   PRIME + HALF_PRIME < remainder < 2 * PRIME round to 2
    debug_assert!(remainder < 2 * PRIME as u32);
    let remainder = remainder as CryptoWord;
    let lt = constant_time_lt_w(HALF_PRIME as CryptoWord, remainder);
    quotient = quotient.wrapping_add((1 & lt) as u32);
    let lt = constant_time_lt_w((PRIME + HALF_PRIME) as CryptoWord, remainder);
    quotient = quotient.wrapping_add((1 & lt) as u32);
    (quotient & ((1 << bits) - 1)) as u16
}

// Decompresses `x` by using an equi-distant representative. The formula is
// round(PRIME/2^`bits`*x). Note that 2^`bits` being the divisor allows us to
// implement this logic using only bit operations.
#[inline(always)]
pub(super) fn decompress(x: u16, bits: usize) -> u16 {
    let product = (x as u32).wrapping_mul(PRIME as u32);
    let power = 1u32 << bits;
    // This is `product` % power, since `power` is a power of 2.
    let remainder = product & (power - 1);
    // This is `product` / power, since `power` is a power of 2.
    let lower = product >> bits;
    // The rounding logic works since the first half of numbers mod `power` have a
    // 0 as first bit, and the second half has a 1 as first bit, since `power` is
    // a power of 2. As a 12 bit number, `remainder` is always positive, so we
    // will shift in 0s for a right shift.
    lower.wrapping_add(remainder >> (bits - 1)) as u16
}

pub(super) fn scalar_compress(s: &mut Scalar, bits: usize) {
    for i in 0..DEGREE {
        s[i] = compress(s[i], bits);
    }
}

pub(super) fn scalar_decompress(s: &mut Scalar, bits: usize) {
    for i in 0..DEGREE {
        s[i] = decompress(s[i], bits);
    }
}

pub(super) fn vector_compress(v: &mut Vector, bits: usize) {
    for i in 0..RANK {
        scalar_compress(&mut v[i], bits);
    }
}

pub(super) fn vector_decompress(v: &mut Vector, bits: usize) {
    for i in 0..RANK {
        scalar_decompress(&mut v[i], bits);
    }
}
