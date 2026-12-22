// Copyright 2019 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/aes/gcm_nohw.cc.inc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/cipher here.

// This file contains a constant-time implementation of GHASH based on the notes
// in https://bearssl.org/constanttime.html#ghash-for-gcm and the reduction
// algorithm described in
// https://crypto.stanford.edu/RealWorldCrypto/slides/gueron.pdf.
//
// Unlike the BearSSL notes, we use `u128` in the 64-bit implementation. (The C
// code also has an SSE2 version of the 32-bit implementation. It is not
// translated.)

use super::*;

#[cfg(target_pointer_width = "64")]
#[inline(always)]
fn gcm_mul64_nohw(out_lo: &mut u64, out_hi: &mut u64, a: u64, b: u64) {
    // One term every four bits means the largest term is 64/4 = 16, which barely
    // overflows into the next term. Using one term every five bits would cost 25
    // multiplications instead of 16. It is faster to mask off the bottom four
    // bits of `a`, giving a largest term of 60/4 = 15, and apply the bottom bits
    // separately.
    let a0 = (a & 0x1111111111111110) as u128;
    let a1 = (a & 0x2222222222222220) as u128;
    let a2 = (a & 0x4444444444444440) as u128;
    let a3 = (a & 0x8888888888888880) as u128;

    let b0 = (b & 0x1111111111111111) as u128;
    let b1 = (b & 0x2222222222222222) as u128;
    let b2 = (b & 0x4444444444444444) as u128;
    let b3 = (b & 0x8888888888888888) as u128;

    let c0 = (a0 * b0) ^ (a1 * b3) ^ (a2 * b2) ^ (a3 * b1);
    let c1 = (a0 * b1) ^ (a1 * b0) ^ (a2 * b3) ^ (a3 * b2);
    let c2 = (a0 * b2) ^ (a1 * b1) ^ (a2 * b0) ^ (a3 * b3);
    let c3 = (a0 * b3) ^ (a1 * b2) ^ (a2 * b1) ^ (a3 * b0);

    // Multiply the bottom four bits of `a` with `b`.
    let a0_mask = 0u64.wrapping_sub(a & 1);
    let a1_mask = 0u64.wrapping_sub((a >> 1) & 1);
    let a2_mask = 0u64.wrapping_sub((a >> 2) & 1);
    let a3_mask = 0u64.wrapping_sub((a >> 3) & 1);
    let extra = ((a0_mask & b) as u128)
        ^ (((a1_mask & b) as u128) << 1)
        ^ (((a2_mask & b) as u128) << 2)
        ^ (((a3_mask & b) as u128) << 3);

    *out_lo = ((c0 as u64) & 0x1111111111111111)
        ^ ((c1 as u64) & 0x2222222222222222)
        ^ ((c2 as u64) & 0x4444444444444444)
        ^ ((c3 as u64) & 0x8888888888888888)
        ^ (extra as u64);
    *out_hi = (((c0 >> 64) as u64) & 0x1111111111111111)
        ^ (((c1 >> 64) as u64) & 0x2222222222222222)
        ^ (((c2 >> 64) as u64) & 0x4444444444444444)
        ^ (((c3 >> 64) as u64) & 0x8888888888888888)
        ^ ((extra >> 64) as u64);
}

#[cfg(target_pointer_width = "32")]
#[inline(always)]
fn gcm_mul32_nohw(a: u32, b: u32) -> u64 {
    // One term every four bits means the largest term is 32/4 = 8, which does not
    // overflow into the next term.
    let a0 = (a & 0x11111111) as u64;
    let a1 = (a & 0x22222222) as u64;
    let a2 = (a & 0x44444444) as u64;
    let a3 = (a & 0x88888888) as u64;

    let b0 = (b & 0x11111111) as u64;
    let b1 = (b & 0x22222222) as u64;
    let b2 = (b & 0x44444444) as u64;
    let b3 = (b & 0x88888888) as u64;

    let c0 = (a0 * b0) ^ (a1 * b3) ^ (a2 * b2) ^ (a3 * b1);
    let c1 = (a0 * b1) ^ (a1 * b0) ^ (a2 * b3) ^ (a3 * b2);
    let c2 = (a0 * b2) ^ (a1 * b1) ^ (a2 * b0) ^ (a3 * b3);
    let c3 = (a0 * b3) ^ (a1 * b2) ^ (a2 * b1) ^ (a3 * b0);

    (c0 & 0x1111111111111111)
        | (c1 & 0x2222222222222222)
        | (c2 & 0x4444444444444444)
        | (c3 & 0x8888888888888888)
}

#[cfg(target_pointer_width = "32")]
#[inline(always)]
fn gcm_mul64_nohw(out_lo: &mut u64, out_hi: &mut u64, a: u64, b: u64) {
    let a0 = (a & 0xffffffff) as u32;
    let a1 = (a >> 32) as u32;
    let b0 = (b & 0xffffffff) as u32;
    let b1 = (b >> 32) as u32;
    // Karatsuba multiplication.
    let lo = gcm_mul32_nohw(a0, b0);
    let hi = gcm_mul32_nohw(a1, b1);
    let mid = gcm_mul32_nohw(a0 ^ a1, b0 ^ b1) ^ lo ^ hi;
    *out_lo = lo ^ (mid << 32);
    *out_hi = hi ^ (mid >> 32);
}

pub(super) fn gcm_init_nohw(htable: &mut [U128; 16], xi: &[u64; 2]) {
    // We implement GHASH in terms of POLYVAL, as described in RFC 8452. This
    // avoids a shift by 1 in the multiplication, needed to account for bit
    // reversal losing a bit after multiplication, that is,
    // rev128(X) * rev128(Y) = rev255(X*Y).
    //
    // Per Appendix A, we run mulX_POLYVAL. Note this is the same transformation
    // applied by `gcm_init_clmul`, etc. Note `xi` has already been byteswapped.
    //
    // See also slide 16 of
    // https://crypto.stanford.edu/RealWorldCrypto/slides/gueron.pdf
    htable[0].lo = xi[1];
    htable[0].hi = xi[0];

    let mut carry = htable[0].hi >> 63;
    carry = 0u64.wrapping_sub(carry);

    htable[0].hi <<= 1;
    htable[0].hi |= htable[0].lo >> 63;
    htable[0].lo <<= 1;

    // The irreducible polynomial is 1 + x^121 + x^126 + x^127 + x^128, so we
    // conditionally add 0xc200...0001.
    htable[0].lo ^= carry & 1;
    htable[0].hi ^= carry & 0xc200000000000000;

    // This implementation does not use the rest of `htable`.
}

#[inline(always)]
fn gcm_polyval_nohw(xi: &mut [u64; 2], h: &U128) {
    // Karatsuba multiplication. The product of `xi` and `h` is stored in `r0`
    // through `r3`. Note there is no byte or bit reversal because we are
    // evaluating POLYVAL.
    let (mut r0, mut r1) = (0u64, 0u64);
    gcm_mul64_nohw(&mut r0, &mut r1, xi[0], h.lo);
    let (mut r2, mut r3) = (0u64, 0u64);
    gcm_mul64_nohw(&mut r2, &mut r3, xi[1], h.hi);
    let (mut mid0, mut mid1) = (0u64, 0u64);
    gcm_mul64_nohw(&mut mid0, &mut mid1, xi[0] ^ xi[1], h.hi ^ h.lo);
    mid0 ^= r0 ^ r2;
    mid1 ^= r1 ^ r3;
    r2 ^= mid1;
    r1 ^= mid0;

    // Now we multiply our 256-bit result by x^-128 and reduce. `r2` and
    // `r3` shifts into position and we must multiply `r0` and `r1` by x^-128. We
    // have:
    //
    //       1 = x^121 + x^126 + x^127 + x^128
    //  x^-128 = x^-7 + x^-2 + x^-1 + 1
    //
    // This is the GHASH reduction step, but with bits flowing in reverse.

    // The x^-7, x^-2, and x^-1 terms shift bits past x^0, which would require
    // another reduction steps. Instead, we gather the excess bits, incorporate
    // them into `r0` and `r1` and reduce once. See slides 17-19
    // of https://crypto.stanford.edu/RealWorldCrypto/slides/gueron.pdf.
    r1 ^= (r0 << 63) ^ (r0 << 62) ^ (r0 << 57);

    // 1
    r2 ^= r0;
    r3 ^= r1;

    // x^-1
    r2 ^= r0 >> 1;
    r2 ^= r1 << 63;
    r3 ^= r1 >> 1;

    // x^-2
    r2 ^= r0 >> 2;
    r2 ^= r1 << 62;
    r3 ^= r1 >> 2;

    // x^-7
    r2 ^= r0 >> 7;
    r2 ^= r1 << 57;
    r3 ^= r1 >> 7;

    xi[0] = r2;
    xi[1] = r3;
}

/// gcm_gmult_nohw multiplies `xi` by the GCM key and writes the result back to `xi`.
pub(super) fn gcm_gmult_nohw(xi: &mut [u8; 16], htable: &[U128; 16]) {
    let mut swapped = [0u64; 2];
    swapped[0] = crypto_load_u64_be(&xi[8..]);
    swapped[1] = crypto_load_u64_be(&xi[..]);
    gcm_polyval_nohw(&mut swapped, &htable[0]);
    crypto_store_u64_be(&mut xi[..], swapped[1]);
    crypto_store_u64_be(&mut xi[8..], swapped[0]);
}

/// gcm_ghash_nohw repeatedly multiplies `xi` by the GCM key and adds in blocks from `inp`. The
/// result is written back to `xi` and `inp.len()` must be a multiple of 16.
pub(super) fn gcm_ghash_nohw(xi: &mut [u8; 16], htable: &[U128; 16], mut inp: &[u8]) {
    let mut swapped = [0u64; 2];
    swapped[0] = crypto_load_u64_be(&xi[8..]);
    swapped[1] = crypto_load_u64_be(&xi[..]);

    while inp.len() >= 16 {
        swapped[0] ^= crypto_load_u64_be(&inp[8..]);
        swapped[1] ^= crypto_load_u64_be(inp);
        gcm_polyval_nohw(&mut swapped, &htable[0]);
        inp = &inp[16..];
    }

    crypto_store_u64_be(&mut xi[..], swapped[1]);
    crypto_store_u64_be(&mut xi[8..], swapped[0]);
}
