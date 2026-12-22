// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/wnaf.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh here.

// This file implements the wNAF-based interleaving multi-exponentiation method
// at:
//   http://link.springer.com/chapter/10.1007%2F3-540-45537-X_13
//   http://www.bmoeller.de/pdf/TI-01-08.multiexp.pdf
//
// Everything here runs in variable time and must only see public data.

use super::*;
use crate::internal::boringssl::crypto::bn::*;

/// ec_compute_wNAF writes the modified width-(w+1) Non-Adjacent Form (wNAF) of
/// `scalar` to `out`. `out` must have room for `bits` + 1 elements, each of
/// which will be either zero or odd with an absolute value less than  2^w
/// satisfying
///     scalar = \sum_j out[j]*2^j
/// where at most one of any  w+1  consecutive digits is non-zero
/// with the exception that the most significant digit may be only
/// w-1 zeros away from that next non-zero digit.
pub(super) fn ec_compute_wnaf(group: &EcGroup, out: &mut [i8], scalar: &EcScalar, bits: usize, w: usize) {
    // 'i8' can represent integers with absolute values less than 2^7.
    debug_assert!(0 < w && w <= 7);
    debug_assert!(bits != 0);
    let bit: i32 = 1 << w; // 2^w, at most 128
    let next_bit = bit << 1; // 2^(w+1), at most 256
    let mask = next_bit - 1; // at most 255

    let mut window_val = (scalar.words[0] & mask as BnUlong) as i32;
    for j in 0..bits + 1 {
        debug_assert!(0 <= window_val && window_val <= next_bit);
        let mut digit = 0;
        if window_val & 1 != 0 {
            debug_assert!(0 < window_val && window_val < next_bit);
            if window_val & bit != 0 {
                digit = window_val - next_bit;
                // We know -next_bit < digit < 0 and window_val - digit = next_bit.

                // modified wNAF
                if j + w + 1 >= bits {
                    // special case for generating modified wNAFs:
                    // no new bits will be added into window_val,
                    // so using a positive digit here will decrease
                    // the total length of the representation

                    digit = window_val & (mask >> 1);
                    // We know 0 < digit < bit and window_val - digit = bit.
                }
            } else {
                digit = window_val;
                // We know 0 < digit < bit and window_val - digit = 0.
            }

            window_val -= digit;

            // Now window_val is 0 or 2^(w+1) in standard wNAF generation.
            // For modified window NAFs, it may also be 2^w.
            //
            // See the comments above for the derivation of each of these bounds.
            debug_assert!(window_val == 0 || window_val == next_bit || window_val == bit);
            debug_assert!(-bit < digit && digit < bit);

            // window_val was odd, so digit is also odd.
            debug_assert!(digit & 1 != 0);
        }

        out[j] = digit as i8;

        // Incorporate the next bit. Previously, `window_val` <= `next_bit`, so if
        // we shift and add at most one copy of `bit`, this will continue to hold
        // afterwards.
        window_val >>= 1;
        window_val += bit * bn_is_bit_set_words(&scalar.words, group.order.n.width, j + w + 1) as i32;
        debug_assert!(window_val <= next_bit);
    }

    // bits + 1 entries should be sufficient to consume all bits.
    debug_assert!(window_val == 0);
}

/// compute_precomp sets `out[i]` to (2*i+1)*p, for i from 0 to `out.len()`.
fn compute_precomp(group: &EcGroup, out: &mut [EcJacobian], p: &EcJacobian) {
    out[0] = *p;
    let two_p = ec_gfp_mont_dbl(group, p);
    for i in 1..out.len() {
        out[i] = ec_gfp_mont_add(group, &out[i - 1], &two_p);
    }
}

fn lookup_precomp(group: &EcGroup, precomp: &[EcJacobian], digit: i32) -> EcJacobian {
    if digit < 0 {
        let digit = -digit;
        let mut out = precomp[(digit >> 1) as usize];
        ec_gfp_simple_invert(group, &mut out);
        out
    } else {
        precomp[(digit >> 1) as usize]
    }
}

/// EC_WNAF_WINDOW_BITS is the window size to use for `ec_gfp_mont_mul_public_batch`.
const EC_WNAF_WINDOW_BITS: usize = 4;

/// EC_WNAF_TABLE_SIZE is the table size to use for `ec_gfp_mont_mul_public_batch`.
const EC_WNAF_TABLE_SIZE: usize = 1 << (EC_WNAF_WINDOW_BITS - 1);

/// ec_GFp_mont_mul_public_batch returns the sum of generator * `g_scalar` and
/// `points[i]` * `scalars[i]`. It assumes that the inputs are public so there is
/// no concern about leaking their values through timing. `g_scalar` may be
/// `None` to skip that term.
pub(super) fn ec_gfp_mont_mul_public_batch(
    group: &EcGroup,
    g_scalar: Option<&EcScalar>,
    points: &[EcJacobian],
    scalars: &[EcScalar],
) -> EcJacobian {
    assert_eq!(points.len(), scalars.len());
    let num = points.len();
    let bits = ec_group_order_bits(group);
    let wnaf_len = bits + 1;

    // C keeps these on the stack for up to three points.
    let mut wnaf = vec![[0i8; EC_MAX_BYTES * 8 + 1]; num];
    let mut precomp = vec![[EcJacobian::default(); EC_WNAF_TABLE_SIZE]; num];

    let mut g_wnaf = [0i8; EC_MAX_BYTES * 8 + 1];
    let mut g_precomp = [EcJacobian::default(); EC_WNAF_TABLE_SIZE];
    debug_assert!(wnaf_len <= g_wnaf.len());
    let g = &group.generator;
    if let Some(g_scalar) = g_scalar {
        ec_compute_wnaf(group, &mut g_wnaf, g_scalar, bits, EC_WNAF_WINDOW_BITS);
        compute_precomp(group, &mut g_precomp, g);
    }

    for i in 0..num {
        debug_assert!(wnaf_len <= wnaf[i].len());
        ec_compute_wnaf(group, &mut wnaf[i], &scalars[i], bits, EC_WNAF_WINDOW_BITS);
        compute_precomp(group, &mut precomp[i], &points[i]);
    }

    let mut r = EcJacobian::default();
    let mut r_is_at_infinity = true;
    for k in (0..wnaf_len).rev() {
        if !r_is_at_infinity {
            r = ec_gfp_mont_dbl(group, &r);
        }

        if g_scalar.is_some() && g_wnaf[k] != 0 {
            let tmp = lookup_precomp(group, &g_precomp, g_wnaf[k] as i32);
            if r_is_at_infinity {
                r = tmp;
                r_is_at_infinity = false;
            } else {
                r = ec_gfp_mont_add(group, &r, &tmp);
            }
        }

        for i in 0..num {
            if wnaf[i][k] != 0 {
                let tmp = lookup_precomp(group, &precomp[i], wnaf[i][k] as i32);
                if r_is_at_infinity {
                    r = tmp;
                    r_is_at_infinity = false;
                } else {
                    r = ec_gfp_mont_add(group, &r, &tmp);
                }
            }
        }
    }

    // `r` starts out as the point at infinity, so there is nothing left to do if
    // all scalars were zero.
    r
}
