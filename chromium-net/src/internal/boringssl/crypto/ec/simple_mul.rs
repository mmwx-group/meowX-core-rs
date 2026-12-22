// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/simple_mul.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh here.

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::internal::constant_time_eq_w;

/// ec_GFp_mont_mul returns `scalar` * `p`. Both inputs are considered secret.
pub(super) fn ec_gfp_mont_mul(group: &EcGroup, p: &EcJacobian, scalar: &EcScalar) -> EcJacobian {
    // This is a generic implementation for uncommon curves that not do not
    // warrant a tuned one. It uses unsigned digits so that the doubling case in
    // `ec_gfp_mont_add` is always unreachable, erring on safety and simplicity.

    // Compute a table of the first 32 multiples of `p` (including infinity).
    let mut precomp = [EcJacobian::default(); 32];
    precomp[1] = *p;
    for j in 2..precomp.len() {
        if j & 1 != 0 {
            precomp[j] = ec_gfp_mont_add(group, &precomp[1], &precomp[j - 1]);
        } else {
            precomp[j] = ec_gfp_mont_dbl(group, &precomp[j / 2]);
        }
    }

    // Divide bits in `scalar` into windows.
    let bits = ec_group_order_bits(group);
    let mut r = EcJacobian::default();
    let mut r_is_at_infinity = true;
    for i in (0..bits).rev() {
        if !r_is_at_infinity {
            r = ec_gfp_mont_dbl(group, &r);
        }
        if i % 5 == 0 {
            // Compute the next window value.
            let width = group.order.n.width;
            let mut window = bn_is_bit_set_words(&scalar.words, width, i + 4) << 4;
            window |= bn_is_bit_set_words(&scalar.words, width, i + 3) << 3;
            window |= bn_is_bit_set_words(&scalar.words, width, i + 2) << 2;
            window |= bn_is_bit_set_words(&scalar.words, width, i + 1) << 1;
            window |= bn_is_bit_set_words(&scalar.words, width, i);

            // Select the entry in constant-time.
            let mut tmp = EcJacobian::default();
            for j in 0..precomp.len() {
                let mask = constant_time_eq_w(j as BnUlong, window);
                tmp = ec_point_select(group, mask, &precomp[j], &tmp);
            }

            if r_is_at_infinity {
                r = tmp;
                r_is_at_infinity = false;
            } else {
                r = ec_gfp_mont_add(group, &r, &tmp);
            }
        }
    }
    // C sets `r` to infinity here if there was nothing to multiply; that is its
    // initial value.
    r
}

/// ec_GFp_mont_mul_base returns `scalar` * generator.
pub(super) fn ec_gfp_mont_mul_base(group: &EcGroup, scalar: &EcScalar) -> EcJacobian {
    ec_gfp_mont_mul(group, &group.generator, scalar)
}
