// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/simple.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh here.

// The predicates return a word that is one or zero, as in C, because some
// callers treat it as secret until they declassify it. The functions that copy
// a point or set it to infinity are plain assignments (`EcJacobian` is `Copy`,
// and its default value is infinity).

use super::*;
use crate::internal::boringssl::crypto::internal::CryptoWord;

pub(super) fn ec_gfp_simple_invert(group: &EcGroup, point: &mut EcJacobian) {
    point.y = ec_felem_neg(group, &point.y);
}

/// ec_GFp_simple_is_at_infinity returns one if `point` is the point at infinity
/// and zero otherwise.
pub(super) fn ec_gfp_simple_is_at_infinity(group: &EcGroup, point: &EcJacobian) -> CryptoWord {
    1 & !ec_felem_non_zero_mask(group, &point.z)
}

/// ec_GFp_simple_is_on_curve returns one if `point` is on the curve and zero
/// otherwise.
pub(super) fn ec_gfp_simple_is_on_curve(group: &EcGroup, point: &EcJacobian) -> CryptoWord {
    // We have a curve defined by a Weierstrass equation
    //      y^2 = x^3 + a*x + b.
    // The point to consider is given in Jacobian projective coordinates
    // where  (X, Y, Z)  represents  (x, y) = (X/Z^2, Y/Z^3).
    // Substituting this and multiplying by  Z^6  transforms the above equation
    // into
    //      Y^2 = X^3 + a*X*Z^4 + b*Z^6.
    // To test this, we add up the right-hand side in 'rh'.
    //
    // This function may be used when double-checking the secret result of a point
    // multiplication, so we proceed in constant-time.

    // rh := X^2
    let mut rh = ec_felem_sqr(group, &point.x);

    let mut tmp = ec_felem_sqr(group, &point.z);
    let z4 = ec_felem_sqr(group, &tmp);
    let z6 = ec_felem_mul(group, &z4, &tmp);

    // rh := rh + a*Z^4, where a = -3.
    tmp = ec_felem_add(group, &z4, &z4);
    tmp = ec_felem_add(group, &tmp, &z4);
    rh = ec_felem_sub(group, &rh, &tmp);

    // rh := (rh + a*Z^4)*X
    rh = ec_felem_mul(group, &rh, &point.x);

    // rh := rh + b*Z^6
    tmp = ec_felem_mul(group, &group.b, &z6);
    rh = ec_felem_add(group, &rh, &tmp);

    // 'lh' := Y^2
    tmp = ec_felem_sqr(group, &point.y);

    tmp = ec_felem_sub(group, &tmp, &rh);
    let not_equal = ec_felem_non_zero_mask(group, &tmp);

    // If Z = 0, the point is infinity, which is always on the curve.
    let not_infinity = ec_felem_non_zero_mask(group, &point.z);

    1 & !(not_infinity & not_equal)
}

/// ec_GFp_simple_points_equal returns one if `a` and `b` represent the same
/// point and zero otherwise.
pub(super) fn ec_gfp_simple_points_equal(group: &EcGroup, a: &EcJacobian, b: &EcJacobian) -> CryptoWord {
    // This function is implemented in constant-time for two reasons. First,
    // although EC points are usually public, their Jacobian Z coordinates may be
    // secret, or at least are not obviously public. Second, more complex
    // protocols will sometimes manipulate secret points.
    //
    // This does mean that we pay a 6M+2S Jacobian comparison when comparing two
    // publicly affine points costs no field operations at all. If needed, we can
    // restore this optimization by keeping better track of affine vs. Jacobian
    // forms. See https://crbug.com/boringssl/326.

    // If neither `a` or `b` is infinity, we have to decide whether
    //     (X_a/Z_a^2, Y_a/Z_a^3) = (X_b/Z_b^2, Y_b/Z_b^3),
    // or equivalently, whether
    //     (X_a*Z_b^2, Y_a*Z_b^3) = (X_b*Z_a^2, Y_b*Z_a^3).

    let mut zb23 = ec_felem_sqr(group, &b.z); // zb23 = Z_b^2
    let mut tmp1 = ec_felem_mul(group, &a.x, &zb23); // tmp1 = X_a * Z_b^2
    let mut za23 = ec_felem_sqr(group, &a.z); // za23 = Z_a^2
    let mut tmp2 = ec_felem_mul(group, &b.x, &za23); // tmp2 = X_b * Z_a^2
    tmp1 = ec_felem_sub(group, &tmp1, &tmp2);
    let x_not_equal = ec_felem_non_zero_mask(group, &tmp1);

    zb23 = ec_felem_mul(group, &zb23, &b.z); // zb23 = Z_b^3
    tmp1 = ec_felem_mul(group, &a.y, &zb23); // tmp1 = Y_a * Z_b^3
    za23 = ec_felem_mul(group, &za23, &a.z); // za23 = Z_a^3
    tmp2 = ec_felem_mul(group, &b.y, &za23); // tmp2 = Y_b * Z_a^3
    tmp1 = ec_felem_sub(group, &tmp1, &tmp2);
    let y_not_equal = ec_felem_non_zero_mask(group, &tmp1);
    let x_and_y_equal = !(x_not_equal | y_not_equal);

    let a_not_infinity = ec_felem_non_zero_mask(group, &a.z);
    let b_not_infinity = ec_felem_non_zero_mask(group, &b.z);
    let a_and_b_infinity = !(a_not_infinity | b_not_infinity);

    let equal = a_and_b_infinity | (a_not_infinity & b_not_infinity & x_and_y_equal);
    equal & 1
}
