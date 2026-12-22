// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/ec_montgomery.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh here.

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::internal::constant_time_declassify_w;

fn ec_gfp_mont_felem_inv0(group: &EcGroup, a: &EcFelem) -> EcFelem {
    let mut out = EcFelem::default();
    bn_mod_inverse0_prime_mont_small(&mut out.words, &a.words, group.field.n.width, &group.field);
    out
}

/// point_get_affine_coordinates sets `*x` and `*y` to the affine coordinates of
/// `point`. Either `x` or `y` may be `None` to omit it. It returns true on
/// success and false if `point` is the point at infinity. It leaks whether
/// `point` was the point at infinity, but otherwise treats `point` as secret.
pub(super) fn ec_gfp_mont_point_get_affine_coordinates(
    group: &EcGroup,
    point: &EcJacobian,
    x: Option<&mut EcFelem>,
    y: Option<&mut EcFelem>,
) -> bool {
    if constant_time_declassify_w(ec_gfp_simple_is_at_infinity(group, point)) != 0 {
        return false;
    }

    // Transform (X, Y, Z) into (x, y) := (X/Z^2, Y/Z^3). Note the check above
    // ensures `point.z` is non-zero, so the inverse always exists.
    let z2 = ec_gfp_mont_felem_inv0(group, &point.z);
    let mut z1 = ec_felem_sqr(group, &z2);

    if let Some(x) = x {
        *x = ec_felem_mul(group, &point.x, &z1);
    }

    if let Some(y) = y {
        z1 = ec_felem_mul(group, &z1, &z2);
        *y = ec_felem_mul(group, &point.y, &z1);
    }

    true
}

/// ec_GFp_mont_add returns `a` + `b`.
pub(super) fn ec_gfp_mont_add(group: &EcGroup, a: &EcJacobian, b: &EcJacobian) -> EcJacobian {
    if std::ptr::eq(a, b) {
        return ec_gfp_mont_dbl(group, a);
    }

    // The method is taken from:
    //   http://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian.html#addition-add-2007-bl
    //
    // Coq transcription and correctness proof:
    // <https://github.com/davidben/fiat-crypto/blob/c7b95f62b2a54b559522573310e9b487327d219a/src/Curves/Weierstrass/Jacobian.v#L467>
    // <https://github.com/davidben/fiat-crypto/blob/c7b95f62b2a54b559522573310e9b487327d219a/src/Curves/Weierstrass/Jacobian.v#L544>
    let z1nz = ec_felem_non_zero_mask(group, &a.z);
    let z2nz = ec_felem_non_zero_mask(group, &b.z);

    // z1z1 = z1z1 = z1**2
    let z1z1 = ec_felem_sqr(group, &a.z);

    // z2z2 = z2**2
    let z2z2 = ec_felem_sqr(group, &b.z);

    // u1 = x1*z2z2
    let u1 = ec_felem_mul(group, &a.x, &z2z2);

    // two_z1z2 = (z1 + z2)**2 - (z1z1 + z2z2) = 2z1z2
    let mut two_z1z2 = ec_felem_add(group, &a.z, &b.z);
    two_z1z2 = ec_felem_sqr(group, &two_z1z2);
    two_z1z2 = ec_felem_sub(group, &two_z1z2, &z1z1);
    two_z1z2 = ec_felem_sub(group, &two_z1z2, &z2z2);

    // s1 = y1 * z2**3
    let mut s1 = ec_felem_mul(group, &b.z, &z2z2);
    s1 = ec_felem_mul(group, &s1, &a.y);

    // u2 = x2*z1z1
    let u2 = ec_felem_mul(group, &b.x, &z1z1);

    // h = u2 - u1
    let h = ec_felem_sub(group, &u2, &u1);

    let xneq = ec_felem_non_zero_mask(group, &h);

    // z_out = two_z1z2 * h
    let mut z_out = ec_felem_mul(group, &h, &two_z1z2);

    // z1z1z1 = z1 * z1z1
    let z1z1z1 = ec_felem_mul(group, &a.z, &z1z1);

    // s2 = y2 * z1**3
    let s2 = ec_felem_mul(group, &b.y, &z1z1z1);

    // r = (s2 - s1)*2
    let mut r = ec_felem_sub(group, &s2, &s1);
    r = ec_felem_add(group, &r, &r);

    let yneq = ec_felem_non_zero_mask(group, &r);

    // This case will never occur in the constant-time `ec_gfp_mont_mul`.
    let is_nontrivial_double = !xneq & !yneq & z1nz & z2nz;
    if constant_time_declassify_w(is_nontrivial_double) != 0 {
        return ec_gfp_mont_dbl(group, a);
    }

    // I = (2h)**2
    let mut i = ec_felem_add(group, &h, &h);
    i = ec_felem_sqr(group, &i);

    // J = h * I
    let j = ec_felem_mul(group, &h, &i);

    // V = U1 * I
    let v = ec_felem_mul(group, &u1, &i);

    // x_out = r**2 - J - 2V
    let mut x_out = ec_felem_sqr(group, &r);
    x_out = ec_felem_sub(group, &x_out, &j);
    x_out = ec_felem_sub(group, &x_out, &v);
    x_out = ec_felem_sub(group, &x_out, &v);

    // y_out = r(V-x_out) - 2 * s1 * J
    let mut y_out = ec_felem_sub(group, &v, &x_out);
    y_out = ec_felem_mul(group, &y_out, &r);
    let s1j = ec_felem_mul(group, &s1, &j);
    y_out = ec_felem_sub(group, &y_out, &s1j);
    y_out = ec_felem_sub(group, &y_out, &s1j);

    let mut out = EcJacobian::default();
    x_out = ec_felem_select(group, z1nz, &x_out, &b.x);
    out.x = ec_felem_select(group, z2nz, &x_out, &a.x);
    y_out = ec_felem_select(group, z1nz, &y_out, &b.y);
    out.y = ec_felem_select(group, z2nz, &y_out, &a.y);
    z_out = ec_felem_select(group, z1nz, &z_out, &b.z);
    out.z = ec_felem_select(group, z2nz, &z_out, &a.z);
    out
}

/// ec_GFp_mont_dbl returns `a` + `a`.
///
/// The C function has a second formula for curves where a is not -3. There are
/// none here.
pub(super) fn ec_gfp_mont_dbl(group: &EcGroup, a: &EcJacobian) -> EcJacobian {
    let mut r = EcJacobian::default();

    // The method is taken from:
    //   http://hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html#doubling-dbl-2001-b
    //
    // Coq transcription and correctness proof:
    // <https://github.com/mit-plv/fiat-crypto/blob/79f8b5f39ed609339f0233098dee1a3c4e6b3080/src/Curves/Weierstrass/Jacobian.v#L93>
    // <https://github.com/mit-plv/fiat-crypto/blob/79f8b5f39ed609339f0233098dee1a3c4e6b3080/src/Curves/Weierstrass/Jacobian.v#L201>

    // delta = z^2
    let mut delta = ec_felem_sqr(group, &a.z);
    // gamma = y^2
    let mut gamma = ec_felem_sqr(group, &a.y);
    // beta = x*gamma
    let beta = ec_felem_mul(group, &a.x, &gamma);

    // alpha = 3*(x-delta)*(x+delta)
    let mut ftmp = ec_felem_sub(group, &a.x, &delta);
    let mut ftmp2 = ec_felem_add(group, &a.x, &delta);

    let mut tmptmp = ec_felem_add(group, &ftmp2, &ftmp2);
    ftmp2 = ec_felem_add(group, &ftmp2, &tmptmp);
    let alpha = ec_felem_mul(group, &ftmp, &ftmp2);

    // x' = alpha^2 - 8*beta
    r.x = ec_felem_sqr(group, &alpha);
    let mut fourbeta = ec_felem_add(group, &beta, &beta);
    fourbeta = ec_felem_add(group, &fourbeta, &fourbeta);
    tmptmp = ec_felem_add(group, &fourbeta, &fourbeta);
    r.x = ec_felem_sub(group, &r.x, &tmptmp);

    // z' = (y + z)^2 - gamma - delta
    delta = ec_felem_add(group, &gamma, &delta);
    ftmp = ec_felem_add(group, &a.y, &a.z);
    r.z = ec_felem_sqr(group, &ftmp);
    r.z = ec_felem_sub(group, &r.z, &delta);

    // y' = alpha*(4*beta - x') - 8*gamma^2
    r.y = ec_felem_sub(group, &fourbeta, &r.x);
    gamma = ec_felem_add(group, &gamma, &gamma);
    gamma = ec_felem_sqr(group, &gamma);
    r.y = ec_felem_mul(group, &alpha, &r.y);
    gamma = ec_felem_add(group, &gamma, &gamma);
    r.y = ec_felem_sub(group, &r.y, &gamma);
    r
}
