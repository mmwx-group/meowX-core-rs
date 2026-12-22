// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/ec/ec.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Go computes on `big.Int`, whose operations cannot fail. Their `bn_*`
// counterparts only fail for numbers that do not fit in memory, hence the
// assertions.

use super::*;
use crate::internal::boringssl::crypto::bn::*;

pub const MAX_BYTES: usize = EC_MAX_BYTES;

pub(super) fn y_sqr_from_x(group: &Group, x: &BigNum) -> BigNum {
    let params = group.params();
    let mut out = BigNum::new();
    let mut tmp = BigNum::new();
    let mut three = BigNum::new();
    assert!(
        bn_mul(&mut out, x, x)
            && bn_set_word(&mut three, 3)
            && bn_sub(&mut tmp, &out, &three) // All three supported curves have a = -3.
            && bn_mul(&mut out, &tmp, x)
            && bn_add(&mut tmp, &out, &params.b)
            && bn_nnmod(&mut out, &tmp, &params.p)
    );
    out
}

pub(super) fn point_set_affine_coordinates(group: &Group, x: BigNum, y: BigNum) -> Option<(BigNum, BigNum)> {
    let mut lhs = BigNum::new();
    let mut tmp = BigNum::new();
    assert!(bn_mul(&mut tmp, &y, &y) && bn_nnmod(&mut lhs, &tmp, &group.params().p));
    let rhs = y_sqr_from_x(group, &x);
    if bn_cmp(&lhs, &rhs) != 0 {
        return None;
    }
    Some((x, y))
}

pub(super) fn point_set_compressed_coordinates(
    group: &Group,
    x: BigNum,
    y_bit: u32,
) -> Option<(BigNum, BigNum)> {
    let y2 = y_sqr_from_x(group, &x);
    let y = felem_sqrt(group, &y2, y_bit)?;
    Some((x, y))
}

/// PointMulScalarPublic computes g_scalar*G + p_scalar*p. The result has affine
/// coordinates and uses (0, 0) for infinity. It is `None` if `p` is not a point
/// on the curve.
pub fn point_mul_scalar_public(
    group: &Group,
    g_scalar: &BigNum,
    p: &PublicKey,
    p_scalar: &BigNum,
) -> Option<(BigNum, BigNum)> {
    let curve = group.curve();
    let (x, y) = (p.x.as_ref()?, p.y.as_ref()?);
    // curve.IsOnCurve(p.X, p.Y), which also rejects coordinates out of range.
    let point = ec_point_set_affine_coordinates(
        curve,
        &ec_bignum_to_felem(curve, x)?,
        &ec_bignum_to_felem(curve, y)?,
    )?;
    // Go adds the results of two multiplications here. This is what C does.
    let r = ec_point_mul_scalar_public(
        curve,
        &arbitrary_bignum_to_scalar(curve, g_scalar)?,
        &ec_affine_to_jacobian(curve, &point),
        &arbitrary_bignum_to_scalar(curve, p_scalar)?,
    );
    let Some(affine) = ec_jacobian_to_affine(curve, &r) else {
        return Some((BigNum::new(), BigNum::new()));
    };
    Some((ec_felem_to_bignum(curve, &affine.x), ec_felem_to_bignum(curve, &affine.y)))
}

fn get_x_coordinate_as_scalar(group: &Group, x: &BigNum) -> BigNum {
    let order = &group.params().n;
    // The field modulus is smaller than twice the order on these curves.
    if bn_cmp(x, order) >= 0 {
        let mut out = BigNum::new();
        assert!(bn_sub(&mut out, x, order));
        return out;
    }
    x.clone()
}

/// CmpXCoordinate follows ec_GFp_simple_cmp_x_coordinate in simple.cc.inc.
pub fn cmp_x_coordinate(group: &Group, x: &BigNum, y: &BigNum, r: &BigNum) -> bool {
    if bn_is_zero(x) && bn_is_zero(y) {
        return false;
    }
    bn_cmp(&get_x_coordinate_as_scalar(group, x), r) == 0
}
