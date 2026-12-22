// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/ec.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh here. (ec.rs is the
// translation of the Go file.)

use std::sync::LazyLock;

use super::builtin_curves::*;
use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::internal::constant_time_declassify_w;

fn ec_group_init_static_mont(modulus: &[BnUlong], rr: &[BnUlong], n0: u64) -> BnMontCtx {
    let mut mont = BnMontCtx::new();
    // These only fail for numbers that do not fit in memory.
    assert!(bn_set_words(&mut mont.n, modulus) && bn_set_words(&mut mont.rr, rr));
    #[cfg(target_pointer_width = "64")]
    {
        mont.n0 = [n0];
    }
    #[cfg(target_pointer_width = "32")]
    {
        mont.n0 = [n0 as u32, (n0 >> 32) as u32];
    }
    mont
}

fn felem_from_static_words(words: &[BnUlong]) -> EcFelem {
    let mut out = EcFelem::default();
    out.words[..words.len()].copy_from_slice(words);
    out
}

fn ec_group_set_a_minus3(group: &mut EcGroup) {
    let one = *ec_felem_one(group);
    group.a = ec_felem_neg(group, &one);
    group.a = ec_felem_sub(group, &group.a, &one);
    group.a = ec_felem_sub(group, &group.a, &one);
}

static EC_GROUP_P256: LazyLock<EcGroup> = LazyLock::new(|| {
    let mut out = EcGroup {
        field: ec_group_init_static_mont(&P256_FIELD, &P256_FIELD_RR, P256_FIELD_N0),
        order: ec_group_init_static_mont(&P256_ORDER, &P256_ORDER_RR, P256_ORDER_N0),
        // C selects one of its two dedicated P-256 implementations here. They are
        // not translated; P-256 uses the generic code like the other curves.
        generator: EcJacobian {
            x: felem_from_static_words(&P256_MONT_GX),
            y: felem_from_static_words(&P256_MONT_GY),
            z: felem_from_static_words(&P256_FIELD_R),
        },
        a: EcFelem::default(),
        b: felem_from_static_words(&P256_MONT_B),
    };
    ec_group_set_a_minus3(&mut out);
    out
});

static EC_GROUP_P384: LazyLock<EcGroup> = LazyLock::new(|| {
    let mut out = EcGroup {
        field: ec_group_init_static_mont(&P384_FIELD, &P384_FIELD_RR, P384_FIELD_N0),
        order: ec_group_init_static_mont(&P384_ORDER, &P384_ORDER_RR, P384_ORDER_N0),
        generator: EcJacobian {
            x: felem_from_static_words(&P384_MONT_GX),
            y: felem_from_static_words(&P384_MONT_GY),
            z: felem_from_static_words(&P384_FIELD_R),
        },
        a: EcFelem::default(),
        b: felem_from_static_words(&P384_MONT_B),
    };
    ec_group_set_a_minus3(&mut out);
    out
});

static EC_GROUP_P521: LazyLock<EcGroup> = LazyLock::new(|| {
    let mut out = EcGroup {
        field: ec_group_init_static_mont(&P521_FIELD, &P521_FIELD_RR, P521_FIELD_N0),
        order: ec_group_init_static_mont(&P521_ORDER, &P521_ORDER_RR, P521_ORDER_N0),
        generator: EcJacobian {
            x: felem_from_static_words(&P521_MONT_GX),
            y: felem_from_static_words(&P521_MONT_GY),
            z: felem_from_static_words(&P521_FIELD_R),
        },
        a: EcFelem::default(),
        b: felem_from_static_words(&P521_MONT_B),
    };
    ec_group_set_a_minus3(&mut out);
    out
});

pub fn ec_group_p256() -> &'static EcGroup {
    &EC_GROUP_P256
}

pub fn ec_group_p384() -> &'static EcGroup {
    &EC_GROUP_P384
}

pub fn ec_group_p521() -> &'static EcGroup {
    &EC_GROUP_P521
}

/// EC_GROUP_order_bits returns the number of bits of the order of `group`.
pub fn ec_group_order_bits(group: &EcGroup) -> usize {
    bn_num_bits(&group.order.n) as usize
}

/// EC_GROUP_get_degree returns the number of bits needed to represent an
/// element of the field underlying `group`.
pub fn ec_group_get_degree(group: &EcGroup) -> usize {
    bn_num_bits(&group.field.n) as usize
}

/// ec_affine_to_jacobian converts `p` to Jacobian form. This operation is very
/// cheap and only costs a few copies.
pub fn ec_affine_to_jacobian(group: &EcGroup, p: &EcAffine) -> EcJacobian {
    EcJacobian { x: p.x, y: p.y, z: *ec_felem_one(group) }
}

/// ec_jacobian_to_affine converts `p` to affine form. It returns `None` if `p`
/// was the point at infinity. This operation performs a field inversion and
/// should only be done once per point.
///
/// If only extracting the x-coordinate, use `ec_get_x_coordinate_as_bytes` which
/// is slightly faster.
pub fn ec_jacobian_to_affine(group: &EcGroup, p: &EcJacobian) -> Option<EcAffine> {
    let mut out = EcAffine::default();
    if !ec_gfp_mont_point_get_affine_coordinates(group, p, Some(&mut out.x), Some(&mut out.y)) {
        return None;
    }
    Some(out)
}

/// ec_y_sqr_from_x returns `x^3 + ax + b`, the expected value of y^2.
pub fn ec_y_sqr_from_x(group: &EcGroup, x: &EcFelem) -> EcFelem {
    let mut out = ec_felem_sqr(group, x); // out = x^2
    out = ec_felem_add(group, &out, &group.a); // out = x^2 + a
    out = ec_felem_mul(group, &out, x); // out = x^3 + ax
    ec_felem_add(group, &out, &group.b) // out = x^3 + ax + b
}

/// ec_point_set_affine_coordinates returns the point with affine coordinates `x`
/// and `y`, or `None` if the point is not on the curve.
pub fn ec_point_set_affine_coordinates(group: &EcGroup, x: &EcFelem, y: &EcFelem) -> Option<EcAffine> {
    // Check if the point is on the curve.
    let lhs = ec_felem_sqr(group, y); // lhs = y^2
    let rhs = ec_y_sqr_from_x(group, x); // rhs = x^3 + ax + b
    if !ec_felem_equal(group, &lhs, &rhs) {
        return None;
    }

    Some(EcAffine { x: *x, y: *y })
}

/// arbitrary_bignum_to_scalar behaves like `ec_bignum_to_scalar`, but reduces
/// `input` modulo the order if it is out of range.
pub(super) fn arbitrary_bignum_to_scalar(group: &EcGroup, input: &BigNum) -> Option<EcScalar> {
    if let Some(out) = ec_bignum_to_scalar(group, input) {
        return Some(out);
    }

    // This is an unusual input, so we do not guarantee constant-time processing.
    let mut tmp = BigNum::new();
    if !bn_nnmod(&mut tmp, input, &group.order.n) {
        return None;
    }
    ec_bignum_to_scalar(group, &tmp)
}

/// ec_point_mul_scalar_public returns generator * `g_scalar` + `p` * `p_scalar`.
/// It assumes that the inputs are public so there is no concern about leaking
/// their values through timing.
pub fn ec_point_mul_scalar_public(
    group: &EcGroup,
    g_scalar: &EcScalar,
    p: &EcJacobian,
    p_scalar: &EcScalar,
) -> EcJacobian {
    ec_gfp_mont_mul_public_batch(
        group,
        Some(g_scalar),
        std::slice::from_ref(p),
        std::slice::from_ref(p_scalar),
    )
}

/// ec_point_mul_scalar returns `p` * `scalar`. Both inputs are considered
/// secret. It returns `None` only if the computation went wrong.
pub fn ec_point_mul_scalar(group: &EcGroup, p: &EcJacobian, scalar: &EcScalar) -> Option<EcJacobian> {
    let r = ec_gfp_mont_mul(group, p, scalar);

    // Check the result is on the curve to defend against fault attacks or bugs.
    // This has negligible cost compared to the multiplication.
    if constant_time_declassify_w(ec_gfp_simple_is_on_curve(group, &r)) == 0 {
        return None;
    }

    Some(r)
}

/// ec_point_mul_scalar_base returns generator * `scalar`. `scalar` is treated as
/// secret. It returns `None` only if the computation went wrong.
pub fn ec_point_mul_scalar_base(group: &EcGroup, scalar: &EcScalar) -> Option<EcJacobian> {
    let r = ec_gfp_mont_mul_base(group, scalar);

    // Check the result is on the curve to defend against fault attacks or bugs.
    // This has negligible cost compared to the multiplication. This can only
    // happen on bug or CPU fault, so it okay to leak this. The alternative would
    // be to proceed with bad data.
    if constant_time_declassify_w(ec_gfp_simple_is_on_curve(group, &r)) == 0 {
        return None;
    }

    Some(r)
}

/// ec_point_select, in constant time, returns `a` if `mask` is all ones and `b`
/// if `mask` is all zeros.
pub fn ec_point_select(group: &EcGroup, mask: BnUlong, a: &EcJacobian, b: &EcJacobian) -> EcJacobian {
    EcJacobian {
        x: ec_felem_select(group, mask, &a.x, &b.x),
        y: ec_felem_select(group, mask, &a.y, &b.y),
        z: ec_felem_select(group, mask, &a.z, &b.z),
    }
}

/// ec_get_x_coordinate_as_bytes writes `p`'s affine x-coordinate to the front of
/// `out` and sets `*out_len` to the number of bytes written. The value is written
/// big-endian and zero-padded to the size of the field. This function returns
/// true on success and false if `out` is too small or `p` is the point at
/// infinity.
pub fn ec_get_x_coordinate_as_bytes(
    group: &EcGroup,
    out: &mut [u8],
    out_len: &mut usize,
    p: &EcJacobian,
) -> bool {
    let len = bn_num_bytes(&group.field.n) as usize;
    debug_assert!(len <= EC_MAX_BYTES);
    if out.len() < len {
        return false;
    }

    let mut x = EcFelem::default();
    if !ec_gfp_mont_point_get_affine_coordinates(group, p, Some(&mut x), None) {
        return false;
    }

    ec_felem_to_bytes(group, out, &x);
    *out_len = len;
    true
}
