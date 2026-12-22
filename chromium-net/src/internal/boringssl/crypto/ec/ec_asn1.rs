// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/ec/ec_asn1.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package ec decodes elliptic curve identifiers and public points.

use std::sync::LazyLock;

use super::*;
use crate::internal::boringssl::crypto::bn::*;
#[cfg(feature = "p_bssl_bytes")]
use crate::internal::boringssl::crypto::bytestring as bs;

/// A named curve. Go compares `*Group` pointers; `==` on `Group` does the same.
/// The only instances are `P256`, `P384` and `P521`.
pub struct Group {
    pub oid: &'static [u8],
    curve: fn() -> &'static EcGroup,
    params: LazyLock<CurveParams>,
}

/// The part of Go's `elliptic.CurveParams` that the callers use.
#[derive(Clone, Debug)]
pub struct CurveParams {
    /// The order of the underlying field.
    pub p: BigNum,
    /// The order of the base point.
    pub n: BigNum,
    /// The constant of the curve equation.
    pub b: BigNum,
    /// (x, y) of the base point.
    pub gx: BigNum,
    pub gy: BigNum,
    /// The size of the underlying field.
    pub bit_size: usize,
    /// The canonical name of the curve.
    pub name: &'static str,
}

impl CurveParams {
    fn new(curve: &EcGroup, name: &'static str) -> CurveParams {
        CurveParams {
            p: curve.field.n.clone(),
            n: curve.order.n.clone(),
            b: ec_felem_to_bignum(curve, &curve.b),
            gx: ec_felem_to_bignum(curve, &curve.generator.x),
            gy: ec_felem_to_bignum(curve, &curve.generator.y),
            bit_size: ec_group_get_degree(curve),
            name,
        }
    }
}

impl Group {
    /// Go's `group.Curve`: the curve for the `ec_*` functions translated from C.
    pub fn curve(&self) -> &'static EcGroup {
        (self.curve)()
    }

    /// Go's `group.Curve.Params()`.
    pub fn params(&self) -> &CurveParams {
        &self.params
    }
}

impl PartialEq for Group {
    fn eq(&self, other: &Group) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Group {}

impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.params().name)
    }
}

pub static P256: Group = Group {
    oid: b"\x2a\x86\x48\xce\x3d\x03\x01\x07",
    curve: ec_group_p256,
    params: LazyLock::new(|| CurveParams::new(ec_group_p256(), "P-256")),
};
pub static P384: Group = Group {
    oid: b"\x2b\x81\x04\x00\x22",
    curve: ec_group_p384,
    params: LazyLock::new(|| CurveParams::new(ec_group_p384(), "P-384")),
};
pub static P521: Group = Group {
    oid: b"\x2b\x81\x04\x00\x23",
    curve: ec_group_p521,
    params: LazyLock::new(|| CurveParams::new(ec_group_p521(), "P-521")),
};

#[derive(Clone, Debug, Default)]
pub struct PublicKey {
    pub group: Option<&'static Group>,
    pub x: Option<BigNum>,
    pub y: Option<BigNum>,
    pub conv_form: u8,
}

/// The second result distinguishes EC_R_UNKNOWN_GROUP from malformed parameters
/// so eckey_pub_decode can try the next allowed curve only in the former case.
#[cfg(feature = "p_bssl_bytes")]
pub fn parse_curve_name(c: &mut bs::CBS<'_>, groups: &[&'static Group]) -> (Option<&'static Group>, bool) {
    let mut named = bs::CBS::default();
    if !c.get_asn1(&mut named, bs::Tag::OBJECT) {
        return (None, false);
    }
    for &g in groups {
        if named.data() == g.oid {
            return (Some(g), false);
        }
    }
    (None, true)
}

#[cfg(feature = "p_bssl_bytes")]
pub fn marshal_curve_name(b: &mut bs::CBB, g: &Group) -> bool {
    if g.oid.is_empty() {
        return false;
    }
    b.add_asn1_element(bs::Tag::OBJECT, g.oid)
}

#[cfg(feature = "p_bssl_bytes")]
pub fn point_to_cbb(b: &mut bs::CBB, key: &PublicKey) -> bool {
    let n = point_to_oct(key, None);
    if n == 0 {
        return false;
    }
    let Some(mut p) = b.add_space(n) else { return false };
    point_to_oct(key, Some(&mut p)) == n
}
