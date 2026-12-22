// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of parts of BoringSSL crypto/fipsmodule/ec/ec_test.cc (NaiveProxy strips the file from its
// tree, so this follows the copy in boring-sys 5.6.1).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh and does not test them.

use super::builtin_curves::*;
use super::*;
use crate::internal::boringssl::crypto::bn::*;

pub(super) const GROUPS: [&Group; 3] = [&P256, &P384, &P521];

// Go's big.Int methods used by the tests.

pub(super) fn fill_bytes(n: &BigNum, out: &mut [u8]) {
    assert!(to_bin_padded(out, n));
}

pub(super) fn word(w: BnUlong) -> BigNum {
    let mut out = BigNum::new();
    assert!(bn_set_word(&mut out, w));
    out
}

pub(super) fn sub(a: &BigNum, b: &BigNum) -> BigNum {
    let mut out = BigNum::new();
    assert!(bn_sub(&mut out, a, b));
    out
}

fn add(a: &BigNum, b: &BigNum) -> BigNum {
    let mut out = BigNum::new();
    assert!(bn_add(&mut out, a, b));
    out
}

/// big.Jacobi(a, p) != -1 for a prime p, by Euler's criterion.
pub(super) fn is_quadratic_residue(a: &BigNum, p: &BigNum) -> bool {
    let mut exp = BigNum::new();
    let mut out = BigNum::new();
    assert!(bn_rshift(&mut exp, p, 1) && bn_mod_exp_mont(&mut out, a, &exp, p, None));
    bn_cmp(&out, &sub(p, &word(1))) != 0
}

pub(super) fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// Splits a BoringSSL test file into its blocks of `key = value` lines.
pub(super) fn file_test(data: &str) -> Vec<Vec<(&str, &str)>> {
    let mut blocks = vec![Vec::new()];
    for line in data.lines() {
        if line.is_empty() {
            blocks.push(Vec::new());
        } else if !line.starts_with('#') {
            blocks.last_mut().unwrap().push(line.split_once(" = ").unwrap());
        }
    }
    blocks.retain(|b| !b.is_empty());
    blocks
}

pub(super) fn get_curve(name: &str) -> &'static Group {
    GROUPS.into_iter().find(|g| g.params().name == name).unwrap()
}

fn scalar(group: &EcGroup, w: BnUlong) -> EcScalar {
    ec_bignum_to_scalar(group, &word(w)).unwrap()
}

fn random_scalar(group: &EcGroup) -> EcScalar {
    let mut out = EcScalar::default();
    assert!(ec_random_nonzero_scalar(group, &mut out));
    out
}

fn random_point(group: &EcGroup) -> EcJacobian {
    ec_point_mul_scalar_base(group, &random_scalar(group)).unwrap()
}

fn points_equal(group: &EcGroup, a: &EcJacobian, b: &EcJacobian) -> bool {
    ec_gfp_simple_points_equal(group, a, b) == 1
}

fn is_at_infinity(group: &EcGroup, p: &EcJacobian) -> bool {
    ec_gfp_simple_is_at_infinity(group, p) == 1
}

/// EC_POINT_get_affine_coordinates, with (0, 0) for infinity.
fn coordinates(group: &EcGroup, p: &EcJacobian) -> (BigNum, BigNum) {
    match ec_jacobian_to_affine(group, p) {
        Some(p) => (ec_felem_to_bignum(group, &p.x), ec_felem_to_bignum(group, &p.y)),
        None => (BigNum::new(), BigNum::new()),
    }
}

fn eq(a: &(BigNum, BigNum), b: &(BigNum, BigNum)) -> bool {
    bn_cmp(&a.0, &b.0) == 0 && bn_cmp(&a.1, &b.1) == 0
}

// The curve constants.

fn from_words64(words: &[u64]) -> BigNum {
    let bytes: Vec<u8> = words.iter().rev().flat_map(|w| w.to_be_bytes()).collect();
    let mut out = BigNum::new();
    assert!(bn_bin2bn(&bytes, &mut out));
    out
}

fn from_words32(words: &[u32]) -> BigNum {
    let bytes: Vec<u8> = words.iter().rev().flat_map(|w| w.to_be_bytes()).collect();
    let mut out = BigNum::new();
    assert!(bn_bin2bn(&bytes, &mut out));
    out
}

struct Constants {
    /// The number of bits of the Montgomery R.
    lg_r: i32,
    field: BigNum,
    order: BigNum,
    field_r: BigNum,
    field_rr: BigNum,
    order_rr: BigNum,
    mont: [BigNum; 3],
}

impl Constants {
    fn check(&self, n0: (u64, u64)) {
        // a * 2^n mod m
        let shifted = |a: &BigNum, n: i32, m: &BigNum| {
            let mut t = BigNum::new();
            let mut out = BigNum::new();
            assert!(bn_lshift(&mut t, a, n) && bn_nnmod(&mut out, &t, m));
            out
        };
        assert!(bn_cmp(&self.field_r, &shifted(&word(1), self.lg_r, &self.field)) == 0);
        assert!(bn_cmp(&self.field_rr, &shifted(&word(1), 2 * self.lg_r, &self.field)) == 0);
        assert!(bn_cmp(&self.order_rr, &shifted(&word(1), 2 * self.lg_r, &self.order)) == 0);
        for (n0, m) in [(n0.0, &self.field), (n0.1, &self.order)] {
            // n0 * m = -1 (mod 2^64)
            let mut bytes = [0u8; 66];
            fill_bytes(m, &mut bytes);
            let low = u64::from_be_bytes(bytes[58..].try_into().unwrap());
            assert_eq!(n0.wrapping_mul(low), u64::MAX);
        }
    }

    // Checks that the two word sizes describe the same curve.
    fn check_same(&self, other: &Constants) {
        assert!(bn_cmp(&self.field, &other.field) == 0 && bn_cmp(&self.order, &other.order) == 0);
        for (a, b) in self.mont.iter().zip(&other.mont) {
            // a / R_a = b / R_b (mod field)
            let mut t = BigNum::new();
            let mut lhs = BigNum::new();
            let mut rhs = BigNum::new();
            assert!(bn_lshift(&mut t, a, other.lg_r) && bn_nnmod(&mut lhs, &t, &self.field));
            assert!(bn_lshift(&mut t, b, self.lg_r) && bn_nnmod(&mut rhs, &t, &self.field));
            assert!(bn_cmp(&lhs, &rhs) == 0);
        }
    }
}

macro_rules! constants {
    ($from:ident, $words:ident, $bits:expr, $field:ident, $order:ident, $r:ident, $rr:ident, $order_rr:ident,
     $b:ident, $gx:ident, $gy:ident) => {
        Constants {
            lg_r: $words::$field.len() as i32 * $bits,
            field: $from(&$words::$field),
            order: $from(&$words::$order),
            field_r: $from(&$words::$r),
            field_rr: $from(&$words::$rr),
            order_rr: $from(&$words::$order_rr),
            mont: [$from(&$words::$b), $from(&$words::$gx), $from(&$words::$gy)],
        }
    };
}

macro_rules! check_constants {
    ($n0:expr, $($name:ident),*) => {
        let c64 = constants!(from_words64, words64, 64, $($name),*);
        let c32 = constants!(from_words32, words32, 32, $($name),*);
        c64.check($n0);
        c32.check($n0);
        c64.check_same(&c32);
    };
}

#[test]
fn test_builtin_curves() {
    check_constants!(
        (P256_FIELD_N0, P256_ORDER_N0),
        P256_FIELD, P256_ORDER, P256_FIELD_R, P256_FIELD_RR, P256_ORDER_RR,
        P256_MONT_B, P256_MONT_GX, P256_MONT_GY
    );
    check_constants!(
        (P384_FIELD_N0, P384_ORDER_N0),
        P384_FIELD, P384_ORDER, P384_FIELD_R, P384_FIELD_RR, P384_ORDER_RR,
        P384_MONT_B, P384_MONT_GX, P384_MONT_GY
    );
    check_constants!(
        (P521_FIELD_N0, P521_ORDER_N0),
        P521_FIELD, P521_ORDER, P521_FIELD_R, P521_FIELD_RR, P521_ORDER_RR,
        P521_MONT_B, P521_MONT_GX, P521_MONT_GY
    );
}

#[test]
fn test_groups() {
    for (i, group) in GROUPS.into_iter().enumerate() {
        for (j, other) in GROUPS.into_iter().enumerate() {
            assert_eq!(group == other, i == j);
        }
        let params = group.params();
        assert_eq!(params.bit_size, [256, 384, 521][i]);
        assert_eq!(format!("{group:?}"), ["P-256", "P-384", "P-521"][i]);
        assert_eq!(num_bytes(&params.n), [32, 48, 66][i]);

        // a = -3
        let curve = group.curve();
        let a = ec_felem_to_bignum(curve, &curve.a);
        assert_eq!(bn_cmp(&add(&a, &word(3)), &params.p), 0);
        // The generator is on the curve, also according to the Go functions.
        assert_eq!(ec_gfp_simple_is_on_curve(curve, &curve.generator), 1);
        assert!(point_set_affine_coordinates(group, params.gx.clone(), params.gy.clone()).is_some());
    }
}

// ECCurveTest

#[test]
fn test_set_affine() {
    for group in GROUPS {
        let curve = group.curve();
        // Points on the curve should be accepted.
        let (x, y) = coordinates(curve, &random_point(curve));
        let x_felem = ec_bignum_to_felem(curve, &x).unwrap();
        let y_felem = ec_bignum_to_felem(curve, &y).unwrap();
        assert!(ec_point_set_affine_coordinates(curve, &x_felem, &y_felem).is_some());

        // Subtract one from `y` to make the point no longer on the curve.
        let invalid = ec_felem_sub(curve, &y_felem, ec_felem_one(curve));
        assert!(ec_point_set_affine_coordinates(curve, &x_felem, &invalid).is_none());

        // Coordinates out of range should be rejected.
        assert!(ec_bignum_to_felem(curve, &add(&y, &group.params().p)).is_none());
        assert!(ec_bignum_to_felem(curve, &group.params().p).is_none());
        assert!(ec_bignum_to_felem(curve, &sub(&word(0), &word(1))).is_none());
    }
}

#[test]
fn test_is_on_curve() {
    for group in GROUPS {
        let curve = group.curve();
        let p = random_point(curve);
        assert_eq!(ec_gfp_simple_is_on_curve(curve, &p), 1);

        // This should never happen outside of a bug, but `ec_gfp_simple_is_on_curve`
        // rejects points not on the curve.
        let invalid = EcJacobian { x: EcFelem::default(), ..p };
        assert_eq!(ec_gfp_simple_is_on_curve(curve, &invalid), 0);

        // The point at infinity is always on the curve.
        let infinity = EcJacobian { z: EcFelem::default(), ..p };
        assert_eq!(ec_gfp_simple_is_on_curve(curve, &infinity), 1);
    }
}

#[test]
fn test_compare() {
    for group in GROUPS {
        let curve = group.curve();
        let pub1 = random_point(curve);
        let pub2 = random_point(curve);

        // Two different points should not compare as equal.
        assert!(!points_equal(curve, &pub1, &pub2));

        // Serialize `pub1` and parse it back out. This gives a point in affine
        // coordinates.
        let mut serialized = [0u8; EC_MAX_UNCOMPRESSED];
        let affine = ec_jacobian_to_affine(curve, &pub1).unwrap();
        let len = ec_point_to_bytes(curve, &affine, &mut serialized);
        assert_eq!(len, 1 + 2 * num_bytes(&group.params().p));
        assert_eq!(ec_point_to_bytes(curve, &affine, &mut [0; EC_MAX_UNCOMPRESSED][..len - 1]), 0);
        let mut p =
            ec_affine_to_jacobian(curve, &ec_point_from_uncompressed(curve, &serialized[..len]).unwrap());

        // The points should be equal.
        assert!(points_equal(curve, &p, &pub1));

        // Add something to the point. It no longer compares as equal.
        p = ec_gfp_mont_add(curve, &p, &pub2);
        assert!(!points_equal(curve, &p, &pub1));

        // Negate `pub2`. It should no longer compare as equal. This tests that we
        // check both x and y coordinate.
        let mut q = pub2;
        ec_gfp_simple_invert(curve, &mut q);
        assert!(!points_equal(curve, &q, &pub2));

        // Return `p` to the original value. It should be equal to `pub1` again.
        p = ec_gfp_mont_add(curve, &p, &q);
        assert!(points_equal(curve, &p, &pub1));

        // Infinity compares as equal to itself, but not other points.
        let inf1 = EcJacobian::default();
        // `q` is currently -`pub2`.
        let inf2 = ec_gfp_mont_add(curve, &pub2, &q);
        assert!(points_equal(curve, &inf1, &inf2));
        assert!(!points_equal(curve, &inf1, &p));
    }
}

#[test]
fn test_adding_equal_points() {
    for group in GROUPS {
        let curve = group.curve();
        let p1 = random_point(curve);
        let p2 = p1;
        let double_p1 = ec_gfp_mont_dbl(curve, &p1);
        assert!(points_equal(curve, &double_p1, &ec_gfp_mont_add(curve, &p1, &p2)), "A+A != 2A");
        assert!(points_equal(curve, &double_p1, &ec_gfp_mont_add(curve, &p1, &p1)));

        // The same with different Jacobian representations.
        let affine = ec_affine_to_jacobian(curve, &ec_jacobian_to_affine(curve, &p1).unwrap());
        assert!(points_equal(curve, &double_p1, &ec_gfp_mont_add(curve, &p1, &affine)));

        // Adding infinity on either side.
        let infinity = EcJacobian::default();
        assert!(points_equal(curve, &p1, &ec_gfp_mont_add(curve, &p1, &infinity)));
        assert!(points_equal(curve, &p1, &ec_gfp_mont_add(curve, &infinity, &p1)));
        assert!(is_at_infinity(curve, &ec_gfp_mont_dbl(curve, &infinity)));
    }
}

#[test]
fn test_mul_zero() {
    for group in GROUPS {
        let curve = group.curve();
        let zero = EcScalar::default();
        assert!(ec_scalar_is_zero(curve, &zero) && !ec_scalar_is_zero(curve, &scalar(curve, 1)));
        let point = ec_point_mul_scalar_base(curve, &zero).unwrap();
        assert!(is_at_infinity(curve, &point), "g * 0 did not return point at infinity.");
        assert!(ec_jacobian_to_affine(curve, &point).is_none());
        let mut len = 0;
        assert!(!ec_get_x_coordinate_as_bytes(curve, &mut [0; EC_MAX_BYTES], &mut len, &point));

        let point = ec_point_mul_scalar(curve, &random_point(curve), &zero).unwrap();
        assert!(is_at_infinity(curve, &point), "p * 0 did not return point at infinity.");
    }
}

// MulOrder and MulOutOfRange, through `arbitrary_bignum_to_scalar`.
#[test]
fn test_mul_out_of_range() {
    for group in GROUPS {
        let curve = group.curve();
        let order = &group.params().n;
        let mul_base = |n: &BigNum| {
            ec_point_mul_scalar_base(curve, &arbitrary_bignum_to_scalar(curve, n).unwrap()).unwrap()
        };
        assert!(ec_bignum_to_scalar(curve, order).is_none());
        assert!(is_at_infinity(curve, &mul_base(order)));

        let minus_one = sub(&word(0), &word(1));
        assert!(
            points_equal(curve, &mul_base(&sub(order, &word(1))), &mul_base(&minus_one)),
            "-1 * G and (n-1) * G did not give the same result"
        );

        let mut ten_n = BigNum::new();
        assert!(bn_mul(&mut ten_n, order, &word(10)));
        assert!(
            points_equal(curve, &mul_base(&word(7)), &mul_base(&add(&ten_n, &word(7)))),
            "7 * G and (10n + 7) * G did not give the same result"
        );
    }
}

// Test that 10×∞ + G = G.
#[test]
fn test_mul_infinity() {
    for group in GROUPS {
        let curve = group.curve();
        let p = EcJacobian::default();
        let ten = scalar(curve, 10);
        assert!(is_at_infinity(curve, &ec_point_mul_scalar(curve, &p, &ten).unwrap()));
        let result = ec_point_mul_scalar_public(curve, &scalar(curve, 1), &p, &ten);
        assert!(points_equal(curve, &result, &curve.generator));
    }
}

#[test]
fn test_double_special_case() {
    for group in GROUPS {
        let curve = group.curve();
        let g = &curve.generator;
        let two_g = ec_gfp_mont_dbl(curve, g);
        let one = scalar(curve, 1);
        let p = ec_point_mul_scalar_public(curve, &one, g, &one);
        assert!(points_equal(curve, &p, &two_g));

        // Also test that 0 * P + 0 * G = infinity.
        let zero = EcScalar::default();
        assert!(is_at_infinity(curve, &ec_point_mul_scalar_public(curve, &zero, g, &zero)));
    }
}

// This a regression test for a P-224 bug, but we may as well run it for all
// curves.
#[test]
fn test_p224_bug() {
    for group in GROUPS {
        let curve = group.curve();
        // P = -G
        let g = &curve.generator;
        let mut p = *g;
        ec_gfp_simple_invert(curve, &mut p);

        // Compute 31 * P + 32 * G = G
        let (sc31, sc32) = (scalar(curve, 31), scalar(curve, 32));
        let ret = ec_gfp_mont_add(
            curve,
            &ec_point_mul_scalar_base(curve, &sc32).unwrap(),
            &ec_point_mul_scalar(curve, &p, &sc31).unwrap(),
        );
        assert!(points_equal(curve, &ret, g));

        // Repeat the computation with `ec_point_mul_scalar_public`, which ties the
        // additions together.
        let ret = ec_point_mul_scalar_public(curve, &sc32, &p, &sc31);
        assert!(points_equal(curve, &ret, g));
    }
}

#[test]
fn test_g_plus_minus_g() {
    for group in GROUPS {
        let curve = group.curve();
        let g = &curve.generator;
        let mut p = *g;
        ec_gfp_simple_invert(curve, &mut p);
        assert!(is_at_infinity(curve, &ec_gfp_mont_add(curve, g, &p)));
    }
}

// ScalarBaseMultVectors: n*G for n = -32..32, which includes 1, 2 and order - 1.
// Each of them is also computed as a public product, on both sides of the sum.
#[test]
fn test_scalar_base_mult_vectors() {
    let blocks = file_test(include_str!("testdata/ec_scalar_base_mult_tests.txt"));
    assert_eq!(blocks.len(), 3 * 65);
    for block in blocks {
        let [("Curve", curve), ("N", n), ("X", x), ("Y", y)] = block[..] else { panic!("{block:?}") };
        let group = get_curve(curve);
        let curve = group.curve();
        let bignum = |s: &str| {
            let mut out = BigNum::new();
            assert!(bn_bin2bn(&hex(s), &mut out));
            out
        };
        let want = (bignum(x), bignum(y));
        let mut n_scalar = EcScalar::default();
        assert!(ec_scalar_from_bytes(curve, &mut n_scalar, &hex(n)));

        let p = ec_point_mul_scalar_base(curve, &n_scalar).unwrap();
        assert!(eq(&coordinates(curve, &p), &want), "{group:?} N = {n}");

        let zero = EcScalar::default();
        for (g_scalar, p_scalar) in [(&n_scalar, &zero), (&zero, &n_scalar)] {
            let p = ec_point_mul_scalar_public(curve, g_scalar, &curve.generator, p_scalar);
            assert!(eq(&coordinates(curve, &p), &want), "{group:?} N = {n}");
        }
    }
}

// The remaining tests are not in ec_test.cc.

#[test]
fn test_mul_scalar_public_matches_constant_time() {
    for group in GROUPS {
        let curve = group.curve();
        for _ in 0..20 {
            let g_scalar = random_scalar(curve);
            let p_scalar = random_scalar(curve);
            let p = random_point(curve);
            let want = ec_gfp_mont_add(
                curve,
                &ec_point_mul_scalar_base(curve, &g_scalar).unwrap(),
                &ec_point_mul_scalar(curve, &p, &p_scalar).unwrap(),
            );
            assert!(points_equal(curve, &ec_point_mul_scalar_public(curve, &g_scalar, &p, &p_scalar), &want));

            // The function with the Go signature.
            let bignum = |s: &EcScalar| {
                let mut out = BigNum::new();
                assert!(bn_set_words(&mut out, &s.words[..curve.order.n.width]));
                out
            };
            let (x, y) = coordinates(curve, &p);
            let key = PublicKey { group: Some(group), x: Some(x), y: Some(y), conv_form: 0 };
            let got = point_mul_scalar_public(group, &bignum(&g_scalar), &key, &bignum(&p_scalar)).unwrap();
            assert!(eq(&got, &coordinates(curve, &want)));
        }
    }
}

#[test]
fn test_point_mul_scalar_public_special_cases() {
    for group in GROUPS {
        let params = group.params();
        let g = PublicKey {
            group: Some(group),
            x: Some(params.gx.clone()),
            y: Some(params.gy.clone()),
            conv_form: 0,
        };
        let (zero, one) = (word(0), word(1));

        // Infinity is (0, 0).
        let infinity = (BigNum::new(), BigNum::new());
        assert!(eq(&point_mul_scalar_public(group, &zero, &g, &zero).unwrap(), &infinity));
        let n_minus_one = sub(&params.n, &one);
        assert!(eq(&point_mul_scalar_public(group, &one, &g, &n_minus_one).unwrap(), &infinity));
        // Scalars are reduced modulo the order.
        let n_plus_one = add(&params.n, &one);
        let got = point_mul_scalar_public(group, &params.n, &g, &n_plus_one).unwrap();
        assert!(eq(&got, &(params.gx.clone(), params.gy.clone())));

        // Not a point on the curve.
        let mut bad = g.clone();
        bad.y = Some(add(&params.gy, &one));
        assert!(point_mul_scalar_public(group, &one, &bad, &one).is_none());
        bad.y = Some(add(&params.gy, &params.p));
        assert!(point_mul_scalar_public(group, &one, &bad, &one).is_none());
        (bad.x, bad.y) = (Some(BigNum::new()), Some(BigNum::new()));
        assert!(point_mul_scalar_public(group, &one, &bad, &one).is_none());
        bad.x = None;
        assert!(point_mul_scalar_public(group, &one, &bad, &one).is_none());
    }
}

#[test]
fn test_cmp_x_coordinate() {
    for group in GROUPS {
        let n = &group.params().n;
        let (five, six) = (word(5), word(6));
        assert!(cmp_x_coordinate(group, &five, &six, &five));
        assert!(!cmp_x_coordinate(group, &five, &six, &six));
        // x is reduced modulo the order.
        assert!(cmp_x_coordinate(group, &add(n, &five), &six, &five));
        assert!(cmp_x_coordinate(group, n, &six, &word(0)));
        // Infinity has no x-coordinate.
        assert!(!cmp_x_coordinate(group, &word(0), &word(0), &word(0)));
        assert!(cmp_x_coordinate(group, &word(0), &six, &word(0)));
    }
}

#[test]
fn test_scalar_from_bytes() {
    for group in GROUPS {
        let n = &group.params().n;
        let len = num_bytes(n);
        let mut bytes = vec![0u8; len + 1];
        let mut out = BigNum::new();

        fill_bytes(&sub(n, &word(1)), &mut bytes[..len]);
        assert!(scalar_from_bytes(group, &mut out, &bytes[..len]));
        assert_eq!(bn_cmp(&add(&out, &word(1)), n), 0);
        assert!(!scalar_from_bytes(group, &mut out, &bytes[..len - 1]));
        assert!(!scalar_from_bytes(group, &mut out, &bytes));
        fill_bytes(n, &mut bytes[..len]);
        assert!(!scalar_from_bytes(group, &mut out, &bytes[..len]));
        assert!(scalar_from_bytes(group, &mut out, &vec![0; len]) && bn_is_zero(&out));
    }
}
