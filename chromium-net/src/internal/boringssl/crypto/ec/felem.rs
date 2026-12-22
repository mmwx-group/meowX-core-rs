// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/ec/felem.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bn::*;

// Only public SPKI coordinates use these field operations. A `BigNum` holds
// the ordinary residue where BoringSSL uses an EC_FELEM in Montgomery form.
pub(super) fn felem_from_bytes(group: &Group, input: &[u8]) -> Option<BigNum> {
    let p = &group.params().p;
    if input.len() != num_bytes(p) {
        return None;
    }
    let mut out = BigNum::new();
    if !bn_bin2bn(input, &mut out) || bn_cmp(&out, p) >= 0 {
        return None;
    }
    Some(out)
}

fn adjust_y(group: &Group, y: &mut BigNum, y_bit: u32) {
    if (y_bit ^ bn_is_odd(y) as u32) & 1 != 0 {
        let mut tmp = y.clone();
        bn_set_negative(&mut tmp, !bn_is_negative(y));
        assert!(bn_nnmod(y, &tmp, &group.params().p));
    }
}

pub(super) fn felem_sqrt(group: &Group, a: &BigNum, y_bit: u32) -> Option<BigNum> {
    let p = &group.params().p;
    // P-256, P-384 and P-521 all use the p = 3 (mod 4) path. Go has a second one
    // with `ModSqrt` that no curve here takes.
    assert!(bn_is_bit_set(p, 1));
    let mut exp = BigNum::new();
    let mut tmp = BigNum::new();
    let mut one = BigNum::new();
    let mut out = BigNum::new();
    assert!(
        bn_rshift(&mut tmp, p, 2)
            && bn_one(&mut one)
            && bn_add(&mut exp, &tmp, &one)
            && bn_mod_exp_mont(&mut out, a, &exp, p, Some(&group.curve().field))
    );
    adjust_y(group, &mut out, y_bit);
    let mut check = BigNum::new();
    assert!(
        bn_mul(&mut check, &out, &out)
            && bn_sub(&mut tmp, &check, a)
            && bn_nnmod(&mut check, &tmp, p)
    );
    if !bn_is_zero(&check) {
        return None;
    }
    Some(out)
}
