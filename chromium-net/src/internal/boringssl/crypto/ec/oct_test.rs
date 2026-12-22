// Copyright 2011-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of the tests for crypto/fipsmodule/ec/oct.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::ec_test::{fill_bytes, is_quadratic_residue, sub};
use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::bytestring as bs;

fn eq(a: &Option<BigNum>, b: &BigNum) -> bool {
    bn_cmp(a.as_ref().unwrap(), b) == 0
}

#[test]
fn test_oct_to_key() {
    for group in [&P256, &P384, &P521] {
        let params = group.params();
        let field_len = (params.bit_size + 7) / 8;
        let mut input = vec![0u8; 1 + field_len];
        input[0] = 2 | bn_is_odd(&params.gy) as u8;
        fill_bytes(&params.gx, &mut input[1..]);
        let mut key = PublicKey { group: Some(group), ..Default::default() };
        assert!(
            oct_to_key(&mut key, &input) && eq(&key.x, &params.gx) && eq(&key.y, &params.gy),
            "{group:?}: could not recover generator"
        );
        input[0] ^= 1;
        let other_y = sub(&params.p, &params.gy);
        assert!(
            oct_to_key(&mut key, &input) && eq(&key.x, &params.gx) && eq(&key.y, &other_y),
            "{group:?}: incorrect parity"
        );

        let mut builder = bs::CBB::default();
        let mut encoded = Vec::new();
        assert!(
            builder.init(0) && point_to_cbb(&mut builder, &key) && builder.finish(&mut encoded),
            "{group:?}: failed to encode public point"
        );
        assert!(
            encoded[0] == 4
                && encoded[1..1 + field_len] == input[1..]
                && oct_to_key(&mut key, &encoded)
                && eq(&key.y, &other_y),
            "{group:?}: uncompressed round trip"
        );
        let mut reject = |input: &[u8]| {
            assert!(
                !oct_to_key(&mut key, input) && eq(&key.x, &params.gx) && eq(&key.y, &other_y),
                "{group:?}: invalid point changed the key"
            );
        };
        reject(&[]);
        reject(&input[..input.len() - 1]);
        reject(&encoded[..encoded.len() - 1]);
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        reject(&encoded);
        fill_bytes(&params.p, &mut encoded[1 + field_len..]);
        reject(&encoded);
        fill_bytes(&params.p, &mut input[1..]);
        reject(&input);
        // Select a public x for which x^3-3x+B has no square root.
        let mut x: BnUlong = 0;
        let mut x_bn = BigNum::new();
        while is_quadratic_residue(&y_sqr_from_x(group, &x_bn), &params.p) {
            x += 1;
            assert!(bn_set_word(&mut x_bn, x));
        }
        fill_bytes(&x_bn, &mut input[1..]);
        reject(&input);
    }
}

// The remaining tests have no Go counterpart.

#[test]
fn test_curve_name() {
    let groups: [&'static Group; 3] = [&P256, &P384, &P521];
    for group in groups {
        let mut builder = bs::CBB::default();
        let mut encoded = Vec::new();
        assert!(
            builder.init(0) && marshal_curve_name(&mut builder, group) && builder.finish(&mut encoded)
        );
        assert_eq!(encoded[..2], [6, group.oid.len() as u8]);
        let mut c = bs::CBS::new(&encoded);
        assert_eq!(parse_curve_name(&mut c, &groups), (Some(group), false));
        assert_eq!(c.len(), 0);

        let others: Vec<_> = groups.into_iter().filter(|&g| g != group).collect();
        assert_eq!(others.len(), 2);
        assert_eq!(parse_curve_name(&mut bs::CBS::new(&encoded), &others), (None, true));

        encoded[0] = 5;
        assert_eq!(parse_curve_name(&mut bs::CBS::new(&encoded), &groups), (None, false));
    }
}

#[test]
fn test_point_to_cbb_rejects_missing_point() {
    let zero = || Some(BigNum::new());
    for key in [
        PublicKey::default(),
        PublicKey { group: Some(&P256), ..Default::default() },
        // Infinity.
        PublicKey { group: Some(&P256), x: zero(), y: zero(), conv_form: 0 },
    ] {
        let mut builder = bs::CBB::default();
        assert!(builder.init(0) && !point_to_cbb(&mut builder, &key));
    }
    assert!(!oct_to_key(&mut PublicKey::default(), &[4]));
}
