// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of the tests for crypto/evp in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::digest::NID;
use crate::internal::boringssl::crypto::ec;
use crate::internal::boringssl::crypto::rsa;

#[test]
fn test_pkey_queries() {
    static EMPTY: PKeyAsn1Method = PKeyAsn1Method {
        id: KeyID::NONE,
        oid: b"",
        pkey_method: None,
        pub_decode: None,
        pub_encode: None,
        pkey_size: None,
        pkey_bits: None,
        ml_dsa: MLDSATraits::NONE,
    };
    for key in [PKey::default(), PKey { ameth: Some(&EMPTY), ..Default::default() }] {
        assert!(key.size() == 0 && key.bits() == 0, "missing key or size callback");
    }
    for key in [
        PKey::default(),
        PKey { ameth: Some(EC_P256.method), ..Default::default() },
        PKey { ameth: Some(EC_P256.method), pkey_data: PKeyData::EC(Arc::new(ec::PublicKey::default())) },
    ] {
        assert!(
            key.get_ec_curve_nid().is_none() && key.get_ec_point_conv_form() == 0 && key.get0_rsa().is_none(),
            "empty key returned parameters"
        );
    }
    // In Go one key holds both of these.
    for pkey_data in [
        PKeyData::RSA(Arc::new(rsa::PublicKey::default())),
        PKeyData::EC(Arc::new(ec::PublicKey {
            group: Some(&ec::P256),
            conv_form: ec::POINT_CONVERSION_UNCOMPRESSED,
            ..Default::default()
        })),
    ] {
        let key = PKey { ameth: Some(ED25519.method), pkey_data };
        assert!(
            key.get_ec_curve_nid().is_none() && key.get_ec_point_conv_form() == 0 && key.get0_rsa().is_none(),
            "accessor ignored the active key type"
        );
    }
}

#[test]
fn test_pkey_method_tables() {
    assert!(
        std::ptr::eq(EC_P256.method, EC_P384.method) && std::ptr::eq(EC_P256.method, EC_P521.method),
        "named curves should use the same ASN.1 method"
    );
    for alg in [&RSA, &EC_P256, &EC_P384, &EC_P521, &MLDSA44, &MLDSA65, &MLDSA87] {
        assert!(
            alg.method.pkey_method.is_some_and(|method| method.pkey_id == alg.method.id),
            "unexpected operation method for type {:?}",
            alg.method.id
        );
    }
    let mut key = PKey::default();
    let pub_key = Arc::new(rsa::PublicKey::default());
    key.assign_rsa(RSA.method, pub_key.clone());
    assert!(std::ptr::eq(key.get0_rsa().unwrap(), &*pub_key), "assigning RSA key failed");
    let mut ctx = new_pkey_context(&key).unwrap();
    assert!(ctx.verify_init(), "creating RSA verifier failed");
    // Go also checks that a nil key is refused, which the types rule out here.
    key.assign_ec_key(EC_P256.method, Arc::new(ec::PublicKey { group: Some(&ec::P256), ..Default::default() }));
    assert!(
        key.get0_rsa().is_none() && key.get_ec_curve_nid() == Some(&ec::P256),
        "replacing RSA key with EC key failed"
    );
    // Control dispatch consults the operation method selected when the
    // context was created, even after the key object is reassigned.
    assert!(
        ctx.set_rsa_padding(rsa::PKCS1_PSS_PADDING)
            && ctx.ctrl(KeyID::RSA, OP_VERIFY, PKeyControl::RSAPSSSaltLen, 32, NID::UNDEF)
            && !ctx.ctrl(KeyID::EC, OP_VERIFY, PKeyControl::RSAPSSSaltLen, 32, NID::UNDEF),
        "control dispatch used current key instead of operation method"
    );
}
