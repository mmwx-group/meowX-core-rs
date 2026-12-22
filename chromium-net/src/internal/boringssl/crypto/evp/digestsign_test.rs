// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of the tests for crypto/fipsmodule/digestsign/digestsign.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::digest::{self, NID};
use crate::internal::boringssl::crypto::ec;
use crate::internal::boringssl::crypto::fipsmodule::mldsa;
use crate::internal::boringssl::crypto::rsa;

#[test]
fn test_digest_verify_init_ec() {
    let mut key = PKey::default();
    key.assign_ec_key(EC_P256.method, Arc::new(ec::PublicKey { group: Some(&ec::P256), ..Default::default() }));
    let mut ctx = MDContext::default();
    for md in [NID::SHA1, NID::SHA224, NID::SHA256, NID::SHA384, NID::SHA512] {
        assert!(ctx.digest_verify_init(md, &key), "EC initialization failed for digest NID {md:?}");
        let pctx = ctx.pkey_context().unwrap();
        assert!(pctx.md == md && uses_prehash(pctx), "EC initialization failed for digest NID {md:?}");
        assert!(
            !pctx.set_rsa_padding(rsa::PKCS1_PSS_PADDING) && !pctx.set_rsa_pss_salt_len(32),
            "EC context accepted RSA controls"
        );
    }
    // Go compares the whole context with a copy. Compare the digest state and the
    // parameters, and the state after adding data.
    assert!(ctx.digest_verify_update(b"data"));
    fn state(ctx: &MDContext) -> (NID, [u8; digest::MAX_MD_SIZE], NID, PKeyOperation) {
        let mut md = [0u8; digest::MAX_MD_SIZE];
        assert!(ctx.hash.copy_and_final(&mut md, None));
        let pctx = ctx.pctx.as_ref().unwrap();
        (ctx.hash.get0_md(), md, pctx.md, pctx.operation)
    }
    let original = state(&ctx);
    for md in [NID::UNDEF, NID::MD5, NID::SHA512_256, NID(-1)] {
        assert!(
            !ctx.digest_verify_init(md, &key) && state(&ctx) == original,
            "EC accepted digest NID {md:?} or modified the context on failure"
        );
    }
    for bad in [PKey::default(), PKey { ameth: Some(EC_P256.method), ..Default::default() }] {
        assert!(
            !ctx.digest_verify_init(NID::SHA256, &bad) && state(&ctx) == original,
            "missing key succeeded or changed an initialized context"
        );
    }
}

#[test]
fn test_digest_verify_message() {
    let mut ctx = MDContext::default();
    let mut rsa_key = PKey::default();
    rsa_key.assign_rsa(RSA.method, Arc::new(rsa::PublicKey::default()));
    assert!(
        ctx.digest_verify_init(NID::SHA256, &rsa_key) && ctx.digest_verify_update(b"old data"),
        "failed to initialize a prehashed context"
    );
    for alg in [&MLDSA44, &MLDSA65, &MLDSA87] {
        let mut key = PKey::default();
        key.set0(alg.method, PKeyData::MLDSA(Arc::new(mldsa::PublicKey::new())));
        assert!(
            !ctx.digest_verify_init(NID::SHA256, &key) && ctx.digest_verify_init(NID::UNDEF, &key),
            "ML-DSA key type {:?} must use a null digest",
            alg.method.id
        );
        assert!(
            !uses_prehash(ctx.pctx.as_ref().unwrap())
                && ctx.hash.get0_md() == NID::UNDEF
                && !ctx.digest_verify_update(&[])
                && !ctx.digest_verify_final(&[]),
            "ML-DSA key type {:?} exposed prehash operations",
            alg.method.id
        );
    }
}

#[test]
fn test_rsa_verify_controls() {
    let mut key = PKey::default();
    key.assign_rsa(RSA.method, Arc::new(rsa::PublicKey::default()));
    let mut raw = new_pkey_context(&key).unwrap();
    assert!(
        !raw.set_rsa_padding(rsa::PKCS1_PSS_PADDING)
            && !raw.set_rsa_pss_salt_len(0)
            && !raw.set_signature_md(NID::SHA256),
        "set parameters on a context without an operation"
    );
    assert!(
        raw.verify_init() && raw.set_rsa_padding(rsa::NO_PADDING) && !raw.set_signature_md(NID::SHA256),
        "raw RSA must reject digest selection"
    );

    let mut ctx = MDContext::default();
    assert!(ctx.digest_verify_init(NID::SHA256, &key));
    let p = ctx.pkey_context().unwrap();
    assert!(
        p.padding == rsa::PKCS1_PADDING
            && p.salt_len == rsa::PSS_SALT_LEN_DIGEST
            && !p.set_rsa_pss_salt_len(32),
        "incorrect parameters for default RSA verifier"
    );
    for mode in [rsa::NO_PADDING, rsa::PKCS1_OAEP_PADDING, rsa::Padding(99)] {
        assert!(
            !p.set_rsa_padding(mode) && p.padding == rsa::PKCS1_PADDING,
            "accepted padding mode {mode:?} with SHA256"
        );
    }
    assert!(p.set_rsa_padding(rsa::PKCS1_PSS_PADDING), "failed to enable PSS");
    for n in [rsa::PSS_SALT_LEN_DIGEST, rsa::PSS_SALT_LEN_AUTO, 0, 32] {
        assert!(
            p.set_rsa_pss_salt_len(n) && p.salt_len == n && !p.set_rsa_pss_salt_len(-3) && p.salt_len == n,
            "bad PSS salt length processing at {n}"
        );
    }
}

#[test]
fn test_rsa_control_operation_masks() {
    let mut key = PKey::default();
    key.assign_rsa(RSA.method, Arc::new(rsa::PublicKey::default()));
    let mut p = new_pkey_context(&key).unwrap();
    assert_eq!(p.operation, OP_UNDEFINED, "initial operation");
    p.operation = OP_VERIFY_RECOVER;
    assert!(
        !p.set_rsa_padding(rsa::PKCS1_PSS_PADDING)
            && !p.set_rsa_pss_salt_len(32)
            && p.set_signature_md(NID::SHA256),
        "incorrect verify-recover control mask"
    );
    p.operation = OP_ENCRYPT;
    assert!(
        !p.set_signature_md(NID::SHA1) && !p.set_rsa_padding(rsa::PKCS1_PSS_PADDING),
        "accepted signature control for encryption"
    );
    assert!(
        p.verify_init()
            && p.operation == OP_VERIFY
            && !p.ctrl(KeyID::EC, OP_TYPE_SIG, PKeyControl::MD, 0, NID::SHA256),
        "incorrect operation or key type"
    );
    assert!(p.set_rsa_padding(rsa::PKCS1_PSS_PADDING) && p.set_rsa_pss_salt_len(32), "verify controls");
    p.operation = OP_VERIFY_RECOVER;
    assert!(
        !p.set_rsa_pss_salt_len(0) && p.salt_len == 32,
        "salt length changed on mismatched operation"
    );
}
