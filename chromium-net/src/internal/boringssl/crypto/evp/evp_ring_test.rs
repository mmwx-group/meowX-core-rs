// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
//
// Rust-only file: SubjectPublicKeyInfo round trips and signatures by `ring` and OpenSSL. The keys and
// signatures in testdata and in the constants below were made with OpenSSL 4.1.0. All signatures
// are of "message".

use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaEncoding, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
    ECDSA_P384_SHA384_ASN1_SIGNING, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_SHA256,
    RSA_PSS_SHA384, RSA_PSS_SHA512,
};

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::digest::NID;
use crate::internal::boringssl::crypto::ec;
use crate::internal::boringssl::crypto::rsa;

const P256: &str = "\
    3059301306072a8648ce3d020106082a8648ce3d03010703420004e5f5f588086696b58aed84dbad6537e557\
    bf4b2136274dfc825f7eaab6da03bab63c29dd155647a4c9f7a1691585c44e0a67151d26e29d7808e1161dfc\
    84138b";
const P256_COMPRESSED: &str = "\
    3039301306072a8648ce3d020106082a8648ce3d03010703220003e5f5f588086696b58aed84dbad6537e557\
    bf4b2136274dfc825f7eaab6da03ba";
const P384: &str = "\
    3076301006072a8648ce3d020106052b8104002203620004ed662e4517704f57a2633c877c37b428237aef96\
    bcdc55ee001bf215792c4cfc43a9409744439907a631edfffbfd1efa6d0eaf19f7d57a2414d0190a38cd68db\
    33687ae9bb42c5733b45e58a09bec318066401df1204ee6d5170f17e176e1027";
const P384_COMPRESSED: &str = "\
    3046301006072a8648ce3d020106052b8104002203320003ed662e4517704f57a2633c877c37b428237aef96\
    bcdc55ee001bf215792c4cfc43a9409744439907a631edfffbfd1efa";
const P521: &str = "\
    30819b301006072a8648ce3d020106052b810400230381860004001f00cf72b40a6885974d4dd8d8769784c0\
    3afa586ae748c553f375a2c41443b2758ebea45e60a36f0f31d52042ab9c38122c67bdce2250e245990d7b86\
    423f77f500df0044db650525e37f39f22d72292022796305c5e34eeb158400a495e608d8f1be0f236ce99634\
    1367ea18191b81579ec47c792087fd6635af8bfec35860bf3934";
const P521_COMPRESSED: &str = "\
    3058301006072a8648ce3d020106052b8104002303440002001f00cf72b40a6885974d4dd8d8769784c03afa\
    586ae748c553f375a2c41443b2758ebea45e60a36f0f31d52042ab9c38122c67bdce2250e245990d7b86423f\
    77f5";
const P521_SHA512_SIG: &str = "\
    308188024200a5d57f76b8cb52b230cf9e4d22e7055aee9603274f93ec7bd647e89333b74a828afa073605dd\
    6d106a4956a28e8d60f4fe2b000f560e80443d82754b9d759f69f1024201667c28319e711604a9dca0469f4a\
    c6c74ea40e87fc015ade0e994975d09e070cda67307cdc9f2e8b82a055f0f626d377f6e7c4750d54a0b13d45\
    f004549be081d5";
const SECP256K1: &str = "\
    3056301006072a8648ce3d020106052b8104000a0342000484afcda1c46319f99d740d6f09af130748c5286c\
    09daca4b1e791575211ba851ac8c4f2ed5f5d5b3b56a57bd7f37c55fa9dbb2a53b449981f1c937375a3c6eca";
const ED25519_KEY: &str = "\
    302a300506032b6570032100610f3a7b433a5e101cb8e52416edb9a2e06f61946144a37468ac494dae6a5552";

static RSA_4096: &[u8] = include_bytes!("../rsa/testdata/sign_key.pk8");
static RSA_512: &[u8] = include_bytes!("../rsa/testdata/rsa512pub.der");

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn parse(spki: &[u8]) -> Option<PKey> {
    let mut cbs = bs::CBS::new(spki);
    let key = parse_public_key(&mut cbs)?;
    assert_eq!(cbs.len(), 0);
    Some(key)
}

fn marshal(key: &PKey) -> Vec<u8> {
    let mut b = bs::CBB::default();
    let mut out = Vec::new();
    assert!(b.init(128) && marshal_public_key(&mut b, key) && b.finish(&mut out));
    out
}

fn verify(key: &PKey, md: NID, pss: bool, sig: &[u8], data: &[u8]) -> bool {
    let mut ctx = MDContext::default();
    assert!(ctx.digest_verify_init(md, key));
    if pss {
        let pctx = ctx.pkey_context().unwrap();
        assert!(
            pctx.set_rsa_padding(rsa::PKCS1_PSS_PADDING) && pctx.set_rsa_pss_salt_len(rsa::PSS_SALT_LEN_DIGEST)
        );
    }
    ctx.digest_verify(sig, data)
}

// DER with a length below 128 or in one byte.
fn der(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let contents = contents.concat();
    let mut out = vec![tag];
    if contents.len() >= 128 {
        out.push(0x81);
    }
    out.push(contents.len() as u8);
    out.extend_from_slice(&contents);
    out
}

fn spki(oid: &[u8], params: &[u8], padding: u8, key: &[u8]) -> Vec<u8> {
    der(0x30, &[&der(0x30, &[&der(6, &[oid]), params]), &der(3, &[&[padding], key])])
}

#[test]
fn test_spki_round_trip() {
    let cases: [(Vec<u8>, KeyID, usize, usize, Option<&'static ec::Group>); 11] = [
        (from_hex(P256), KeyID::EC, 72, 256, Some(&ec::P256)),
        (from_hex(P384), KeyID::EC, 104, 384, Some(&ec::P384)),
        (from_hex(P521), KeyID::EC, 141, 521, Some(&ec::P521)),
        (from_hex(ED25519_KEY), KeyID::ED25519, 64, 253, None),
        (RSA_512.to_vec(), KeyID::RSA, 64, 512, None),
        (include_bytes!("../rsa/testdata/rsa8193pub.der").to_vec(), KeyID::RSA, 1025, 8193, None),
        (include_bytes!("../rsa/testdata/rsa16384pub.der").to_vec(), KeyID::RSA, 2048, 16384, None),
        (include_bytes!("../rsa/testdata/rsa8192pub.der").to_vec(), KeyID::RSA, 1024, 8192, None),
        (include_bytes!("testdata/mldsa44.der").to_vec(), KeyID::MLDSA44, 2420, 1312 * 8, None),
        (include_bytes!("testdata/mldsa65.der").to_vec(), KeyID::MLDSA65, 3309, 1952 * 8, None),
        (include_bytes!("testdata/mldsa87.der").to_vec(), KeyID::MLDSA87, 4627, 2592 * 8, None),
    ];
    for (spki, id, size, bits, group) in &cases {
        let key = parse(spki).unwrap();
        assert_eq!((key.id(), key.size(), key.bits()), (*id, *size, *bits));
        assert!(key.get_ec_curve_nid() == *group && key.get0_rsa().is_some() == (*id == KeyID::RSA));
        assert_eq!(&marshal(&key), spki, "{id:?}");
        assert_eq!(&marshal(&key.clone()), spki, "{id:?}");

        // Trailing data: parse_public_key leaves it to the caller, the other one refuses it.
        let trailing = [&spki[..], &[0]].concat();
        let mut cbs = bs::CBS::new(&trailing);
        assert!(parse_public_key(&mut cbs).is_some() && cbs.len() == 1);
        let algs = get_algs();
        assert!(pkey_from_subject_public_key_info(spki, &algs).is_some());
        assert!(pkey_from_subject_public_key_info(&trailing, &algs).is_none());
        for n in [0, 1, spki.len() / 2, spki.len() - 1] {
            assert!(pkey_from_subject_public_key_info(&spki[..n], &algs).is_none(), "{id:?}: {n} bytes");
        }
        // Only the listed algorithms are accepted.
        let others: Vec<&PKeyAlgorithm> =
            algs.into_iter().filter(|alg| alg.method.id != *id || alg.group != *group).collect();
        assert_eq!(others.len(), 7);
        assert!(pkey_from_subject_public_key_info(spki, &others).is_none(), "{id:?}");
        assert!(pkey_from_subject_public_key_info(spki, &[]).is_none(), "{id:?}");
    }
}

fn get_algs() -> [&'static PKeyAlgorithm; 8] {
    [&RSA, &EC_P256, &EC_P384, &EC_P521, &ED25519, &MLDSA44, &MLDSA65, &MLDSA87]
}

// The encoder always uses the uncompressed form.
#[test]
fn test_compressed_ec_points() {
    for (compressed, uncompressed) in [(P256_COMPRESSED, P256), (P384_COMPRESSED, P384), (P521_COMPRESSED, P521)] {
        let key = parse(&from_hex(compressed)).unwrap();
        assert_eq!(key.get_ec_point_conv_form(), ec::POINT_CONVERSION_UNCOMPRESSED);
        assert_eq!(marshal(&key), from_hex(uncompressed));
    }
}

#[test]
fn test_reject_bad_spki() {
    const EC_OID: &[u8] = b"\x2a\x86\x48\xce\x3d\x02\x01";
    const RSA_OID: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    const RSA_PSS_OID: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
    const ED25519_OID: &[u8] = b"\x2b\x65\x70";
    const MLDSA44_OID: &[u8] = b"\x60\x86\x48\x01\x65\x03\x04\x03\x11";
    const NULL: &[u8] = b"\x05\x00";
    let p256_oid = der(6, &[ec::P256.oid]);
    let p384_oid = der(6, &[ec::P384.oid]);
    let p256 = from_hex(P256);
    let point = &p256[p256.len() - 65..];
    let rsa_key = &RSA_512[RSA_512.len() - 74..];
    let ed25519 = [0xd0u8; 32];

    // The builder gives valid keys.
    assert_eq!(spki(EC_OID, &p256_oid, 0, point), p256);
    assert_eq!(spki(RSA_OID, NULL, 0, rsa_key), RSA_512);
    assert!(parse(&spki(ED25519_OID, b"", 0, &ed25519)).is_some());

    let mut off_curve = point.to_vec();
    off_curve[64] ^= 1;
    let mut hybrid = point.to_vec();
    hybrid[0] = 6 | (point[64] & 1);
    let rsa_trailing = [rsa_key, &[0]].concat();
    let cases = [
        ("EC without parameters", spki(EC_OID, b"", 0, point)),
        ("EC with NULL parameters", spki(EC_OID, NULL, 0, point)),
        ("EC with trailing parameters", spki(EC_OID, &[&p256_oid[..], NULL].concat(), 0, point)),
        ("EC with specified parameters", spki(EC_OID, &der(0x30, &[&[2, 1, 1]]), 0, point)),
        ("EC with unused bits", spki(EC_OID, &p256_oid, 1, point)),
        ("P-256 point on P-384", spki(EC_OID, &p384_oid, 0, point)),
        ("point off the curve", spki(EC_OID, &p256_oid, 0, &off_curve)),
        ("hybrid point", spki(EC_OID, &p256_oid, 0, &hybrid)),
        ("point at infinity", spki(EC_OID, &p256_oid, 0, &[0])),
        ("empty point", spki(EC_OID, &p256_oid, 0, b"")),
        ("short point", spki(EC_OID, &p256_oid, 0, &point[..64])),
        ("unknown curve", from_hex(SECP256K1)),
        ("RSA without parameters", spki(RSA_OID, b"", 0, rsa_key)),
        ("RSA with an OID parameter", spki(RSA_OID, &p256_oid, 0, rsa_key)),
        ("RSA with non-empty NULL", spki(RSA_OID, &[5, 1, 0], 0, rsa_key)),
        ("RSA with trailing parameters", spki(RSA_OID, &[5, 0, 5, 0], 0, rsa_key)),
        ("RSA with unused bits", spki(RSA_OID, NULL, 1, rsa_key)),
        ("RSA with trailing data in the key", spki(RSA_OID, NULL, 0, &rsa_trailing)),
        ("RSASSA-PSS key", spki(RSA_PSS_OID, b"", 0, rsa_key)),
        ("511-bit RSA", include_bytes!("../rsa/testdata/rsa511pub.der").to_vec()),
        ("16385-bit RSA", include_bytes!("../rsa/testdata/rsa16385pub.der").to_vec()),
        ("Ed25519 with parameters", spki(ED25519_OID, NULL, 0, &ed25519)),
        ("short Ed25519", spki(ED25519_OID, b"", 0, &ed25519[1..])),
        ("empty Ed25519", spki(ED25519_OID, b"", 0, b"")),
        ("Ed25519 with unused bits", spki(ED25519_OID, b"", 1, &ed25519)),
        ("ML-DSA of the wrong size", spki(MLDSA44_OID, b"", 0, &ed25519)),
        ("unknown algorithm", spki(b"\x2b\x65\x71", b"", 0, &ed25519)),
        ("no OID", der(0x30, &[&der(0x30, &[]), &der(3, &[&[0], point])])),
        ("empty bit string", der(0x30, &[&der(0x30, &[&der(6, &[ED25519_OID])]), &der(3, &[])])),
        ("trailing element", der(0x30, &[&p256[2..], NULL])),
    ];
    for (name, spki) in &cases {
        assert!(parse(spki).is_none(), "accepted {name}");
    }

    // ML-DSA keys are longer than `der` handles: change a good one.
    let good: &[u8] = include_bytes!("testdata/mldsa44.der");
    let oid_at = good.windows(MLDSA44_OID.len()).position(|w| w == MLDSA44_OID).unwrap();
    let mut other = good.to_vec();
    other[oid_at + MLDSA44_OID.len() - 1] = 0x12;
    assert!(parse(good).is_some() && parse(&other).is_none(), "accepted an ML-DSA-44 key as ML-DSA-65");
}

// Whatever still parses after a change encodes to the same bytes, and nothing panics.
#[test]
fn test_mutated_spki() {
    let sig = [vec![0x30, 68, 2, 32], vec![1; 32], vec![2, 32], vec![1; 32]].concat();
    for (good, md) in
        [(from_hex(P256), NID::SHA256), (from_hex(ED25519_KEY), NID::UNDEF), (RSA_512.to_vec(), NID::SHA256)]
    {
        for at in 0..good.len() {
            for mask in [0x01, 0x03, 0x80, 0xff] {
                let mut spki = good.clone();
                spki[at] ^= mask;
                let mut cbs = bs::CBS::new(&spki);
                let Some(key) = parse_public_key(&mut cbs) else { continue };
                assert_eq!(marshal(&key), spki[..spki.len() - cbs.len()], "byte {at} ^ {mask:#x}");
                let mut ctx = MDContext::default();
                if ctx.digest_verify_init(md, &key) {
                    assert!(!ctx.digest_verify(&sig, b"message") && !ctx.digest_verify(&sig[..64], b"message"));
                }
            }
        }
    }
}

#[test]
fn test_verify_ecdsa() {
    let rng = SystemRandom::new();
    for (alg, md, template) in [
        (&ECDSA_P256_SHA256_ASN1_SIGNING, NID::SHA256, P256),
        (&ECDSA_P384_SHA384_ASN1_SIGNING, NID::SHA384, P384),
    ] {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
        let point = pair.public_key().as_ref();
        let mut spki = from_hex(template);
        let at = spki.len() - point.len();
        spki[at..].copy_from_slice(point);
        let key = parse(&spki).unwrap();
        let sig = pair.sign(&rng, b"message").unwrap();
        check_signature(&key, md, false, sig.as_ref());
    }
    check_signature(&parse(&from_hex(P521)).unwrap(), NID::SHA512, false, &from_hex(P521_SHA512_SIG));
}

fn check_signature(key: &PKey, md: NID, pss: bool, sig: &[u8]) {
    assert!(sig.len() <= key.size());
    assert!(verify(key, md, pss, sig, b"message"));
    assert!(!verify(key, md, pss, sig, b"massage"));
    assert!(!verify(key, md, pss, &sig[..sig.len() - 1], b"message"));
    assert!(!verify(key, md, pss, &[sig, &[0]].concat(), b"message"));
    assert!(!verify(key, md, pss, &[], b"message"));
    for i in 0..8 {
        let mut bad = sig.to_vec();
        bad[i * (sig.len() - 1) / 7] ^= 1 << i;
        assert!(!verify(key, md, pss, &bad, b"message"), "{:?}: changed signature", key.id());
    }
}

#[test]
fn test_verify_rsa() {
    let rng = SystemRandom::new();
    let pair = RsaKeyPair::from_pkcs8(RSA_4096).unwrap();
    // A key of this size needs two length bytes everywhere.
    let public_key = pair.public_key().as_ref();
    let mut b = bs::CBB::default();
    let (mut spki, mut algorithm, mut null, mut bits) = Default::default();
    let mut encoded = Vec::new();
    assert!(
        b.init(0)
            && b.add_asn1(&mut spki, bs::Tag::SEQUENCE)
            && spki.add_asn1(&mut algorithm, bs::Tag::SEQUENCE)
            && algorithm.add_asn1_element(bs::Tag::OBJECT, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01")
            && algorithm.add_asn1(&mut null, bs::Tag::NULL)
            && spki.add_asn1(&mut bits, bs::Tag::BIT_STRING)
            && bits.add_u8(0)
            && bits.add_bytes(public_key)
            && b.finish(&mut encoded)
    );
    let key = parse(&encoded).unwrap();
    assert!(marshal(&key) == encoded && key.bits() == 4096 && key.size() == 512);

    let mut sig = vec![0u8; 512];
    for (md, pkcs1, pss) in [
        (NID::SHA256, &RSA_PKCS1_SHA256, &RSA_PSS_SHA256),
        (NID::SHA384, &RSA_PKCS1_SHA384, &RSA_PSS_SHA384),
        (NID::SHA512, &RSA_PKCS1_SHA512, &RSA_PSS_SHA512),
    ] as [(NID, &dyn RsaEncoding, &dyn RsaEncoding); 3]
    {
        pair.sign(pkcs1, &rng, b"message", &mut sig).unwrap();
        check_signature(&key, md, false, &sig);
        assert!(!verify(&key, md, true, &sig, b"message"));
        pair.sign(pss, &rng, b"message", &mut sig).unwrap();
        check_signature(&key, md, true, &sig);
        assert!(!verify(&key, md, false, &sig, b"message"));
    }
}

// Go's TestDigestVerifyFinalPreservesContext in pki/digest_reference_test.go.
#[test]
fn test_digest_verify_final_preserves_context() {
    let key = parse(&from_hex(P521)).unwrap();
    let sig = from_hex(P521_SHA512_SIG);
    let mut ctx = MDContext::default();
    assert!(!ctx.digest_verify_update(b"mess") && !ctx.digest_verify_final(&sig) && !ctx.digest_verify(&sig, b""));
    assert!(ctx.pkey_context().is_none());
    assert!(ctx.digest_verify_init(NID::SHA512, &key));
    assert!(ctx.digest_verify_update(b"mess") && !ctx.digest_verify_final(&sig), "partial message verified");
    assert!(
        ctx.digest_verify_update(b"age") && ctx.digest_verify_final(&sig) && ctx.digest_verify_final(&sig),
        "EVP_DigestVerifyFinal consumed the input"
    );
}

#[test]
fn test_verify_mldsa() {
    for (spki, sig) in [
        (&include_bytes!("testdata/mldsa44.der")[..], &include_bytes!("testdata/mldsa44.sig")[..]),
        (include_bytes!("testdata/mldsa65.der"), include_bytes!("testdata/mldsa65.sig")),
        (include_bytes!("testdata/mldsa87.der"), include_bytes!("testdata/mldsa87.sig")),
    ] {
        check_signature(&parse(spki).unwrap(), NID::UNDEF, false, sig);
    }
}

// There is no Ed25519 verifier in the client's method table.
#[test]
fn test_ed25519_has_no_verifier() {
    let key = parse(&from_hex(ED25519_KEY)).unwrap();
    let PKeyData::Ed25519(raw) = key.data() else { panic!("wrong key data") };
    assert_eq!(raw[..], from_hex(ED25519_KEY)[12..]);
    let mut ctx = MDContext::default();
    assert!(!ctx.digest_verify_init(NID::UNDEF, &key) && !ctx.digest_verify_init(NID::SHA512, &key));
}

// Certificate chains are verified on worker threads.
#[test]
fn test_pkey_is_shared_between_threads() {
    fn send_sync<T: Send + Sync + 'static>() {}
    send_sync::<PKey>();
    let key = parse(&from_hex(P521)).unwrap();
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let key = key.clone();
            let sig = from_hex(P521_SHA512_SIG);
            std::thread::spawn(move || verify(&key, NID::SHA512, false, &sig, b"message"))
        })
        .collect();
    for thread in threads {
        assert!(thread.join().unwrap());
    }
    let (PKeyData::EC(a), PKeyData::EC(b)) = (key.data(), key.clone().data().clone()) else { panic!() };
    assert!(std::sync::Arc::ptr_eq(a, &b));
}
