// Copyright 2015 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
//
// Rust-only file: cross-checks against `ring` and known answers from NIST.

use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
};

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::ec;

fn public_key(group: &'static ec::Group, point: &[u8]) -> ec::PublicKey {
    let mut key = ec::PublicKey { group: Some(group), ..Default::default() };
    assert!(ec::oct_to_key(&mut key, point));
    key
}

#[test]
fn test_verify_ring_signatures() {
    let rng = SystemRandom::new();
    let cases: [(&'static ec::Group, _, _, _); 2] = [
        (&ec::P256, &ECDSA_P256_SHA256_ASN1_SIGNING, &ECDSA_P256_SHA256_FIXED_SIGNING, &digest::SHA256),
        (&ec::P384, &ECDSA_P384_SHA384_ASN1_SIGNING, &ECDSA_P384_SHA384_FIXED_SIGNING, &digest::SHA384),
    ];
    for (group, asn1, fixed, md) in cases {
        let mut previous: Option<ec::PublicKey> = None;
        for i in 0..6u8 {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(asn1, &rng).unwrap();
            let message = vec![i; i as usize * 37];
            let hash = digest::digest(md, &message);

            let pair = EcdsaKeyPair::from_pkcs8(asn1, pkcs8.as_ref(), &rng).unwrap();
            let key = public_key(group, pair.public_key().as_ref());
            let sig = pair.sign(&rng, &message).unwrap();
            let sig = sig.as_ref();
            assert!(sig.len() <= size(&key));
            assert!(verify(hash.as_ref(), sig, &key), "{group:?}: valid signature {sig:x?}");
            if let Some(other) = previous.replace(key.clone()) {
                assert!(!verify(hash.as_ref(), sig, &other), "{group:?}: verified with the wrong key");
            }
            // One flipped bit in some bytes (over all rounds, in each byte) of the signature, and in
            // some of the digest.
            for at in (i as usize..sig.len()).step_by(6) {
                let mut bad = sig.to_vec();
                bad[at] ^= 1 << (at % 8);
                assert!(!verify(hash.as_ref(), &bad, &key), "{group:?}: changed signature at {at}");
            }
            for at in (i as usize..hash.as_ref().len()).step_by(11) {
                let mut bad = hash.as_ref().to_vec();
                bad[at] ^= 1 << (at % 8);
                assert!(!verify(&bad, sig, &key), "{group:?}: changed digest at {at}");
            }

            let pair = EcdsaKeyPair::from_pkcs8(fixed, pkcs8.as_ref(), &rng).unwrap();
            let sig = pair.sign(&rng, &message).unwrap();
            assert!(verify_fixed(hash.as_ref(), sig.as_ref(), &key), "{group:?}: fixed-length signature");
            assert!(!verify(hash.as_ref(), sig.as_ref(), &key), "{group:?}: fixed-length parsed as DER");
        }
    }
}

// Signatures that are the right numbers in the wrong encoding.
#[test]
fn test_reject_non_canonical_der() {
    let rng = SystemRandom::new();
    let asn1 = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(asn1, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(asn1, pkcs8.as_ref(), &rng).unwrap();
    let key = public_key(&ec::P256, pair.public_key().as_ref());
    let hash = digest::digest(&digest::SHA256, b"message");
    let sig = pair.sign(&rng, b"message").unwrap();
    let sig = sig.as_ref();
    assert!(verify(hash.as_ref(), sig, &key));

    // The sequence length in long form.
    let mut bad = vec![0x30, 0x81, sig[1]];
    bad.extend_from_slice(&sig[2..]);
    assert!(!verify(hash.as_ref(), &bad, &key));
    // An extra leading zero in the first integer.
    let mut bad = vec![0x30, sig[1] + 1, 2, sig[3] + 1, 0];
    bad.extend_from_slice(&sig[4..]);
    assert!(!verify(hash.as_ref(), &bad, &key));
    // A third integer in the sequence.
    let mut bad = vec![0x30, sig[1] + 3];
    bad.extend_from_slice(&sig[2..]);
    bad.extend_from_slice(&[2, 1, 1]);
    assert!(!verify(hash.as_ref(), &bad, &key));
    for n in 0..sig.len() {
        assert!(!verify(hash.as_ref(), &sig[..n], &key));
    }
}

fn from_hex(s: &str) -> Vec<u8> {
    let s = if s.len() % 2 == 1 { format!("0{s}") } else { s.to_string() };
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn bn_from_hex(s: &str) -> BigNum {
    let mut out = BigNum::new();
    assert!(bn_bin2bn(&from_hex(s), &mut out));
    out
}

// P-521, which ring does not have, and digests longer than the group order.
#[test]
fn test_nist_sig_ver() {
    let (mut group, mut md): (&'static ec::Group, _) = (&ec::P256, &digest::SHA256);
    let mut fields: Vec<&str> = Vec::new();
    let mut count = [0; 2];
    for line in include_str!("testdata/SigVer.rsp").lines() {
        if let Some(section) = line.strip_prefix('[') {
            let (curve, hash) = section.trim_end_matches(']').split_once(',').unwrap();
            group = match curve {
                "P-256" => &ec::P256,
                "P-384" => &ec::P384,
                "P-521" => &ec::P521,
                _ => panic!("unknown curve {curve}"),
            };
            md = match hash {
                "SHA-256" => &digest::SHA256,
                "SHA-512" => &digest::SHA512,
                _ => panic!("unknown digest {hash}"),
            };
            continue;
        }
        let Some((name, value)) = line.split_once(" = ") else { continue };
        if name != "Result" {
            fields.push(value);
            continue;
        }
        let [msg, qx, qy, r, s] = std::mem::take(&mut fields).try_into().unwrap();
        let key = ec::PublicKey {
            group: Some(group),
            x: Some(bn_from_hex(qx)),
            y: Some(bn_from_hex(qy)),
            conv_form: ec::POINT_CONVERSION_UNCOMPRESSED,
        };
        let sig = Signature { r: bn_from_hex(r), s: bn_from_hex(s) };
        let hash = digest::digest(md, &from_hex(msg));
        let want = value.starts_with('P');
        assert_eq!(verify(hash.as_ref(), &sig_to_bytes(&sig).unwrap(), &key), want, "{group:?}: r = {r}");
        count[want as usize] += 1;
    }
    assert_eq!(count, [48, 12]);
}
