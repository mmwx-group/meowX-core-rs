// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
//
// Rust-only file: cross-checks against `ring` and known answers. In testdata, `rsa*pub.der` are the
// keys of BoringSSL's crypto/rsa/test and `sign_key.pk8` is crypto/pkcs7/test/sign_key.pem, all
// converted from PEM.

use ring::digest;
use ring::rand::SystemRandom;
use ring::rsa::{KeyPairComponents, PublicKeyComponents};
use ring::signature::{
    KeyPair, RsaEncoding, RsaKeyPair, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_SHA256,
    RSA_PSS_SHA384, RSA_PSS_SHA512,
};

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::digest::NID;

static PSS_VECT: &str = include_str!("testdata/pss-vect.txt");

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn bn(input: &[u8]) -> BigNum {
    let mut out = BigNum::new();
    assert!(bn_bin2bn(input, &mut out));
    out
}

// The value of a field of the last key in pss-vect.txt, the only one with a private key.
fn field(name: &str) -> Vec<u8> {
    let line = PSS_VECT.lines().rfind(|line| line.split(" = ").next() == Some(name)).unwrap();
    let value = from_hex(&line[name.len() + 3..]);
    value[value.iter().position(|&b| b != 0).unwrap()..].to_vec()
}

// A 2048-bit and a 4096-bit key.
fn ring_keys() -> [RsaKeyPair; 2] {
    let components = KeyPairComponents {
        public_key: PublicKeyComponents { n: field("n"), e: field("e") },
        d: field("d"),
        p: field("p"),
        q: field("q"),
        dP: field("dP"),
        dQ: field("dQ"),
        qInv: field("qInv"),
    };
    [
        RsaKeyPair::from_components(&components).unwrap(),
        RsaKeyPair::from_pkcs8(include_bytes!("testdata/sign_key.pk8")).unwrap(),
    ]
}

fn flip(input: &[u8], at: usize) -> Vec<u8> {
    let mut out = input.to_vec();
    out[at] ^= 1 << (at % 8);
    out
}

#[test]
fn test_verify_ring_signatures() {
    let rng = SystemRandom::new();
    let digests: [(NID, &'static digest::Algorithm, &dyn RsaEncoding, &dyn RsaEncoding); 3] = [
        (NID::SHA256, &digest::SHA256, &RSA_PKCS1_SHA256, &RSA_PSS_SHA256),
        (NID::SHA384, &digest::SHA384, &RSA_PKCS1_SHA384, &RSA_PSS_SHA384),
        (NID::SHA512, &digest::SHA512, &RSA_PKCS1_SHA512, &RSA_PSS_SHA512),
    ];
    for pair in ring_keys() {
        let key = public_key_from_bytes(pair.public_key().as_ref()).unwrap();
        assert_eq!(key.size(), pair.public().modulus_len());
        let size = key.size();
        for (md, algorithm, pkcs1, pss) in digests {
            let message = vec![0x5a; size + md.0 as usize];
            let hash = digest::digest(algorithm, &message);
            let hash = hash.as_ref();
            let mut sig = vec![0u8; size];
            let other_md = if md == NID::SHA256 { NID::SHA512_256 } else { NID::SHA256 };

            pair.sign(pkcs1, &rng, &message, &mut sig).unwrap();
            assert!(verify(md, hash, &sig, &key));
            assert!(!verify(other_md, hash, &sig, &key));
            assert!(!verify(md, &hash[1..], &sig, &key));
            assert!(!verify(md, &flip(hash, 9), &sig, &key));
            assert!(!verify(md, hash, &sig[1..], &key));
            assert!(!verify(md, hash, &[&[0], &sig[..]].concat(), &key));
            assert!(!verify_pss_mgf1(&key, hash, md, NID::UNDEF, PSS_SALT_LEN_AUTO, &sig));
            for at in (0..size).step_by(61) {
                assert!(!verify(md, hash, &flip(&sig, at), &key), "changed signature at {at}");
            }

            pair.sign(pss, &rng, &message, &mut sig).unwrap();
            let check = |hash: &[u8], salt_len: i32, sig: &[u8]| {
                verify_pss_mgf1(&key, hash, md, NID::UNDEF, salt_len, sig)
            };
            let salt_len = hash.len() as i32;
            assert!(check(hash, PSS_SALT_LEN_DIGEST, &sig));
            assert!(check(hash, PSS_SALT_LEN_AUTO, &sig));
            assert!(check(hash, salt_len, &sig));
            for bad in [0, salt_len - 1, salt_len + 1, i32::MAX, -3, i32::MIN] {
                assert!(!check(hash, bad, &sig), "salt length {bad}");
            }
            assert!(verify_pss_mgf1(&key, hash, md, md, PSS_SALT_LEN_DIGEST, &sig));
            assert!(!verify_pss_mgf1(&key, hash, md, NID::SHA1, PSS_SALT_LEN_DIGEST, &sig));
            assert!(!check(&flip(hash, 9), PSS_SALT_LEN_DIGEST, &sig));
            assert!(!check(&hash[1..], PSS_SALT_LEN_DIGEST, &sig));
            assert!(!check(hash, PSS_SALT_LEN_DIGEST, &sig[1..]));
            assert!(!verify(md, hash, &sig, &key));
            for at in (0..size).step_by(61) {
                assert!(!check(hash, PSS_SALT_LEN_AUTO, &flip(&sig, at)), "changed signature at {at}");
            }
        }
    }
}

// Moduli of 1024 to 1031 bits, that is, every number of unused bits in the first byte.
#[test]
fn test_pss_vectors() {
    let mut key = PublicKey::default();
    let mut hash = None;
    let mut count = 0;
    for line in PSS_VECT.lines() {
        let Some((name, value)) = line.split_once(" = ") else { continue };
        let value = from_hex(value);
        match name {
            "n" => key.n = Some(bn(&value)),
            "e" => key.e = Some(bn(&value)),
            "Message" => hash = Some(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &value)),
            "Signature" => {
                let hash = hash.take().unwrap();
                let hash = hash.as_ref();
                let bits = key.bits();
                let salt_lens =
                    [(PSS_SALT_LEN_DIGEST, true), (PSS_SALT_LEN_AUTO, true), (20, true), (19, false), (21, false)];
                for (salt_len, want) in salt_lens {
                    let got = verify_pss_mgf1(&key, hash, NID::SHA1, NID::SHA1, salt_len, &value);
                    assert_eq!(got, want, "{bits}-bit key, salt length {salt_len}");
                }
                assert!(!verify_pss_mgf1(&key, &flip(hash, 0), NID::SHA1, NID::SHA1, 20, &value));
                assert!(!verify_pss_mgf1(&key, hash, NID::SHA1, NID::SHA1, 20, &flip(&value, 100)));
                count += 1;
            }
            _ => {}
        }
    }
    assert_eq!(count, 20);
}

// `spki` is a SubjectPublicKeyInfo; returns the RSAPublicKey in it.
fn key_bytes(spki: &[u8]) -> &[u8] {
    let mut cbs = bs::CBS::new(spki);
    let (mut outer, mut algorithm, mut key) = Default::default();
    assert!(
        cbs.get_asn1(&mut outer, bs::Tag::SEQUENCE)
            && outer.get_asn1(&mut algorithm, bs::Tag::SEQUENCE)
            && outer.get_asn1(&mut key, bs::Tag::BIT_STRING)
            && key.skip(1)
    );
    key.data()
}

#[test]
fn test_public_key_limits() {
    for (spki, bits, ok) in [
        (&include_bytes!("testdata/rsa511pub.der")[..], 511, false),
        (include_bytes!("testdata/rsa512pub.der"), 512, true),
        (include_bytes!("testdata/rsa8192pub.der"), 8192, true),
        (include_bytes!("testdata/rsa8193pub.der"), 8193, true),
        (include_bytes!("testdata/rsa16384pub.der"), 16384, true),
        (include_bytes!("testdata/rsa16385pub.der"), 16385, false),
    ] {
        let input = key_bytes(spki);
        let key = public_key_from_bytes(input);
        assert_eq!(key.is_some(), ok, "{bits}-bit key");
        let Some(key) = key else { continue };
        assert_eq!((key.bits(), key.size()), (bits, (bits + 7) / 8));
        let mut builder = bs::CBB::default();
        let mut encoded = Vec::new();
        assert!(
            builder.init(0) && marshal_public_key(&mut builder, &key) && builder.finish(&mut encoded),
            "{bits}-bit key"
        );
        assert_eq!(encoded, input, "{bits}-bit key");
        assert!(public_key_from_bytes(&[input, &[0]].concat()).is_none(), "accepted trailing data");
    }

    let good = public_key_from_bytes(key_bytes(include_bytes!("testdata/rsa512pub.der"))).unwrap();
    // e = 1, even, 34 bits; 33 bits are allowed.
    for (e, ok) in [
        (&[1u8][..], false),
        (&[3], true),
        (&[4], false),
        (&[1, 0, 0, 0, 1], true),
        (&[2, 0, 0, 0, 1], false),
        (&[], false),
    ] {
        let key = PublicKey { e: Some(bn(e)), ..good.clone() };
        assert_eq!(check_key(&key), ok, "exponent {e:x?}");
    }
    let mut even = good.clone();
    even.n.as_mut().unwrap().d[0] ^= 1;
    assert!(!check_key(&even));
    assert!(!check_key(&PublicKey { n: None, ..good.clone() }));
    assert!(!check_key(&PublicKey { e: None, ..good.clone() }));
}

// OpenSSL's signatures of "message" by crypto/rsa/test/rsa512.pem, for the digests ring does not sign.
#[test]
fn test_pkcs1_known_answers() {
    let key = public_key_from_bytes(key_bytes(include_bytes!("testdata/rsa512pub.der"))).unwrap();
    let md5 = "78e731027d8fd50ed642340b7c9a63b3";
    let sha1 = "6f9b9af3cd6e8b8a73c2cdced37fe9f59226e27d";
    let cases = [
        (
            NID::SHA1,
            sha1.to_string(),
            "3e249f17e8f932eb759c4f4498a04c944e64f54bd55007a4841fdd3db78f33f5\
             d14a6866bdf907045b6ea4244c2376a967d687837b276b900f66e796d25a3407",
        ),
        (
            NID::SHA224,
            "ff51ddfabb180148583ba6ac23483acd2d049e7c4fdba6a891419320".to_string(),
            "75d9e2ebef6c66dad6021bbfbb8af98a6e069c604274741a0ef32dd6660c66cb\
             7e09c54926321b5ec17621a1a3d70b0d5c3f3b915c9462b53855aaa61fb4fe6e",
        ),
        (
            NID::MD5,
            md5.to_string(),
            "74e18bf11436596d3e1fe40b08c91fc5dd5270c4816397c8538bbce6fc4fcffe\
             55977ba57634a0de52787e41eb3e71dedd5d8b29ec298ffff8843c6b82428289",
        ),
        (
            NID::MD5SHA1,
            [md5, sha1].concat(),
            "4c92592dbe772e65d516e45d98b78b5439fc5789b9dc0b8efa12aea62517cabd\
             f875192604a45b9143d7e377072ef0ebea10a127598ca5398caf24b59df8cbfe",
        ),
    ];
    for (nid, _, sig) in &cases {
        for (other, other_hash, _) in &cases {
            let ok = verify(*other, &from_hex(other_hash), &from_hex(sig), &key);
            assert_eq!(ok, nid == other, "{nid:?} signature as {other:?}");
        }
    }
}

#[test]
fn test_verify_raw() {
    let key = public_key_from_bytes(key_bytes(include_bytes!("testdata/rsa512pub.der"))).unwrap();
    let mut out = [0xa5u8; 65];
    let mut n = usize::MAX;
    // 1 is a fixed point.
    let mut input = [0u8; 64];
    input[63] = 1;
    assert!(verify_raw(&key, &mut n, &mut out, &input, NO_PADDING));
    assert!(n == 64 && out[..64] == input && out[64] == 0xa5);
    n = usize::MAX;
    for padding in [PKCS1_PADDING, PKCS1_OAEP_PADDING, PKCS1_PSS_PADDING, Padding(0)] {
        assert!(!verify_raw(&key, &mut n, &mut out, &input, padding) && n == usize::MAX, "{padding:?}");
    }
    assert!(!verify_raw(&key, &mut n, &mut out[..63], &input, NO_PADDING));
    assert!(!verify_raw(&key, &mut n, &mut out, &input[1..], NO_PADDING));
    // The modulus itself is out of range.
    assert!(to_bin_padded(&mut input, key.n.as_ref().unwrap()));
    assert!(!verify_raw(&key, &mut n, &mut out, &input, NO_PADDING));
    assert!(!verify_raw(&PublicKey::default(), &mut n, &mut out, &[], NO_PADDING));
    assert_eq!(n, usize::MAX);
}

// Decrypts with the private exponent and checks the padding.
#[test]
fn test_encrypt_pkcs1() {
    let key = PublicKey { n: Some(bn(&field("n"))), e: Some(bn(&field("e"))) };
    let d = bn(&field("d"));
    let size = key.size();
    let mut previous = Vec::new();
    for len in [48, 0, size - 11] {
        let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let mut out = vec![0xa5u8; size + 1];
        let mut n = usize::MAX;
        assert!(encrypt_pkcs1(&key, &mut n, &mut out, &plain) && n == size && out[size] == 0xa5);
        out.truncate(size);
        assert_ne!(out, previous);
        previous = out;

        let mut decrypted = BigNum::new();
        assert!(bn_mod_exp_mont(&mut decrypted, &bn(&previous), &d, key.n.as_ref().unwrap(), None));
        let mut em = vec![0u8; size];
        assert!(to_bin_padded(&mut em, &decrypted));
        let pad_end = size - len - 1;
        assert!(em[..2] == [0, 2] && em[pad_end] == 0 && em[pad_end + 1..] == plain);
        assert!(!em[2..pad_end].contains(&0));
    }
    let mut out = vec![0u8; size];
    let mut n = usize::MAX;
    assert!(!encrypt_pkcs1(&key, &mut n, &mut out, &vec![0; size - 10]), "message too long");
    assert!(!encrypt_pkcs1(&key, &mut n, &mut out[1..], &[0; 48]), "output too short");
    assert!(!encrypt_pkcs1(&PublicKey::default(), &mut n, &mut out, &[0; 48]));
    assert_eq!(n, usize::MAX);
}
