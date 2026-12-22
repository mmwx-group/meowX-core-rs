// Copyright 2016 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of ECDHTest.TestVectors of BoringSSL crypto/ecdh/ecdh_test.cc (NaiveProxy strips the file
// from its tree, so this follows the copy in boring-sys 5.6.1), plus cross-checks against ring.
//
// Rust-only file: naiveproxy-go uses Go's crypto/ecdh and does not test it.

use ring::agreement::{
    agree_ephemeral, Algorithm, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256, ECDH_P384,
};

use super::ec_test::{file_test, fill_bytes, get_curve, hex, GROUPS};
use super::*;
use crate::internal::boringssl::crypto::bn::num_bytes;

// The sources of the vectors are in the file.
#[test]
fn test_vectors() {
    let blocks = file_test(include_str!("testdata/ecdh_tests.txt"));
    assert_eq!(blocks.len(), 30);
    for block in blocks {
        let [("Curve", curve), ("Private", private), ("Public", public), ("Peer", peer), ("Z", z)] = block[..]
        else {
            panic!("{block:?}")
        };
        let key = EcdhPrivateKey::from_bytes(get_curve(curve), &hex(private)).unwrap();
        assert_eq!(key.public_key_bytes(), hex(public), "{block:?}");
        assert_eq!(key.ecdh(&hex(peer)).unwrap(), hex(z), "{block:?}");
    }
}

fn check_against_ring(group: &'static Group, alg: &'static Algorithm) {
    let rng = ring::rand::SystemRandom::new();
    for _ in 0..25 {
        let ring_key = EphemeralPrivateKey::generate(alg, &rng).unwrap();
        let ring_public = ring_key.compute_public_key().unwrap();
        let key = EcdhPrivateKey::generate(group);
        let public = key.public_key_bytes();
        let secret = key.ecdh(ring_public.as_ref()).unwrap();
        agree_ephemeral(ring_key, &UnparsedPublicKey::new(alg, &public), |ring_secret| {
            assert_eq!(secret, ring_secret);
        })
        .unwrap();
    }
}

#[test]
fn test_ring_p256() {
    check_against_ring(&P256, &ECDH_P256);
}

#[test]
fn test_ring_p384() {
    check_against_ring(&P384, &ECDH_P384);
}

#[test]
fn test_both_sides_agree() {
    for group in GROUPS {
        for _ in 0..10 {
            let a = EcdhPrivateKey::generate(group);
            let b = EcdhPrivateKey::generate(group);
            assert_eq!(a.group(), group);
            let secret = a.ecdh(&b.public_key_bytes()).unwrap();
            assert_eq!(secret.len(), num_bytes(&group.params().p));
            assert_eq!(secret, b.ecdh(&a.public_key_bytes()).unwrap());
            assert_ne!(secret, a.ecdh(&a.public_key_bytes()).unwrap());
        }
    }
}

#[test]
fn test_invalid_private_key() {
    for group in GROUPS {
        let n = &group.params().n;
        let len = num_bytes(n);
        let mut bytes = vec![0u8; len + 1];
        assert!(EcdhPrivateKey::from_bytes(group, &[]).is_none());
        assert!(EcdhPrivateKey::from_bytes(group, &bytes[..len]).is_none()); // zero
        bytes[len - 1] = 1;
        assert!(EcdhPrivateKey::from_bytes(group, &bytes[..len]).is_some());
        assert!(EcdhPrivateKey::from_bytes(group, &bytes[1..len]).is_none());
        assert!(EcdhPrivateKey::from_bytes(group, &bytes).is_none());
        fill_bytes(n, &mut bytes[..len]);
        assert!(EcdhPrivateKey::from_bytes(group, &bytes[..len]).is_none());
        bytes[len - 1] -= 1; // order - 1; the orders are odd
        assert!(EcdhPrivateKey::from_bytes(group, &bytes[..len]).is_some());
        assert!(EcdhPrivateKey::from_bytes(group, &vec![0xff; len]).is_none());
    }
}

#[test]
fn test_invalid_public_key() {
    for group in GROUPS {
        let params = group.params();
        let len = num_bytes(&params.p);
        let key = EcdhPrivateKey::generate(group);
        let good = EcdhPrivateKey::generate(group).public_key_bytes();
        assert!(good.len() == 1 + 2 * len && key.ecdh(&good).is_some());

        // Infinity, and wrong lengths.
        assert!(key.ecdh(&[]).is_none());
        assert!(key.ecdh(&[0]).is_none());
        assert!(key.ecdh(&[4]).is_none());
        assert!(key.ecdh(&good[..2 * len]).is_none());
        assert!(key.ecdh(&[&good[..], &[0]].concat()).is_none());
        for form in [0, 4] {
            let mut zeros = vec![0; 1 + 2 * len];
            zeros[0] = form;
            assert!(key.ecdh(&zeros).is_none());
        }

        // Only the uncompressed form is accepted: neither compressed nor hybrid points.
        let mut compressed = good[..1 + len].to_vec();
        compressed[0] = 2 | (good[2 * len] & 1);
        assert!(oct_to_key(&mut PublicKey { group: Some(group), ..Default::default() }, &compressed));
        assert!(key.ecdh(&compressed).is_none());
        for form in [0, 2, 3, 5, 6, 7, 0x84] {
            let mut bad = good.clone();
            bad[0] = form;
            assert!(key.ecdh(&bad).is_none());
        }

        // Not on the curve.
        for i in [1 + len - 1, 2 * len] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(key.ecdh(&bad).is_none());
        }
        // A point on another curve.
        let other = GROUPS.into_iter().find(|&g| g != group).unwrap();
        assert!(key.ecdh(&EcdhPrivateKey::generate(other).public_key_bytes()).is_none());

        // Coordinates that are not reduced. There is a point with x = 0 on every one of these curves.
        let mut x_zero = vec![0; 1 + len];
        x_zero[0] = 2;
        let mut public = PublicKey { group: Some(group), ..Default::default() };
        assert!(oct_to_key(&mut public, &x_zero));
        let mut point = vec![0; 1 + 2 * len];
        point[0] = 4;
        fill_bytes(public.y.as_ref().unwrap(), &mut point[1 + len..]);
        assert!(key.ecdh(&point).is_some());
        fill_bytes(&params.p, &mut point[1..1 + len]); // the same point if p were reduced
        assert!(key.ecdh(&point).is_none());
        let mut bad = good.clone();
        fill_bytes(&params.p, &mut bad[1 + len..]);
        assert!(key.ecdh(&bad).is_none());
        bad[1 + len..].fill(0xff);
        assert!(key.ecdh(&bad).is_none());
    }
}

// Prints how long one operation takes:
// cargo test ... boringssl::crypto::ec::ecdh_test::ecdh_time -- --ignored --nocapture
#[test]
#[ignore]
fn ecdh_time() {
    for group in GROUPS {
        let key = EcdhPrivateKey::generate(group);
        let peer = EcdhPrivateKey::generate(group).public_key_bytes();
        let rounds = 50;
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            assert!(key.ecdh(&peer).is_some());
        }
        let ecdh = start.elapsed() / rounds;
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            key.public_key_bytes();
        }
        println!("{group:?}: ecdh {ecdh:?}, public_key_bytes {:?}", start.elapsed() / rounds);
    }
}
