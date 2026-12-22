// Copyright 2015 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/curve25519/x25519_test.cc (known-answer tests; NaiveProxy strips the
// file from its tree, so this follows the copy in boring-sys 5.6.1), plus cross-checks against ring.
//
// Rust-only file: naiveproxy-go uses Go's crypto/ecdh and does not test it.
//
// The tests take the implementation as a parameter so that curve25519_32_test.rs can run all of them on
// the 32-bit field arithmetic too.

use super::*;
use crate::internal::boringssl::crypto::internal::rand_bytes;
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};

/// The three entry points of one build of curve25519.rs.
#[derive(Clone, Copy)]
pub(super) struct Impl {
    pub(super) key_pair: fn(&mut [u8; 32], &mut [u8; 32]),
    pub(super) x25519: fn(&mut [u8; 32], &[u8; 32], &[u8; 32]) -> bool,
    pub(super) public_from_private: fn(&mut [u8; 32], &[u8; 32]),
}

const NATIVE: Impl = Impl { key_pair, x25519, public_from_private };

pub(super) fn random32() -> [u8; 32] {
    let mut out = [0; 32];
    rand_bytes(&mut out);
    out
}

pub(super) fn check_test_vector(imp: Impl) {
    // Taken from https://www.rfc-editor.org/rfc/rfc7748#section-5.2
    const SCALAR1: [u8; 32] = [
        0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46, 0x5e, 0xdd,
        0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44, 0xba, 0x44, 0x9a, 0xc4,
    ];
    const POINT1: [u8; 32] = [
        0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1, 0x5f, 0x7c,
        0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab, 0x1c, 0x4c,
    ];
    const EXPECTED1: [u8; 32] = [
        0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d, 0x08, 0x4f,
        0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2, 0x85, 0x52,
    ];
    let mut out = [0u8; 32];
    assert!((imp.x25519)(&mut out, &SCALAR1, &POINT1));
    assert_eq!(EXPECTED1, out);

    const SCALAR2: [u8; 32] = [
        0x4b, 0x66, 0xe9, 0xd4, 0xd1, 0xb4, 0x67, 0x3c, 0x5a, 0xd2, 0x26, 0x91, 0x95, 0x7d, 0x6a, 0xf5,
        0xc1, 0x1b, 0x64, 0x21, 0xe0, 0xea, 0x01, 0xd4, 0x2c, 0xa4, 0x16, 0x9e, 0x79, 0x18, 0xba, 0x0d,
    ];
    const POINT2: [u8; 32] = [
        0xe5, 0x21, 0x0f, 0x12, 0x78, 0x68, 0x11, 0xd3, 0xf4, 0xb7, 0x95, 0x9d, 0x05, 0x38, 0xae, 0x2c,
        0x31, 0xdb, 0xe7, 0x10, 0x6f, 0xc0, 0x3c, 0x3e, 0xfc, 0x4c, 0xd5, 0x49, 0xc7, 0x15, 0xa4, 0x93,
    ];
    const EXPECTED2: [u8; 32] = [
        0x95, 0xcb, 0xde, 0x94, 0x76, 0xe8, 0x90, 0x7d, 0x7a, 0xad, 0xe4, 0x5c, 0xb4, 0xb8, 0x73, 0xf8,
        0x8b, 0x59, 0x5a, 0x68, 0x79, 0x9f, 0xa1, 0x52, 0xe6, 0xf8, 0xf7, 0x64, 0x7a, 0xac, 0x79, 0x57,
    ];
    assert!((imp.x25519)(&mut out, &SCALAR2, &POINT2));
    assert_eq!(EXPECTED2, out);

    // Taken from https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1
    const PRIVATE_A: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
    ];
    const PUBLIC_A: [u8; 32] = [
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
        0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
    ];
    const PRIVATE_B: [u8; 32] = [
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
        0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
    ];
    const PUBLIC_B: [u8; 32] = [
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
        0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
    ];
    const SECRET: [u8; 32] = [
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
        0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
    ];

    (imp.public_from_private)(&mut out, &PRIVATE_A);
    assert_eq!(out, PUBLIC_A);

    (imp.public_from_private)(&mut out, &PRIVATE_B);
    assert_eq!(out, PUBLIC_B);

    assert!((imp.x25519)(&mut out, &PRIVATE_A, &PUBLIC_B));
    assert_eq!(out, SECRET);

    assert!((imp.x25519)(&mut out, &PRIVATE_B, &PUBLIC_A));
    assert_eq!(out, SECRET);
}

pub(super) fn check_small_order(imp: Impl) {
    const SMALL_ORDER_POINT: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
        0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
    ];

    let private_key = [0x11u8; 32];
    let mut out = [0xffu8; 32];
    assert!(
        !(imp.x25519)(&mut out, &private_key, &SMALL_ORDER_POINT),
        "X25519 returned success with a small-order input."
    );

    // For callers which don't check, `out` should still be filled with zeros.
    assert_eq!([0u8; 32], out);
}

pub(super) fn check_iterated(imp: Impl, iterations: u32, expected: [u8; 32]) {
    // Taken from https://tools.ietf.org/html/rfc7748#section-5.2.
    let (mut scalar, mut point, mut out) = ([0u8; 32], [0u8; 32], [0u8; 32]);
    scalar[0] = 9;
    point[0] = 9;

    for _ in 0..iterations {
        assert!((imp.x25519)(&mut out, &scalar, &point));
        point = scalar;
        scalar = out;
    }

    assert_eq!(expected, scalar);
}

pub(super) const ITERATED_1: [u8; 32] = [
    0x42, 0x2c, 0x8e, 0x7a, 0x62, 0x27, 0xd7, 0xbc, 0xa1, 0x35, 0x0b, 0x3e, 0x2b, 0xb7, 0x27, 0x9f,
    0x78, 0x97, 0xb8, 0x7b, 0xb6, 0x85, 0x4b, 0x78, 0x3c, 0x60, 0xe8, 0x03, 0x11, 0xae, 0x30, 0x79,
];
pub(super) const ITERATED_1000: [u8; 32] = [
    0x68, 0x4c, 0xf5, 0x9b, 0xa8, 0x33, 0x09, 0x55, 0x28, 0x00, 0xef, 0x56, 0x6f, 0x2f, 0x4d, 0x3c,
    0x1c, 0x38, 0x87, 0xc4, 0x93, 0x60, 0xe3, 0x87, 0x5f, 0x2e, 0xb9, 0x4d, 0x99, 0x53, 0x2c, 0x51,
];
pub(super) const ITERATED_1000000: [u8; 32] = [
    0x7c, 0x39, 0x11, 0xe0, 0xab, 0x25, 0x86, 0xfd, 0x86, 0x44, 0x97, 0x29, 0x7e, 0x57, 0x5e, 0x6f,
    0x3b, 0xc6, 0x01, 0xc0, 0x88, 0x3c, 0x30, 0xdf, 0x5f, 0x4d, 0xd2, 0xd2, 0x4f, 0x66, 0x54, 0x24,
];

/// Every row of the table and every digit from -8 to 8 through `x25519_ge_scalarmult_base`, against
/// the ladder on the Montgomery base point.
pub(super) fn check_base_table_against_ladder(imp: Impl) {
    let mut base_point = [0u8; 32];
    base_point[0] = 9;
    for nibble in 0..64 {
        for v in 0..16u8 {
            let mut private = [0u8; 32];
            private[nibble / 2] = v << (4 * (nibble & 1));
            let (mut from_table, mut from_ladder) = ([0u8; 32], [0u8; 32]);
            (imp.public_from_private)(&mut from_table, &private);
            assert!((imp.x25519)(&mut from_ladder, &private, &base_point));
            assert_eq!(from_table, from_ladder, "nibble {nibble} value {v}");
        }
    }
}

/// ring's public key for a given private key, through its (deprecated, test-only) fixed RNG.
#[allow(deprecated)]
fn ring_public_from_private(private: &[u8; 32]) -> [u8; 32] {
    let rng = ring::test::rand::FixedSliceRandom { bytes: private };
    let key = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
    key.compute_public_key().unwrap().as_ref().try_into().unwrap()
}

pub(super) fn check_public_from_private_against_ring(imp: Impl) {
    for _ in 0..100 {
        let private = random32();
        let mut public = [0u8; 32];
        (imp.public_from_private)(&mut public, &private);
        assert_eq!(public, ring_public_from_private(&private), "private {private:02x?}");
    }
}

pub(super) fn check_key_agreement_against_ring(imp: Impl) {
    let rng = ring::rand::SystemRandom::new();
    for _ in 0..100 {
        let ring_private = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let ring_public: [u8; 32] = ring_private.compute_public_key().unwrap().as_ref().try_into().unwrap();
        let (mut public, mut private) = ([0u8; 32], [0u8; 32]);
        (imp.key_pair)(&mut public, &mut private);

        let mut shared = [0u8; 32];
        assert!((imp.x25519)(&mut shared, &private, &ring_public));
        agree_ephemeral(ring_private, &UnparsedPublicKey::new(&X25519, &public), |ring_shared| {
            assert_eq!(ring_shared, shared, "private {private:02x?} peer {ring_public:02x?}");
        })
        .unwrap();
    }
}

/// Peer values that are not honestly generated: random strings (half of them on the twist, half with
/// the top bit set) and non-canonical encodings of the values around p.
#[allow(deprecated)]
pub(super) fn check_arbitrary_peers_against_ring(imp: Impl) {
    let mut peers: Vec<[u8; 32]> = (0..100).map(|_| random32()).collect();
    for low in 0..=255u8 {
        for high in [0x7f, 0xff] {
            let mut peer = [0xff; 32];
            peer[0] = low;
            peer[31] = high;
            peers.push(peer);
        }
    }
    let (mut accepted, mut rejected) = (0, 0);
    for peer in peers {
        let private = random32();
        let rng = ring::test::rand::FixedSliceRandom { bytes: &private };
        let ring_private = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let ring_shared = agree_ephemeral(ring_private, &UnparsedPublicKey::new(&X25519, &peer), |shared| {
            <[u8; 32]>::try_from(shared).unwrap()
        });
        let mut shared = [0u8; 32];
        if (imp.x25519)(&mut shared, &private, &peer) {
            assert_eq!(ring_shared, Ok(shared), "private {private:02x?} peer {peer:02x?}");
            accepted += 1;
        } else {
            assert!(ring_shared.is_err(), "private {private:02x?} peer {peer:02x?}");
            assert_eq!(shared, [0; 32]);
            rejected += 1;
        }
    }
    // p-1, p and p+1 have small order, each with and without the ignored top bit.
    assert_eq!((accepted, rejected), (606, 6));
}

#[test]
fn test_x25519_test_vector() {
    check_test_vector(NATIVE);
}

#[test]
fn test_x25519_small_order() {
    check_small_order(NATIVE);
}

#[test]
fn test_x25519_iterated() {
    check_iterated(NATIVE, 1, ITERATED_1);
    check_iterated(NATIVE, 1000, ITERATED_1000);
}

#[test]
#[ignore = "one million scalar multiplications"]
fn test_x25519_iterated_large() {
    check_iterated(NATIVE, 1000000, ITERATED_1000000);
}

#[test]
fn test_x25519_base_table_against_ladder() {
    check_base_table_against_ladder(NATIVE);
}

#[test]
fn test_x25519_public_from_private_against_ring() {
    check_public_from_private_against_ring(NATIVE);
}

#[test]
fn test_x25519_key_agreement_against_ring() {
    check_key_agreement_against_ring(NATIVE);
}

#[test]
fn test_x25519_arbitrary_peers_against_ring() {
    check_arbitrary_peers_against_ring(NATIVE);
}
