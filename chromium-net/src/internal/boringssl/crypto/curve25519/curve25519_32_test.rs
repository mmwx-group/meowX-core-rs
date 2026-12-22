// Copyright 2015 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
//
// Rust-only file: runs the tests of x25519_test.rs on the 32-bit field arithmetic. BoringSSL gets this
// coverage by building for a 32-bit target. Nothing in curve25519_32.rs depends on the pointer width, so
// here curve25519{,_fe,_ge}.rs are compiled a second time with `super::fiat` set to the 32-bit version,
// which lets a 64-bit host test the exact code that 32-bit targets run.

use super::curve25519_32 as fiat;
use super::curve25519_tables;
use super::x25519_test::*;

#[path = "curve25519.rs"]
mod curve25519;
#[path = "curve25519_fe.rs"]
mod curve25519_fe;
#[path = "curve25519_ge.rs"]
mod curve25519_ge;

const LIMB32: Impl = Impl {
    key_pair: curve25519::key_pair,
    x25519: curve25519::x25519,
    public_from_private: curve25519::public_from_private,
};

#[test]
fn test_limb32_test_vector() {
    // Make sure that this really is the 32-bit version.
    assert_eq!(curve25519_fe::fe_0().v, [0u32; 10]);
    check_test_vector(LIMB32);
}

#[test]
fn test_limb32_small_order() {
    check_small_order(LIMB32);
}

#[test]
fn test_limb32_iterated() {
    check_iterated(LIMB32, 1, ITERATED_1);
    check_iterated(LIMB32, 1000, ITERATED_1000);
}

#[test]
fn test_limb32_base_table_against_ladder() {
    check_base_table_against_ladder(LIMB32);
}

#[test]
fn test_limb32_public_from_private_against_ring() {
    check_public_from_private_against_ring(LIMB32);
}

#[test]
fn test_limb32_key_agreement_against_ring() {
    check_key_agreement_against_ring(LIMB32);
}

#[test]
fn test_limb32_arbitrary_peers_against_ring() {
    check_arbitrary_peers_against_ring(LIMB32);
}
