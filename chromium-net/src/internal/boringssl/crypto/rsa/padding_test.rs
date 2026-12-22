// Copyright 2005-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of the tests for crypto/fipsmodule/rsa/padding.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use sha2::{Digest, Sha256};

use super::*;
use crate::internal::boringssl::crypto::digest::NID;

#[test]
fn test_mgf1_partial_digest() {
    let seed = b"mask generation";
    let mut mask = Vec::new();
    for counter in 0..3u8 {
        let mut input = seed.to_vec();
        input.extend_from_slice(&[0, 0, 0, counter]);
        mask.extend_from_slice(&Sha256::digest(&input));
    }
    for n in [0, 1, 31, 32, 33, 63, 64, 65, 95, 96] {
        let mut buf = vec![0xffu8; n + 1];
        assert!(
            pkcs1_mgf1(&mut buf[..n], seed, NID::SHA256) && buf[..n] == mask[..n] && buf[n] == 0xff,
            "unexpected mask or write past output at length {n}"
        );
    }
}

#[test]
fn test_pkcs1_type1_padding() {
    let good = [0u8, 1, 255, 255, 255, 255, 255, 255, 255, 255, 0, 3, 2, 1];
    let mut out = [0u8; 3];
    let mut n = usize::MAX;
    assert!(
        padding_check_pkcs1_type1(&mut out, &mut n, &good) && n == out.len() && out == [3, 2, 1],
        "failed to remove a minimal valid type-1 header"
    );
    n = usize::MAX;
    assert!(
        !padding_check_pkcs1_type1(&mut out[..2], &mut n, &good) && n == usize::MAX,
        "accepted short output"
    );
    for i in 0..11 {
        let mut bad = good;
        bad[i] ^= 1;
        assert!(
            !padding_check_pkcs1_type1(&mut out, &mut n, &bad) && n == usize::MAX,
            "accepted invalid header at offset {i}"
        );
        assert!(
            !padding_check_pkcs1_type1(&mut out, &mut n, &good[..i]) && n == usize::MAX,
            "accepted header truncated at {i}"
        );
    }
}

#[test]
fn test_pkcs1_type2_padding() {
    let mut buf = [0u8; 13];
    let plain = [9u8, 17];
    assert!(
        !padding_add_pkcs1_type2(&mut buf[..10], &[]) && !padding_add_pkcs1_type2(&mut buf[..12], &plain),
        "accepted insufficient output space"
    );
    assert!(
        padding_add_pkcs1_type2(&mut buf, &plain)
            && buf[0] == 0
            && buf[1] == 2
            && !buf[2..10].contains(&0)
            && buf[10] == 0
            && buf[11..] == plain,
        "invalid type-2 header or payload"
    );
}
