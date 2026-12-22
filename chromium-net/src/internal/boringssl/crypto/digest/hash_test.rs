// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
//
// Rust-only file: these cover the `Hash` trait, which naiveproxy-go gets from Go's standard library.

use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha;
use crate::internal::boringssl::crypto::internal::rand_bytes;

type OneShot = fn(&[u8]) -> Vec<u8>;

const ALL: [(HashFunc, OneShot, usize, usize); 6] = [
    (new_sha1, |d| sha::sha1(d).to_vec(), 20, 64),
    (new_sha224, |d| sha::sha224(d).to_vec(), 28, 64),
    (new_sha256, |d| sha::sha256(d).to_vec(), 32, 64),
    (new_sha384, |d| sha::sha384(d).to_vec(), 48, 128),
    (new_sha512, |d| sha::sha512(d).to_vec(), 64, 128),
    (new_sha512_256, |d| sha::sha512_256(d).to_vec(), 32, 128),
];

#[test]
fn test_hash_trait() {
    let mut data = [0u8; 300];
    rand_bytes(&mut data);
    for (new, one_shot, size, block_size) in ALL {
        let mut h = new();
        assert_eq!((h.size(), h.block_size()), (size, block_size));
        assert_eq!(h.sum(Vec::new()), one_shot(b""));

        // sum does not change the state, and appends.
        h.write(&data[..200]);
        assert_eq!(h.sum(b"prefix".to_vec()), [b"prefix".to_vec(), one_shot(&data[..200])].concat());
        let mut out = [0xaa; MAX_MD_SIZE + 1];
        h.sum_into(&mut out);
        assert_eq!(out[..size], one_shot(&data[..200]));
        assert!(out[size..].iter().all(|&b| b == 0xaa));

        // Clones are independent.
        let mut copy = h.clone();
        h.write(&data[200..]);
        assert_eq!(h.sum(Vec::new()), one_shot(&data));
        assert_eq!(copy.sum(Vec::new()), one_shot(&data[..200]));
        copy.write(b"x");
        assert_eq!(h.sum(Vec::new()), one_shot(&data));

        h.reset();
        h.write(b"abc");
        assert_eq!(h.sum(Vec::new()), one_shot(b"abc"));
    }
}
