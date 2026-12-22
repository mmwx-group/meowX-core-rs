// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/mldsa/mldsa.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Verifies ML-DSA signatures on the certificate path. Everything here is public
// data.

use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::fipsmodule::keccak::{self, Config};

pub(super) const DEGREE: usize = 256;

pub(super) type Scalar = [u32; DEGREE];

/// PublicKey holds an ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key.
#[derive(Clone)]
pub struct PublicKey {
    pub(super) rho: [u8; 32],
    pub(super) t1: Vec<Scalar>,
    // Pre-cached value(s).
    pub(super) public_key_hash: [u8; 64],
}

impl PublicKey {
    /// Returns an empty key, like Go's `new(mldsa.PublicKey)`, to be filled in by
    /// `parse_public_key`. `verify` rejects everything until then.
    pub fn new() -> PublicKey {
        PublicKey { rho: [0; 32], t1: Vec::new(), public_key_hash: [0; 64] }
    }
}

// FIPS 204, Algorithm 16 (`SimpleBitPack`). Specialized to bitlen(b) = 10.
fn scalar_encode10(out: &mut [u8], s: &Scalar) {
    // Every four elements lands on a byte boundary.
    for i in 0..DEGREE / 4 {
        let (a, b, c, d) = (s[4 * i], s[4 * i + 1], s[4 * i + 2], s[4 * i + 3]);
        debug_assert!(a < 1024);
        debug_assert!(b < 1024);
        debug_assert!(c < 1024);
        debug_assert!(d < 1024);
        out[5 * i] = a as u8;
        out[5 * i + 1] = (a >> 8 | b << 2) as u8;
        out[5 * i + 2] = (b >> 6 | c << 4) as u8;
        out[5 * i + 3] = (c >> 4 | d << 6) as u8;
        out[5 * i + 4] = (d >> 2) as u8;
    }
}

// FIPS 204, Algorithm 18 (`SimpleBitUnpack`). Specialized for bitlen(b) == 10.
fn scalar_decode10(out: &mut Scalar, r#in: &[u8]) {
    for i in 0..DEGREE / 4 {
        let v = u32::from_le_bytes(r#in[5 * i..5 * i + 4].try_into().unwrap());
        out[4 * i] = v & 0x3ff;
        out[4 * i + 1] = (v >> 10) & 0x3ff;
        out[4 * i + 2] = (v >> 20) & 0x3ff;
        out[4 * i + 3] = v >> 30 | (r#in[5 * i + 4] as u32) << 2;
    }
}

fn vector_encode10(out: &mut [u8], v: &[Scalar]) {
    for i in 0..v.len() {
        scalar_encode10(&mut out[i * 10 * DEGREE / 8..], &v[i]);
    }
}

fn vector_decode10(out: &mut [Scalar], r#in: &[u8]) {
    for i in 0..out.len() {
        scalar_decode10(&mut out[i], &r#in[i * 10 * DEGREE / 8..]);
    }
}

// FIPS 204, Algorithm 22 (`pkEncode`).
/// marshal_public_key appends the encoded public key to `out`.
pub fn marshal_public_key(out: &mut CBB, r#pub: &PublicKey) -> bool {
    if !out.add_bytes(&r#pub.rho) {
        return false;
    }
    let Some(mut buf) = out.add_space(320 * r#pub.t1.len()) else {
        return false;
    };
    vector_encode10(&mut buf, &r#pub.t1);
    true
}

// FIPS 204, Algorithm 23 (`pkDecode`).
/// parse_public_key parses all of `in`. `k` is 4, 6 or 8 for ML-DSA-44,
/// ML-DSA-65 or ML-DSA-87.
pub fn parse_public_key(r#pub: &mut PublicKey, r#in: &mut CBS, k: usize) -> bool {
    if k != 4 && k != 6 && k != 8 {
        return false;
    }
    let orig = *r#in;
    if !r#in.copy_bytes(&mut r#pub.rho) {
        return false;
    }
    let mut encoded = CBS::default();
    if !r#in.get_bytes(&mut encoded, 320 * k) || r#in.len() != 0 {
        return false;
    }
    r#pub.t1 = vec![[0; DEGREE]; k];
    vector_decode10(&mut r#pub.t1, encoded.data());
    // Compute pre-cached values.
    keccak::keccak(&mut r#pub.public_key_hash, orig.data(), Config::SHAKE256);
    true
}
