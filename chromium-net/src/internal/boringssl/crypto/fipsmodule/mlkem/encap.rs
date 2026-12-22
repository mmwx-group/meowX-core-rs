// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/mlkem/mlkem.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file, compiled for tests only: the server's half of ML-KEM-768 (public key
// parsing and encapsulation) and the private key encoding of the known-answer tests.
// naiveproxy-go is a client and leaves them out.

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::internal::{constant_time_declassify_int, rand_bytes};

/// BCM_MLKEM_ENCAP_ENTROPY is the number of bytes of uniformly random entropy
/// necessary to encapsulate a secret.
pub const ENCAP_ENTROPY: usize = 32;

/// PublicKey768 holds a parsed ML-KEM-768 public key.
pub struct PublicKey768(PublicKey);

impl PublicKey768 {
    /// Returns a zeroed key, to be filled in by `parse_public_key768`.
    pub fn new() -> PublicKey768 {
        PublicKey768(PublicKey::new())
    }
}

// The inverse of `scalar_encode12`. Returns true iff the encoded scalar is
// valid, i.e. all components are < `PRIME`. Otherwise, returns false and the
// value of `out` is undefined.
fn scalar_decode_12(out: &mut Scalar, r#in: &[u8]) -> bool {
    let mut r#in = r#in;
    for i in (0..DEGREE).step_by(2) {
        let s0 = r#in[0] as u16 | ((r#in[1] & 0x0f) as u16) << 8;
        let s1 = (r#in[1] >> 4) as u16 | (r#in[2] as u16) << 4;
        // This is only used with secret input when parsing the test-only
        // semi-expanded format. Leaking information about invalid inputs is OK.
        if constant_time_declassify_int((s0 >= PRIME) as i32) != 0
            || constant_time_declassify_int((s1 >= PRIME) as i32) != 0
        {
            return false;
        }
        out[i] = s0;
        out[i + 1] = s1;
        r#in = &r#in[3..];
    }
    true
}

// Decodes 32*`RANK`*12 bytes from `in` into `out` It returns true on success or
// false if any parsed value is >= `PRIME`.
fn vector_decode_12(out: &mut Vector, r#in: &[u8]) -> bool {
    for i in 0..RANK {
        if !scalar_decode_12(&mut out[i], &r#in[i * 12 * DEGREE / 8..]) {
            return false;
        }
    }
    true
}

// parse_public_key_with_trailing_data parses `in` into `pub` but leaves
// trailing data in `in` for the caller.
fn parse_public_key_with_trailing_data(r#pub: &mut PublicKey, r#in: &mut CBS) -> bool {
    let orig_in = *r#in;
    let mut t_bytes = CBS::default();
    if !r#in.get_bytes(&mut t_bytes, ENCODED_VECTOR_SIZE)
        || !vector_decode_12(&mut r#pub.t, t_bytes.data())
        || !r#in.copy_bytes(&mut r#pub.rho)
    {
        return false;
    }
    matrix_expand(&mut r#pub.m, &r#pub.rho);
    let pub_key_len = orig_in.len() - r#in.len();
    assert_eq!(pub_key_len, PUBLIC_KEY_BYTES);
    hash_h(&mut r#pub.public_key_hash, &orig_in.data()[..pub_key_len]);
    true
}

fn parse_public_key(r#pub: &mut PublicKey, r#in: &mut CBS) -> bool {
    if !parse_public_key_with_trailing_data(r#pub, r#in) || r#in.len() != 0 {
        return false;
    }
    true
}

pub(super) fn parse_private_key(r#priv: &mut PrivateKey768, r#in: &mut CBS) -> bool {
    let (mut s_bytes, mut public_key_hash) = (CBS::default(), CBS::default());
    if !r#in.get_bytes(&mut s_bytes, ENCODED_VECTOR_SIZE)
        || !vector_decode_12(&mut r#priv.s, s_bytes.data())
        || !parse_public_key_with_trailing_data(&mut r#priv.r#pub, r#in)
        // We compute the public key hash ourselves, but check it matched.
        || !r#in.get_bytes(&mut public_key_hash, r#priv.r#pub.public_key_hash.len())
        || !public_key_hash.mem_equal(&r#priv.r#pub.public_key_hash)
        || !r#in.copy_bytes(&mut r#priv.fo_failure_secret)
        || r#in.len() != 0
    {
        return false;
    }
    true
}

pub(super) fn marshal_private_key(out: &mut CBB, r#priv: &PrivateKey768) -> bool {
    let Some(mut s_output) = out.add_space(ENCODED_VECTOR_SIZE) else {
        return false;
    };
    vector_encode12(&mut s_output, &r#priv.s);
    drop(s_output);
    if !marshal_public_key(out, &r#priv.r#pub)
        || !out.add_bytes(&r#priv.r#pub.public_key_hash)
        || !out.add_bytes(&r#priv.fo_failure_secret)
    {
        return false;
    }
    true
}

/// parse_public_key768 parses an encoded public key. It returns false if the
/// length is wrong or any coefficient is not reduced.
pub fn parse_public_key768(public_key: &mut PublicKey768, r#in: &mut CBS) -> bool {
    parse_public_key(&mut public_key.0, r#in)
}

/// encap768 encapsulates a fresh shared secret to `public_key`.
pub fn encap768(
    out_ciphertext: &mut [u8; CIPHERTEXT_BYTES],
    out_shared_secret: &mut [u8; SHARED_SECRET_BYTES],
    public_key: &PublicKey768,
) {
    let mut entropy = [0u8; ENCAP_ENTROPY];
    rand_bytes(&mut entropy);
    encap768_external_entropy(out_ciphertext, out_shared_secret, public_key, &entropy);
}

// See section 6.2.
/// encap768_external_entropy is `encap768` with the entropy supplied by the
/// caller.
pub fn encap768_external_entropy(
    out_ciphertext: &mut [u8; CIPHERTEXT_BYTES],
    out_shared_secret: &mut [u8; SHARED_SECRET_BYTES],
    public_key: &PublicKey768,
    entropy: &[u8; ENCAP_ENTROPY],
) {
    let r#pub = &public_key.0;
    let mut input = [0u8; 64];
    input[..ENCAP_ENTROPY].copy_from_slice(entropy);
    input[ENCAP_ENTROPY..].copy_from_slice(&r#pub.public_key_hash);
    let mut key_and_randomness = [0u8; 64];
    hash_g(&mut key_and_randomness, &input);
    encrypt_cpa(out_ciphertext, r#pub, entropy, &key_and_randomness[32..]);
    // The ciphertext is public.
    out_shared_secret.copy_from_slice(&key_and_randomness[..32]);
}
