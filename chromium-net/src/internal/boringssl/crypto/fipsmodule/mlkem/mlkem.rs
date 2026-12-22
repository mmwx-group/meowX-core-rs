// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/mlkem/mlkem.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// ML-KEM-768 for the TLS hybrid key exchange. See
// https://csrc.nist.gov/pubs/fips/203/final

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBB;
use crate::internal::boringssl::crypto::internal::{
    cleanse_words, constant_time_eq_int_8, constant_time_select_8, crypto_memcmp, rand_bytes, CryptoWord,
};

#[derive(Clone)]
pub(super) struct PublicKey {
    pub(super) t: Vector,
    pub(super) rho: [u8; 32],
    pub(super) public_key_hash: [u8; 32],
    pub(super) m: Matrix,
}

impl PublicKey {
    pub(super) fn new() -> PublicKey {
        PublicKey {
            t: [[0; DEGREE]; RANK],
            rho: [0; 32],
            public_key_hash: [0; 32],
            m: [[[0; DEGREE]; RANK]; RANK],
        }
    }
}

/// PrivateKey768 holds an ML-KEM-768 private key. It is about 8 KiB, all inline.
#[derive(Clone)]
pub struct PrivateKey768 {
    pub(super) r#pub: PublicKey,
    pub(super) s: Vector,
    pub(super) fo_failure_secret: [u8; 32],
}

// The key share that owns this key is freed with OPENSSL_free, which clears it.
impl Drop for PrivateKey768 {
    fn drop(&mut self) {
        cleanse_words(self.s.as_flattened_mut());
        cleanse_words(&mut self.fo_failure_secret);
    }
}

impl PrivateKey768 {
    /// Returns a zeroed key, like Go's `var priv PrivateKey768`, to be filled in
    /// by `generate_key768`.
    pub fn new() -> PrivateKey768 {
        PrivateKey768 { r#pub: PublicKey::new(), s: [[0; DEGREE]; RANK], fo_failure_secret: [0; 32] }
    }
}

fn decrypt_cpa(out: &mut [u8], r#priv: &PrivateKey768, ciphertext: &[u8]) {
    let mut u: Vector = [[0; DEGREE]; RANK];
    vector_decode10(&mut u, ciphertext);
    vector_decompress(&mut u, DU);
    vector_ntt(&mut u);
    let mut v: Scalar = [0; DEGREE];
    scalar_decode4(&mut v, &ciphertext[COMPRESSED_VECTOR_SIZE..]);
    scalar_decompress(&mut v, DV);
    let mut mask: Scalar = [0; DEGREE];
    scalar_inner_product(&mut mask, &r#priv.s, &u);
    scalar_inverse_ntt(&mut mask);
    scalar_sub(&mut v, &mask);
    scalar_compress(&mut v, 1);
    scalar_encode1(out, &v);
}

pub(super) fn marshal_public_key(out: &mut CBB, r#pub: &PublicKey) -> bool {
    let Some(mut v) = out.add_space(ENCODED_VECTOR_SIZE) else {
        return false;
    };
    vector_encode12(&mut v, &r#pub.t);
    drop(v);
    out.add_bytes(&r#pub.rho)
}

pub(super) fn generate_key_external_seed(
    out: &mut [u8; PUBLIC_KEY_BYTES],
    r#priv: &mut PrivateKey768,
    seed: &[u8; SEED_BYTES],
) {
    let mut augmented_seed = [0u8; 33];
    augmented_seed[..32].copy_from_slice(&seed[..32]);
    augmented_seed[32] = RANK as u8;
    let mut hashed = [0u8; 64];
    hash_g(&mut hashed, &augmented_seed);
    // rho is public.
    let (rho, sigma) = hashed.split_at(32);
    r#priv.r#pub.rho.copy_from_slice(rho);
    matrix_expand(&mut r#priv.r#pub.m, &r#priv.r#pub.rho);
    let mut counter = 0u8;
    vector_generate_secret_eta2(&mut r#priv.s, &mut counter, sigma);
    vector_ntt(&mut r#priv.s);
    let mut e: Vector = [[0; DEGREE]; RANK];
    vector_generate_secret_eta2(&mut e, &mut counter, sigma);
    vector_ntt(&mut e);
    matrix_mult_transpose(&mut r#priv.r#pub.t, &r#priv.r#pub.m, &r#priv.s);
    // t is part of the public key and thus is public.
    vector_add(&mut r#priv.r#pub.t, &e);
    let mut cbb = CBB::default();
    cbb.init_fixed(vec![0; PUBLIC_KEY_BYTES]);
    let mut encoded = Vec::new();
    if !marshal_public_key(&mut cbb, &r#priv.r#pub)
        || !cbb.finish(&mut encoded)
        || encoded.len() != PUBLIC_KEY_BYTES
    {
        panic!("ML-KEM-768: incorrect public key size");
    }
    out.copy_from_slice(&encoded);
    hash_h(&mut r#priv.r#pub.public_key_hash, out);
    r#priv.fo_failure_secret.copy_from_slice(&seed[32..]);
}

// Encrypts a message with given randomness to
// the ciphertext in `out`. Without applying the Fujisaki-Okamoto transform this
// would not result in a CCA secure scheme, since lattice schemes are vulnerable
// to decryption failure oracles.
pub(super) fn encrypt_cpa(
    out: &mut [u8; CIPHERTEXT_BYTES],
    r#pub: &PublicKey,
    message: &[u8],
    randomness: &[u8],
) {
    let mut counter = 0u8;
    let mut secret: Vector = [[0; DEGREE]; RANK];
    vector_generate_secret_eta2(&mut secret, &mut counter, randomness);
    vector_ntt(&mut secret);
    let mut e: Vector = [[0; DEGREE]; RANK];
    vector_generate_secret_eta2(&mut e, &mut counter, randomness);
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(randomness);
    input[32] = counter;
    let mut scalar_error: Scalar = [0; DEGREE];
    scalar_centered_binomial_distribution_eta2_with_prf(&mut scalar_error, &input);
    let mut u: Vector = [[0; DEGREE]; RANK];
    matrix_mult(&mut u, &r#pub.m, &secret);
    vector_inverse_ntt(&mut u);
    vector_add(&mut u, &e);
    let mut v: Scalar = [0; DEGREE];
    scalar_inner_product(&mut v, &r#pub.t, &secret);
    scalar_inverse_ntt(&mut v);
    scalar_add(&mut v, &scalar_error);
    let mut expanded_message: Scalar = [0; DEGREE];
    scalar_decode1(&mut expanded_message, message);
    scalar_decompress(&mut expanded_message, 1);
    scalar_add(&mut v, &expanded_message);
    vector_compress(&mut u, DU);
    vector_encode10(out, &u);
    scalar_compress(&mut v, DV);
    scalar_encode4(&mut out[COMPRESSED_VECTOR_SIZE..], &v);
}

// See section 6.3
fn decap(out: &mut [u8; SHARED_SECRET_BYTES], ciphertext: &[u8], r#priv: &PrivateKey768) {
    let (mut decrypted, mut key_and_randomness) = ([0u8; 64], [0u8; 64]);
    decrypt_cpa(&mut decrypted[..32], r#priv, ciphertext);
    decrypted[32..].copy_from_slice(&r#priv.r#pub.public_key_hash);
    hash_g(&mut key_and_randomness, &decrypted);
    let mut expected = [0u8; CIPHERTEXT_BYTES];
    encrypt_cpa(&mut expected, &r#priv.r#pub, &decrypted[..32], &key_and_randomness[32..]);
    let mut failure_key = [0u8; 32];
    kdf(&mut failure_key, &r#priv.fo_failure_secret, ciphertext);
    let mask = constant_time_eq_int_8(crypto_memcmp(ciphertext, &expected), 0);
    for i in 0..SHARED_SECRET_BYTES {
        out[i] = constant_time_select_8(mask as CryptoWord, key_and_randomness[i], failure_key[i]);
    }
}

/// generate_key768 generates the client key share from a fresh 64-byte seed.
pub fn generate_key768(out: &mut [u8; PUBLIC_KEY_BYTES], r#priv: &mut PrivateKey768) {
    let mut seed = [0u8; SEED_BYTES];
    rand_bytes(&mut seed);
    generate_key_external_seed(out, r#priv, &seed);
}

/// decap768 rejects unexpected lengths. As in MLKEM768_decap, correctly sized
/// ciphertexts use implicit rejection and never expose the validity bit.
pub fn decap768(out: &mut [u8; SHARED_SECRET_BYTES], ciphertext: &[u8], r#priv: &PrivateKey768) -> bool {
    if ciphertext.len() != CIPHERTEXT_BYTES {
        rand_bytes(out);
        return false;
    }
    decap(out, ciphertext, r#priv);
    true
}
