// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/rsa/rsa_crypt.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// The plaintext and the padding bytes are secret. Only the key, the lengths and
// the ciphertext are public.

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::internal::{constant_time_declassify_int, openssl_cleanse, rand_bytes};

const PKCS1_PADDING_SIZE: usize = 11;

fn rand_nonzero(out: &mut [u8]) {
    rand_bytes(out);

    for i in 0..out.len() {
        // Zero values are replaced, and the distribution of zero and non-zero bytes
        // is public, so leaking this is safe.
        while constant_time_declassify_int((out[i] == 0) as i32) != 0 {
            rand_bytes(&mut out[i..i + 1]);
        }
    }
}

pub(super) fn padding_add_pkcs1_type2(to: &mut [u8], from: &[u8]) -> bool {
    // See RFC 8017, section 7.2.1.
    if to.len() < PKCS1_PADDING_SIZE {
        return false;
    }
    if from.len() > to.len() - PKCS1_PADDING_SIZE {
        return false;
    }
    to[0] = 0;
    to[1] = 2;
    let padding_len = to.len() - 3 - from.len();
    rand_nonzero(&mut to[2..2 + padding_len]);
    to[2 + padding_len] = 0;
    let to_len = to.len();
    to[to_len - from.len()..].copy_from_slice(from);
    true
}

/// EncryptPKCS1 is the RSA_PKCS1_PADDING branch used by TLS 1.2 RSA key exchange.
/// It writes `key.size()` bytes to the front of `out`.
pub fn encrypt_pkcs1(key: &PublicKey, out_len: &mut usize, out: &mut [u8], input: &[u8]) -> bool {
    let (Some(n), Some(_)) = (&key.n, &key.e) else { return false };
    if !check_public_key(key) {
        return false;
    }
    let rsa_size = key.size();
    if out.len() < rsa_size {
        return false;
    }
    let mut buf = vec![0u8; rsa_size];
    if !padding_add_pkcs1_type2(&mut buf, input) {
        return false;
    }
    let mut f = BigNum::new();
    let ok = bn_bin2bn(&buf, &mut f);
    openssl_cleanse(&mut buf); // C: OPENSSL_free
    if !ok {
        return false;
    }
    // Usually the padding functions would catch this.
    if bn_ucmp(&f, n) >= 0 {
        return false;
    }
    let Some(result) = public_exp(key, &f) else {
        return false;
    };
    if !to_bin_padded(&mut out[..rsa_size], &result) {
        return false;
    }
    *out_len = rsa_size;
    true
}
