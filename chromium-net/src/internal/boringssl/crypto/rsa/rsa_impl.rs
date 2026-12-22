// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/rsa/rsa_impl.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bn::*;

// Limits from include/openssl/rsa.h and crypto/fipsmodule/rsa/internal.h.
const MIN_MODULUS_BITS: u32 = 512;
const MAX_MODULUS_BITS: u32 = 16384;
const MAX_EXPONENT_BITS: u32 = 33;

pub(super) fn check_public_key(key: &PublicKey) -> bool {
    let Some(n) = &key.n else { return false };
    let n_bits = bn_num_bits(n);
    if n_bits > MAX_MODULUS_BITS {
        return false;
    }
    if n_bits < MIN_MODULUS_BITS {
        return false;
    }
    // RSA moduli must be positive and odd. In addition to being necessary for RSA
    // in general, we cannot setup Montgomery reduction with even moduli.
    if !bn_is_odd(n) || bn_is_negative(n) {
        return false;
    }
    if let Some(e) = &key.e {
        // Reject e = 1, negative e, and even e. e must be odd to be relatively
        // prime with phi(n).
        let e_bits = bn_num_bits(e);
        if e_bits < 2 || bn_is_negative(e) || !bn_is_odd(e) {
            return false;
        }
        // Mitigate DoS attacks by limiting the exponent size.
        if e_bits > MAX_EXPONENT_BITS {
            return false;
        }
    } else {
        return false;
    }
    true
}

/// RSA_check_key in fipsmodule/rsa/rsa.cc.inc returns here for public keys.
pub fn check_key(key: &PublicKey) -> bool {
    check_public_key(key)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Padding(pub i32);

pub const PKCS1_PADDING: Padding = Padding(1);
pub const NO_PADDING: Padding = Padding(3);
pub const PKCS1_OAEP_PADDING: Padding = Padding(4);
pub const PKCS1_PSS_PADDING: Padding = Padding(6);

/// Go's `new(big.Int).Exp(f, key.E, key.N)`, for `f` in [0, n). `f` may be
/// secret, the key is not.
pub(super) fn public_exp(key: &PublicKey, f: &BigNum) -> Option<BigNum> {
    let mont = bn_mont_ctx_new_for_modulus(key.n.as_ref()?)?;
    let mut result = BigNum::new();
    if !bn_mod_exp_mont(&mut result, f, key.e.as_ref()?, &mont.n, Some(&mont)) {
        return None;
    }
    Some(result)
}

pub(super) fn verify_raw_no_self_test(
    key: &PublicKey,
    out_len: &mut usize,
    out: &mut [u8],
    input: &[u8],
    padding: Padding,
) -> bool {
    let (Some(n), Some(_)) = (&key.n, &key.e) else { return false };
    if !check_public_key(key) {
        return false;
    }
    let rsa_size = key.size();
    if out.len() < rsa_size {
        return false;
    }
    if input.len() != rsa_size {
        return false;
    }
    let mut f = BigNum::new();
    if !bn_bin2bn(input, &mut f) {
        return false;
    }
    if bn_ucmp(&f, n) >= 0 {
        return false;
    }
    let Some(result) = public_exp(key, &f) else {
        return false;
    };
    // Go writes straight to `out` if there is no padding to remove, too.
    let mut buf = Vec::new();
    if padding == NO_PADDING {
        if !to_bin_padded(&mut out[..rsa_size], &result) {
            return false;
        }
    } else {
        buf.resize(rsa_size, 0);
        if !to_bin_padded(&mut buf, &result) {
            return false;
        }
    }
    match padding {
        PKCS1_PADDING => padding_check_pkcs1_type1(&mut out[..rsa_size], out_len, &buf),
        NO_PADDING => {
            *out_len = rsa_size;
            true
        }
        _ => false,
    }
}

pub fn verify_raw(
    key: &PublicKey,
    out_len: &mut usize,
    out: &mut [u8],
    input: &[u8],
    padding: Padding,
) -> bool {
    verify_raw_no_self_test(key, out_len, out, input, padding)
}
