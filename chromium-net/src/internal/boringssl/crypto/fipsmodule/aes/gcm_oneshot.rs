// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/cipher/e_aes.cc.inc (aead_aes_gcm_init_impl,
// aead_aes_gcm_sealv_impl, aead_aes_gcm_openv_detached_impl) at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/cipher here. These are thin one-shot wrappers
// for the callers of Go's `cipher.AEAD`: a single input buffer and a detached 16-byte tag.
//
// The C functions leave clearing the output on error to the generic EVP_AEAD layer
// (EVP_AEAD_CTX_seal_scatter, EVP_AEAD_CTX_open_gather). That is folded in here: when any of
// these functions returns false, the output buffers have been zeroed.

use super::*;

pub const EVP_AEAD_AES_GCM_TAG_LEN: usize = 16;

impl Gcm128Key {
    /// Returns the GCM key for the 16-, 24-, or 32-byte AES key `key`, or `None` if the length is
    /// not a valid AES key size.
    pub fn new(key: &[u8]) -> Option<Gcm128Key> {
        let mut gcm_key = Gcm128Key::default();
        if !crypto_gcm128_init_aes_key(&mut gcm_key, key) {
            return None;
        }
        Some(gcm_key)
    }
}

/// aes_gcm_seal encrypts `input` to `out`, which must have the same length, and writes the
/// authentication tag over it and `ad` to `tag`, which must be 16 bytes. `nonce` is normally 12
/// bytes, but any non-empty length works. It returns true on success and false if a length is
/// invalid.
#[must_use]
pub fn aes_gcm_seal(
    key: &Gcm128Key,
    nonce: &[u8],
    ad: &[u8],
    input: &[u8],
    out: &mut [u8],
    tag: &mut [u8],
) -> bool {
    if out.len() != input.len() {
        out.fill(0);
        tag.fill(0);
        return false;
    }
    out.copy_from_slice(input);
    aes_gcm_seal_in_place(key, nonce, ad, out, tag)
}

/// aes_gcm_seal_in_place is `aes_gcm_seal` with the plaintext in `inout`, which is replaced by
/// the ciphertext.
#[must_use]
pub fn aes_gcm_seal_in_place(
    key: &Gcm128Key,
    nonce: &[u8],
    ad: &[u8],
    inout: &mut [u8],
    tag: &mut [u8],
) -> bool {
    if !seal_impl(key, nonce, ad, inout, tag) {
        // In the event of an error, clear the output buffer so that a caller
        // that doesn't check the return value doesn't send raw data.
        inout.fill(0);
        tag.fill(0);
        return false;
    }
    true
}

fn seal_impl(key: &Gcm128Key, nonce: &[u8], ad: &[u8], inout: &mut [u8], tag: &mut [u8]) -> bool {
    if tag.len() != EVP_AEAD_AES_GCM_TAG_LEN {
        return false;
    }

    if nonce.is_empty() {
        return false;
    }

    let mut gcm = Gcm128Context::default();
    crypto_gcm128_init_ctx(key, &mut gcm, nonce);

    if !crypto_gcm128_aad(key, &mut gcm, ad) {
        return false;
    }

    if !crypto_gcm128_encrypt_in_place(key, &mut gcm, inout) {
        return false;
    }

    crypto_gcm128_tag(key, &mut gcm, tag);
    true
}

/// aes_gcm_open decrypts `input`, the ciphertext without its tag, to `out`, which must have the
/// same length. It returns true if `tag`, which must be 16 bytes, is the correct authentication
/// tag for the ciphertext and `ad`, and false otherwise. The tag is compared in constant time and
/// unauthenticated plaintext is never left in `out`.
#[must_use]
pub fn aes_gcm_open(
    key: &Gcm128Key,
    nonce: &[u8],
    ad: &[u8],
    input: &[u8],
    tag: &[u8],
    out: &mut [u8],
) -> bool {
    if out.len() != input.len() {
        out.fill(0);
        return false;
    }
    out.copy_from_slice(input);
    aes_gcm_open_in_place(key, nonce, ad, out, tag)
}

/// aes_gcm_open_in_place is `aes_gcm_open` with the ciphertext in `inout`, which is replaced by
/// the plaintext, or by zeros on failure.
#[must_use]
pub fn aes_gcm_open_in_place(
    key: &Gcm128Key,
    nonce: &[u8],
    ad: &[u8],
    inout: &mut [u8],
    tag: &[u8],
) -> bool {
    if !open_impl(key, nonce, ad, inout, tag) {
        // In the event of an error, clear the output buffer so that a caller
        // that doesn't check the return value doesn't try and process bad
        // data.
        inout.fill(0);
        return false;
    }
    true
}

fn open_impl(key: &Gcm128Key, nonce: &[u8], ad: &[u8], inout: &mut [u8], in_tag: &[u8]) -> bool {
    let mut tag = [0u8; EVP_AEAD_AES_GCM_TAG_LEN];

    if nonce.is_empty() {
        return false;
    }

    if in_tag.len() != EVP_AEAD_AES_GCM_TAG_LEN {
        return false;
    }

    let mut gcm = Gcm128Context::default();
    crypto_gcm128_init_ctx(key, &mut gcm, nonce);

    if !crypto_gcm128_aad(key, &mut gcm, ad) {
        return false;
    }

    if !crypto_gcm128_decrypt_in_place(key, &mut gcm, inout) {
        return false;
    }

    crypto_gcm128_tag(key, &mut gcm, &mut tag);
    if crypto_memcmp(&tag, in_tag) != 0 {
        return false;
    }

    true
}
