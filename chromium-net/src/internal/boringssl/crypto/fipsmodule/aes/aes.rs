// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/aes/aes.cc.inc and crypto/aes/aes.cc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/aes here.
//
// The C code dispatches between hardware, vector-permute and portable implementations. Only the
// portable one (`aes_nohw_*`) exists here.

use super::*;

/// aes_encrypt encrypts a single block from `input` to `out` with `key`, which must have been
/// configured with `aes_set_encrypt_key`. To encrypt in place, pass a copy of the block as
/// `input`.
pub fn aes_encrypt(input: &[u8; 16], out: &mut [u8; 16], key: &AesKey) {
    aes_nohw_encrypt(input, out, key);
}

/// aes_decrypt decrypts a single block from `input` to `out` with `key`, which must have been
/// configured with `aes_set_decrypt_key`. To decrypt in place, pass a copy of the block as
/// `input`.
pub fn aes_decrypt(input: &[u8; 16], out: &mut [u8; 16], key: &AesKey) {
    aes_nohw_decrypt(input, out, key);
}

/// aes_set_encrypt_key configures `aeskey` to encrypt with `key`, which must be 16, 24, or 32
/// bytes.
///
/// Unlike the C function, which breaks the usual return value convention (zero on success and a
/// negative number on error), this returns **true on success** and false if `key.len()` is not a
/// valid AES key size, in which case `aeskey` is unchanged. The C `bits` parameter is
/// `8 * key.len()`.
#[must_use]
pub fn aes_set_encrypt_key(key: &[u8], aeskey: &mut AesKey) -> bool {
    aes_nohw_set_encrypt_key(key, aeskey)
}

/// aes_set_decrypt_key configures `aeskey` to decrypt with `key`, which must be 16, 24, or 32
/// bytes. The return value follows `aes_set_encrypt_key`: true on success.
#[must_use]
pub fn aes_set_decrypt_key(key: &[u8], aeskey: &mut AesKey) -> bool {
    aes_nohw_set_decrypt_key(key, aeskey)
}
