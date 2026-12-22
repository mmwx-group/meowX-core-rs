// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/aes/mode_wrappers.cc.inc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/cipher here.
//
// The C functions may be called with `in` equal to `out`. A Rust caller cannot pass overlapping
// slices, so each bulk function comes in two forms: `foo_in_place`, which holds the translated
// body, and `foo`, which copies `input` to `out` and works there. `AES_ofb128_encrypt` and
// `AES_cfb128_encrypt` are not translated.

use super::*;

/// aes_ctr128_encrypt encrypts (or decrypts, it's the same in CTR mode) `input` to `out`, which
/// must have the same length. The `num` parameter must be set to zero on the first call and
/// `ivec` will be incremented.
pub fn aes_ctr128_encrypt(
    input: &[u8],
    out: &mut [u8],
    key: &AesKey,
    ivec: &mut [u8; AES_BLOCK_SIZE],
    ecount_buf: &mut [u8; AES_BLOCK_SIZE],
    num: &mut u32,
) {
    out.copy_from_slice(input);
    aes_ctr128_encrypt_in_place(out, key, ivec, ecount_buf, num);
}

/// aes_ctr128_encrypt_in_place is `aes_ctr128_encrypt` with a single buffer.
pub fn aes_ctr128_encrypt_in_place(
    inout: &mut [u8],
    key: &AesKey,
    ivec: &mut [u8; AES_BLOCK_SIZE],
    ecount_buf: &mut [u8; AES_BLOCK_SIZE],
    num: &mut u32,
) {
    crypto_ctr128_encrypt_ctr32(inout, key, ivec, ecount_buf, num, aes_nohw_ctr32_encrypt_blocks);
}

/// aes_ecb_encrypt encrypts (or decrypts, if `enc` == `AES_DECRYPT`) a single, 16 byte block from
/// `input` to `out`.
pub fn aes_ecb_encrypt(
    input: &[u8; AES_BLOCK_SIZE],
    out: &mut [u8; AES_BLOCK_SIZE],
    key: &AesKey,
    enc: bool,
) {
    if AES_ENCRYPT == enc {
        aes_encrypt(input, out, key);
    } else {
        aes_decrypt(input, out, key);
    }
}

/// aes_cbc_encrypt encrypts (or decrypts, if `enc` == `AES_DECRYPT`) `input` to `out`, which must
/// have the same length. The length must be a multiple of the block size. `ivec` is updated on
/// return, so consecutive calls continue the same CBC stream.
///
/// `key` must have been configured for the matching direction.
pub fn aes_cbc_encrypt(
    input: &[u8],
    out: &mut [u8],
    key: &AesKey,
    ivec: &mut [u8; AES_BLOCK_SIZE],
    enc: bool,
) {
    out.copy_from_slice(input);
    aes_cbc_encrypt_in_place(out, key, ivec, enc);
}

/// aes_cbc_encrypt_in_place is `aes_cbc_encrypt` with a single buffer.
pub fn aes_cbc_encrypt_in_place(
    inout: &mut [u8],
    key: &AesKey,
    ivec: &mut [u8; AES_BLOCK_SIZE],
    enc: bool,
) {
    // The C code only checks this in debug builds, but would leave the tail of `out` unwritten.
    // Here the tail would be left as a copy of the input.
    assert!(inout.len() % AES_BLOCK_SIZE == 0);
    aes_nohw_cbc_encrypt(inout, key, ivec, enc);
}
