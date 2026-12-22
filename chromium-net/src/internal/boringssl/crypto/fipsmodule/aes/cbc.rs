// Copyright 2008-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/aes/cbc.cc.inc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/cipher here.

use super::*;

/// crypto_cbc128_encrypt encrypts the first `len` bytes of `inout` in place using the given IV
/// and block cipher in CBC mode. The input need not be a multiple of 128 bits long, but the
/// output will round up to the nearest 128 bit multiple, zero padding the input if needed, so
/// `inout` must have room for that. The IV will be updated on return.
///
/// `aes_cbc_encrypt` does not come through here: as in the C code, the portable implementation
/// uses `aes_nohw_cbc_encrypt`, which expands the round keys once per call instead of per block.
pub(super) fn crypto_cbc128_encrypt(
    mut inout: &mut [u8],
    mut len: usize,
    key: &AesKey,
    ivec: &mut [u8; 16],
    block: Block128F,
) {
    if len == 0 {
        return;
    }

    let mut n;
    let mut iv = *ivec;
    while len >= 16 {
        let out = block16_mut(inout, 0);
        crypto_xor16(out, &iv);
        let tmp = *out;
        block(&tmp, out, key);
        iv = *out;
        len -= 16;
        inout = &mut inout[16..];
    }

    while len != 0 {
        let out = block16_mut(inout, 0);
        n = 0;
        while n < 16 && n < len {
            out[n] ^= iv[n];
            n += 1;
        }
        while n < 16 {
            out[n] = iv[n];
            n += 1;
        }
        let tmp = *out;
        block(&tmp, out, key);
        iv = *out;
        if len <= 16 {
            break;
        }
        len -= 16;
        inout = &mut inout[16..];
    }

    *ivec = iv;
}

/// crypto_cbc128_decrypt decrypts the first `len` bytes of `inout` in place using the given IV
/// and block cipher in CBC mode. If `len` is not a multiple of 128 bits then only that many bytes
/// will be written, but a multiple of 128 bits is always read from `inout`. The IV will be
/// updated on return.
pub(super) fn crypto_cbc128_decrypt(
    mut inout: &mut [u8],
    mut len: usize,
    key: &AesKey,
    ivec: &mut [u8; 16],
    block: Block128F,
) {
    if len == 0 {
        return;
    }

    let mut n;
    let mut tmp = [0u8; 16];
    // The C code has a second version of this loop that skips the temporary block, for when `in`
    // and `out` are far enough apart. They are always the same buffer here.
    while len >= 16 {
        let out = block16_mut(inout, 0);
        block(out, &mut tmp, key);
        for n in (0..16).step_by(core::mem::size_of::<CryptoWord>()) {
            let c = crypto_load_word_le(&out[n..]);
            crypto_store_word_le(
                &mut out[n..],
                crypto_load_word_le(&tmp[n..]) ^ crypto_load_word_le(&ivec[n..]),
            );
            crypto_store_word_le(&mut ivec[n..], c);
        }
        len -= 16;
        inout = &mut inout[16..];
    }

    while len != 0 {
        let out = block16_mut(inout, 0);
        block(out, &mut tmp, key);
        n = 0;
        while n < 16 && n < len {
            let c = out[n];
            out[n] = tmp[n] ^ ivec[n];
            ivec[n] = c;
            n += 1;
        }
        if len <= 16 {
            while n < 16 {
                ivec[n] = out[n];
                n += 1;
            }
            break;
        }
        len -= 16;
        inout = &mut inout[16..];
    }
}
