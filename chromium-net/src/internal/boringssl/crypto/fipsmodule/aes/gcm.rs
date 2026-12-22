// Copyright 2010-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/aes/gcm.cc.inc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/cipher here.
//
// Only the portable implementation is translated; the assembly and `HW_GCM` branches are not.
// See mode_wrappers.rs for why the bulk functions come in two forms.

use super::*;

// SIZE_T_WITHOUT_LOWER_4_BITS is a mask that can be used to zero the lower four
// bits of a `usize`.
const SIZE_T_WITHOUT_LOWER_4_BITS: usize = -16isize as usize;

// GHASH_CHUNK is "stride parameter" missioned to mitigate cache
// trashing effect. In other words idea is to hash data while it's
// still in L1 cache after encryption pass...
const GHASH_CHUNK: usize = 3 * 1024;

/// crypto_ghash_init writes a precomputed table of powers of `gcm_key` to `out_table`.
pub(super) fn crypto_ghash_init(out_table: &mut [U128; 16], gcm_key: &[u8; 16]) {
    // H is passed to `gcm_init_*` as a pair of byte-swapped, 64-bit values.
    let h = [crypto_load_u64_be(gcm_key), crypto_load_u64_be(&gcm_key[8..])];

    gcm_init_nohw(out_table, &h);
}

/// crypto_gcm128_init_aes_key initialises `gcm_key` with AES key `key`, which must be 16, 24 or
/// 32 bytes. It returns true on success and false, leaving `gcm_key` zeroed and unusable, if the
/// length is invalid. (The C function returns nothing and assumes the length was previously
/// validated.)
#[must_use]
pub fn crypto_gcm128_init_aes_key(gcm_key: &mut Gcm128Key, key: &[u8]) -> bool {
    *gcm_key = Gcm128Key::default();
    if !aes_nohw_set_encrypt_key(key, &mut gcm_key.aes) {
        return false;
    }

    let mut ghash_key = [0u8; 16];
    aes_nohw_encrypt(&[0; 16], &mut ghash_key, &gcm_key.aes);

    crypto_ghash_init(&mut gcm_key.htable, &ghash_key);
    true
}

/// crypto_gcm128_init_ctx initializes `ctx` to encrypt with `key` and `iv`.
pub fn crypto_gcm128_init_ctx(key: &Gcm128Key, ctx: &mut Gcm128Context, mut iv: &[u8]) {
    ctx.yi = [0; 16];
    ctx.xi = [0; 16];
    ctx.len.aad = 0;
    ctx.len.msg = 0;
    ctx.ares = 0;
    ctx.mres = 0;

    let mut ctr: u32;
    if iv.len() == 12 {
        ctx.yi[..12].copy_from_slice(iv);
        ctx.yi[15] = 1;
        ctr = 1;
    } else {
        let len0 = iv.len() as u64;

        while iv.len() >= 16 {
            crypto_xor16(&mut ctx.yi, block16(iv, 0));
            gcm_gmult_nohw(&mut ctx.yi, &key.htable);
            iv = &iv[16..];
        }
        if !iv.is_empty() {
            for i in 0..iv.len() {
                ctx.yi[i] ^= iv[i];
            }
            gcm_gmult_nohw(&mut ctx.yi, &key.htable);
        }

        let mut len_block = [0u8; 16];
        crypto_store_u64_be(&mut len_block[8..], len0 << 3);
        crypto_xor16(&mut ctx.yi, &len_block);

        gcm_gmult_nohw(&mut ctx.yi, &key.htable);
        ctr = crypto_load_u32_be(&ctx.yi[12..]);
    }

    aes_nohw_encrypt(&ctx.yi, &mut ctx.ek0, &key.aes);
    ctr = ctr.wrapping_add(1);
    crypto_store_u32_be(&mut ctx.yi[12..], ctr);
}

/// crypto_gcm128_aad adds to the authenticated data for an instance of GCM. This must be called
/// before and data is encrypted. `key` must be the same value that was passed to
/// `crypto_gcm128_init_ctx`. It returns true on success and false otherwise.
#[must_use]
pub fn crypto_gcm128_aad(key: &Gcm128Key, ctx: &mut Gcm128Context, mut aad: &[u8]) -> bool {
    if ctx.len.msg != 0 {
        // The caller must have finished the AAD before providing other input.
        return false;
    }

    let aad_len = aad.len() as u64;
    let alen = ctx.len.aad.wrapping_add(aad_len);
    if alen > (1u64 << 61) || (core::mem::size_of::<usize>() == 8 && alen < aad_len) {
        return false;
    }
    ctx.len.aad = alen;

    let mut n = ctx.ares as usize;
    if n != 0 {
        while n != 0 && !aad.is_empty() {
            ctx.xi[n] ^= aad[0];
            aad = &aad[1..];
            n = (n + 1) % 16;
        }
        if n == 0 {
            gcm_gmult_nohw(&mut ctx.xi, &key.htable);
        } else {
            ctx.ares = n as u32;
            return true;
        }
    }

    // Process a whole number of blocks.
    let len_blocks = aad.len() & SIZE_T_WITHOUT_LOWER_4_BITS;
    if len_blocks != 0 {
        gcm_ghash_nohw(&mut ctx.xi, &key.htable, &aad[..len_blocks]);
        aad = &aad[len_blocks..];
    }

    // Process the remainder.
    if !aad.is_empty() {
        n = aad.len();
        for i in 0..aad.len() {
            ctx.xi[i] ^= aad[i];
        }
    }

    ctx.ares = n as u32;
    true
}

/// crypto_gcm128_encrypt encrypts `input` to `out`, which must have the same length. `key` must
/// be the same value that was passed to `crypto_gcm128_init_ctx`. It returns true on success and
/// false otherwise, in which case `out` is zeroed. It may be called repeatedly to encrypt a
/// message in pieces of any size.
#[must_use]
pub fn crypto_gcm128_encrypt(key: &Gcm128Key, ctx: &mut Gcm128Context, input: &[u8], out: &mut [u8]) -> bool {
    out.copy_from_slice(input);
    if !crypto_gcm128_encrypt_in_place(key, ctx, out) {
        // The C code fails before writing to `out`. Don't leave the plaintext there.
        out.fill(0);
        return false;
    }
    true
}

/// crypto_gcm128_encrypt_in_place is `crypto_gcm128_encrypt` with a single buffer. On failure
/// `inout` is unchanged.
#[must_use]
pub fn crypto_gcm128_encrypt_in_place(
    key: &Gcm128Key,
    ctx: &mut Gcm128Context,
    mut inout: &mut [u8],
) -> bool {
    let len = inout.len() as u64;
    let mlen = ctx.len.msg.wrapping_add(len);
    if mlen > ((1u64 << 36) - 32) || (core::mem::size_of::<usize>() == 8 && mlen < len) {
        return false;
    }
    ctx.len.msg = mlen;

    if ctx.ares != 0 {
        // First call to encrypt finalizes GHASH(AAD)
        gcm_gmult_nohw(&mut ctx.xi, &key.htable);
        ctx.ares = 0;
    }

    let mut n = ctx.mres as usize;
    if n != 0 {
        while n != 0 && !inout.is_empty() {
            inout[0] ^= ctx.eki[n];
            ctx.xi[n] ^= inout[0];
            inout = &mut inout[1..];
            n = (n + 1) % 16;
        }
        if n == 0 {
            gcm_gmult_nohw(&mut ctx.xi, &key.htable);
        } else {
            ctx.mres = n as u32;
            return true;
        }
    }

    let mut ctr = crypto_load_u32_be(&ctx.yi[12..]);
    while inout.len() >= GHASH_CHUNK {
        aes_nohw_ctr32_encrypt_blocks(inout, GHASH_CHUNK / 16, &key.aes, &ctx.yi);
        ctr = ctr.wrapping_add((GHASH_CHUNK / 16) as u32);
        crypto_store_u32_be(&mut ctx.yi[12..], ctr);
        gcm_ghash_nohw(&mut ctx.xi, &key.htable, &inout[..GHASH_CHUNK]);
        inout = &mut inout[GHASH_CHUNK..];
    }

    let len_blocks = inout.len() & SIZE_T_WITHOUT_LOWER_4_BITS;
    if len_blocks != 0 {
        let j = len_blocks / 16;
        aes_nohw_ctr32_encrypt_blocks(inout, j, &key.aes, &ctx.yi);
        ctr = ctr.wrapping_add(j as u32);
        crypto_store_u32_be(&mut ctx.yi[12..], ctr);
        gcm_ghash_nohw(&mut ctx.xi, &key.htable, &inout[..len_blocks]);
        inout = &mut inout[len_blocks..];
    }

    if !inout.is_empty() {
        aes_nohw_encrypt(&ctx.yi, &mut ctx.eki, &key.aes);
        ctr = ctr.wrapping_add(1);
        crypto_store_u32_be(&mut ctx.yi[12..], ctr);
        while n < inout.len() {
            inout[n] ^= ctx.eki[n];
            ctx.xi[n] ^= inout[n];
            n += 1;
        }
    }

    ctx.mres = n as u32;
    true
}

/// crypto_gcm128_decrypt decrypts `input` to `out`, which must have the same length. `key` must
/// be the same value that was passed to `crypto_gcm128_init_ctx`. It returns true on success and
/// false otherwise, in which case `out` is zeroed.
///
/// The output is unauthenticated until `crypto_gcm128_finish` has returned true.
#[must_use]
pub fn crypto_gcm128_decrypt(key: &Gcm128Key, ctx: &mut Gcm128Context, input: &[u8], out: &mut [u8]) -> bool {
    out.copy_from_slice(input);
    if !crypto_gcm128_decrypt_in_place(key, ctx, out) {
        out.fill(0);
        return false;
    }
    true
}

/// crypto_gcm128_decrypt_in_place is `crypto_gcm128_decrypt` with a single buffer. On failure
/// `inout` is unchanged.
#[must_use]
pub fn crypto_gcm128_decrypt_in_place(
    key: &Gcm128Key,
    ctx: &mut Gcm128Context,
    mut inout: &mut [u8],
) -> bool {
    let len = inout.len() as u64;
    let mlen = ctx.len.msg.wrapping_add(len);
    if mlen > ((1u64 << 36) - 32) || (core::mem::size_of::<usize>() == 8 && mlen < len) {
        return false;
    }
    ctx.len.msg = mlen;

    if ctx.ares != 0 {
        // First call to decrypt finalizes GHASH(AAD)
        gcm_gmult_nohw(&mut ctx.xi, &key.htable);
        ctx.ares = 0;
    }

    let mut n = ctx.mres as usize;
    if n != 0 {
        while n != 0 && !inout.is_empty() {
            let c = inout[0];
            inout[0] = c ^ ctx.eki[n];
            ctx.xi[n] ^= c;
            inout = &mut inout[1..];
            n = (n + 1) % 16;
        }
        if n == 0 {
            gcm_gmult_nohw(&mut ctx.xi, &key.htable);
        } else {
            ctx.mres = n as u32;
            return true;
        }
    }

    let mut ctr = crypto_load_u32_be(&ctx.yi[12..]);
    while inout.len() >= GHASH_CHUNK {
        gcm_ghash_nohw(&mut ctx.xi, &key.htable, &inout[..GHASH_CHUNK]);
        aes_nohw_ctr32_encrypt_blocks(inout, GHASH_CHUNK / 16, &key.aes, &ctx.yi);
        ctr = ctr.wrapping_add((GHASH_CHUNK / 16) as u32);
        crypto_store_u32_be(&mut ctx.yi[12..], ctr);
        inout = &mut inout[GHASH_CHUNK..];
    }

    let len_blocks = inout.len() & SIZE_T_WITHOUT_LOWER_4_BITS;
    if len_blocks != 0 {
        let j = len_blocks / 16;
        gcm_ghash_nohw(&mut ctx.xi, &key.htable, &inout[..len_blocks]);
        aes_nohw_ctr32_encrypt_blocks(inout, j, &key.aes, &ctx.yi);
        ctr = ctr.wrapping_add(j as u32);
        crypto_store_u32_be(&mut ctx.yi[12..], ctr);
        inout = &mut inout[len_blocks..];
    }

    if !inout.is_empty() {
        aes_nohw_encrypt(&ctx.yi, &mut ctx.eki, &key.aes);
        ctr = ctr.wrapping_add(1);
        crypto_store_u32_be(&mut ctx.yi[12..], ctr);
        while n < inout.len() {
            let c = inout[n];
            ctx.xi[n] ^= c;
            inout[n] = c ^ ctx.eki[n];
            n += 1;
        }
    }

    ctx.mres = n as u32;
    true
}

/// crypto_gcm128_finish calculates the authenticator and compares it against `tag` in constant
/// time. `key` must be the same value that was passed to `crypto_gcm128_init_ctx`. It returns
/// true if they match and false otherwise.
///
/// A tag shorter than 16 bytes is compared against the truncated authenticator, as in C, so the
/// caller must check the length first. An empty `tag` plays the role of the C null pointer and
/// always returns false.
#[must_use]
pub fn crypto_gcm128_finish(key: &Gcm128Key, ctx: &mut Gcm128Context, tag: &[u8]) -> bool {
    if ctx.mres != 0 || ctx.ares != 0 {
        gcm_gmult_nohw(&mut ctx.xi, &key.htable);
    }

    let mut len_block = [0u8; 16];
    crypto_store_u64_be(&mut len_block, ctx.len.aad << 3);
    crypto_store_u64_be(&mut len_block[8..], ctx.len.msg << 3);
    crypto_xor16(&mut ctx.xi, &len_block);
    gcm_gmult_nohw(&mut ctx.xi, &key.htable);
    crypto_xor16(&mut ctx.xi, &ctx.ek0);

    if !tag.is_empty() && tag.len() <= ctx.xi.len() {
        crypto_memcmp(&ctx.xi[..tag.len()], tag) == 0
    } else {
        false
    }
}

/// crypto_gcm128_tag calculates the authenticator and copies it into `tag`. The minimum of
/// `tag.len()` and 16 bytes are copied into `tag`. `key` must be the same value that was passed
/// to `crypto_gcm128_init_ctx`.
pub fn crypto_gcm128_tag(key: &Gcm128Key, ctx: &mut Gcm128Context, tag: &mut [u8]) {
    let _ = crypto_gcm128_finish(key, ctx, &[]);
    let len = if tag.len() <= ctx.xi.len() { tag.len() } else { ctx.xi.len() };
    tag[..len].copy_from_slice(&ctx.xi[..len]);
}
