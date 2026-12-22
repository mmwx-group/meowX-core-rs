// Copyright 2017 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/aes/internal.h (and the AES_KEY part of
// include/openssl/aes.h) at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/aes and crypto/cipher here.
//
// Only the types and helpers for the portable (`nohw`) implementation are here. The
// `hwaes` / `vpaes` / `bsaes` / assembly GCM declarations are not translated.

use super::CryptoWord;
use crate::internal::boringssl::crypto::internal::cleanse_words;

/// The values of the `enc` parameter (`int` constants one and zero in C).
pub const AES_ENCRYPT: bool = true;
pub const AES_DECRYPT: bool = false;

/// AES_MAXNR is the maximum number of AES rounds.
pub const AES_MAXNR: usize = 14;

pub const AES_BLOCK_SIZE: usize = 16;

/// AesKey is an expanded AES key (`AES_KEY` in C). The contents are secret.
#[derive(Clone)]
pub struct AesKey {
    pub(super) rd_key: [u32; 4 * (AES_MAXNR + 1)],
    pub(super) rounds: u32,
}

impl Default for AesKey {
    /// Returns a zeroed, unusable key, to be filled in by `aes_set_encrypt_key` or
    /// `aes_set_decrypt_key`.
    fn default() -> AesKey {
        AesKey { rd_key: [0; 4 * (AES_MAXNR + 1)], rounds: 0 }
    }
}

// OPENSSL_free clears what it frees.
impl Drop for AesKey {
    fn drop(&mut self) {
        cleanse_words(&mut self.rd_key);
    }
}

/// Block128F is the type of an AES block cipher implementation.
pub type Block128F = fn(input: &[u8; 16], out: &mut [u8; 16], key: &AesKey);

/// Ctr128F is the type of a function that performs CTR-mode encryption of the first `blocks`
/// blocks of `inout`, in place.
pub(super) type Ctr128F = fn(inout: &mut [u8], blocks: usize, key: &AesKey, ivec: &[u8; 16]);

// Pointer arithmetic and `memcpy` stand-ins.

/// block16 returns the 16-byte block of `input` starting at `offset`.
#[inline(always)]
pub(super) fn block16(input: &[u8], offset: usize) -> &[u8; 16] {
    input[offset..offset + 16].try_into().unwrap()
}

/// block16_mut returns the 16-byte block of `out` starting at `offset`.
#[inline(always)]
pub(super) fn block16_mut(out: &mut [u8], offset: usize) -> &mut [u8; 16] {
    (&mut out[offset..offset + 16]).try_into().unwrap()
}

// The following helpers come from crypto/internal.h.

#[inline(always)]
pub(super) fn crypto_load_u32_be(input: &[u8]) -> u32 {
    u32::from_be_bytes(input[..4].try_into().unwrap())
}

#[inline(always)]
pub(super) fn crypto_store_u32_be(out: &mut [u8], v: u32) {
    out[..4].copy_from_slice(&v.to_be_bytes());
}

#[inline(always)]
pub(super) fn crypto_load_u64_be(input: &[u8]) -> u64 {
    u64::from_be_bytes(input[..8].try_into().unwrap())
}

#[inline(always)]
pub(super) fn crypto_store_u64_be(out: &mut [u8], v: u64) {
    out[..8].copy_from_slice(&v.to_be_bytes());
}

const CRYPTO_WORD_SIZE: usize = core::mem::size_of::<CryptoWord>();

#[inline(always)]
pub(super) fn crypto_load_word_le(input: &[u8]) -> CryptoWord {
    CryptoWord::from_le_bytes(input[..CRYPTO_WORD_SIZE].try_into().unwrap())
}

#[inline(always)]
pub(super) fn crypto_store_word_le(out: &mut [u8], v: CryptoWord) {
    out[..CRYPTO_WORD_SIZE].copy_from_slice(&v.to_le_bytes());
}

// Modes

/// crypto_xor16 sets `out` to `out` XOR `b`. The C function takes both operands separately and
/// allows them to alias `out`; every call translated here has `out` as one of the operands.
#[inline(always)]
pub(super) fn crypto_xor16(out: &mut [u8; 16], b: &[u8; 16]) {
    const _: () = assert!(16 % CRYPTO_WORD_SIZE == 0, "block cannot be evenly divided into words");
    for i in (0..16).step_by(CRYPTO_WORD_SIZE) {
        let v = crypto_load_word_le(&out[i..]) ^ crypto_load_word_le(&b[i..]);
        crypto_store_word_le(&mut out[i..], v);
    }
}

// GCM.
//
// This API differs from the upstream API slightly. The `Gcm128Context` does
// not have a `key` pointer that points to the key as upstream's version does.
// Instead, every function takes a `key` parameter. This way `Gcm128Context`
// can be safely copied. Additionally, `gcm_key` is split into a separate
// struct.

/// U128 is BoringSSL's `u128` struct (not to be confused with Rust's `u128`).
#[derive(Clone, Copy, Default)]
pub(super) struct U128 {
    pub(super) hi: u64,
    pub(super) lo: u64,
}

/// Gcm128Key is an AES key together with the GHASH key derived from it (`GCM128_KEY` in C). The
/// contents are secret.
///
/// The C struct also holds function pointers (`gmult`, `ghash`, `ctr`, `block`) and an `impl`
/// enum that select an implementation at runtime. There is only one implementation here, so the
/// functions are called directly.
#[derive(Clone, Default)]
pub struct Gcm128Key {
    pub(super) htable: [U128; 16],
    pub(super) aes: AesKey,
}

// OPENSSL_free clears what it frees. (`aes` clears itself.)
impl Drop for Gcm128Key {
    fn drop(&mut self) {
        cleanse_words(&mut self.htable);
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Gcm128Len {
    pub(super) aad: u64,
    pub(super) msg: u64,
}

/// Gcm128Context contains state for a single GCM operation (`GCM128_CONTEXT` in C). Start from
/// `Gcm128Context::default()` and call `crypto_gcm128_init_ctx`.
#[derive(Clone, Default)]
pub struct Gcm128Context {
    // The following 5 names follow names in GCM specification
    pub(super) yi: [u8; 16],
    pub(super) eki: [u8; 16],
    pub(super) ek0: [u8; 16],
    pub(super) len: Gcm128Len,
    pub(super) xi: [u8; 16],
    pub(super) mres: u32,
    pub(super) ares: u32,
}
