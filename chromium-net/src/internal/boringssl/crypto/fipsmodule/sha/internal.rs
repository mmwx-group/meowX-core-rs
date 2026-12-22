// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/sha/internal.h and the big-endian load / store
// helpers of crypto/internal.h at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/sha1, crypto/sha256 and crypto/sha512 here.
//
// sha/internal.h itself only selects assembly implementations. None are ported, so the
// `*_block_data_order` functions always run the `*_block_data_order_nohw` code.

use crate::internal::boringssl::crypto::internal::openssl_cleanse;

/// CRYPTO_load_u32_be reads a big-endian `u32` from the first four bytes of `data`.
#[inline(always)]
pub(super) fn crypto_load_u32_be(data: &[u8]) -> u32 {
    u32::from_be_bytes([data[0], data[1], data[2], data[3]])
}

/// CRYPTO_store_u32_be writes `v` to the first four bytes of `out` in big-endian.
#[inline(always)]
pub(super) fn crypto_store_u32_be(out: &mut [u8], v: u32) {
    out[..4].copy_from_slice(&v.to_be_bytes());
}

/// CRYPTO_load_u64_be reads a big-endian `u64` from the first eight bytes of `data`.
#[inline(always)]
pub(super) fn crypto_load_u64_be(data: &[u8]) -> u64 {
    u64::from_be_bytes([data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]])
}

/// CRYPTO_store_u64_be writes `v` to the first eight bytes of `out` in big-endian.
#[inline(always)]
pub(super) fn crypto_store_u64_be(out: &mut [u8], v: u64) {
    out[..8].copy_from_slice(&v.to_be_bytes());
}

/// PlainContext marks the hash contexts, which the C code wipes with
/// `OPENSSL_cleanse(&ctx, sizeof(ctx))`.
///
/// # Safety
///
/// The type must consist of plain integers (every bit pattern, all zeros included, is a valid
/// value) and must have no padding bytes.
pub(super) unsafe trait PlainContext: Copy {}

/// cleanse_context is `OPENSSL_cleanse(&ctx, sizeof(ctx))`.
pub(super) fn cleanse_context<T: PlainContext>(ctx: &mut T) {
    // SAFETY: `ctx` is an exclusive reference to `size_of::<T>()` initialized bytes without
    // padding, and `PlainContext` guarantees that any bytes written are a valid `T`.
    let bytes =
        unsafe { core::slice::from_raw_parts_mut((ctx as *mut T).cast::<u8>(), core::mem::size_of::<T>()) };
    openssl_cleanse(bytes);
}
