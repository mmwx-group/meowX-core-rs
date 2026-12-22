// Copyright 1999-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/digest/md32_common.h at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/sha1 and crypto/sha256 here.

use super::internal::crypto_store_u32_be;

// This is a generic 32-bit "collector" for message digest algorithms. It
// collects input character stream into chunks of 32-bit values and invokes the
// block function that performs the actual hash calculations.
//
// To make use of this mechanism, the hash context should be defined with the
// following parameters.
//
//     struct <Name>Ctx {
//       h: [u32; <chaining length> / 4],
//       nl: u32, nh: u32,
//       data: [u8; <block size>],
//       num: u32,
//       ...
//     }
//
// <chaining length> is the output length of the hash in bytes, before
// any truncation (e.g. 64 for SHA-224 and SHA-256, 128 for SHA-384 and
// SHA-512).
//
// `h` is the hash state and is updated by `HashTraits::hash_blocks`. `data` is
// the partial unprocessed block and has `num` bytes. `nl` and `nh` maintain the
// number of bits processed so far.
//
// The C++ template takes a traits struct with a `HashContext` type and accesses
// its fields by name. Rust generics cannot do that, so the context implements
// the trait itself and hands out its fields through `state`.
//
// `kLengthIsBigEndian` is dropped: only MD4 and MD5 encode the final length in
// little-endian, and neither is ported.

/// Md32State borrows the common fields of a hash context. `H` is the number of
/// words of chaining state and `BLOCK` the block size.
pub(super) struct Md32State<'a, const H: usize, const BLOCK: usize> {
    pub(super) h: &'a mut [u32; H],
    pub(super) nl: &'a mut u32,
    pub(super) nh: &'a mut u32,
    pub(super) data: &'a mut [u8; BLOCK],
    pub(super) num: &'a mut u32,
}

pub(super) trait HashTraits<const H: usize, const BLOCK: usize> {
    /// state returns the fields described above.
    fn state(&mut self) -> Md32State<'_, H, BLOCK>;

    /// hash_blocks incorporates `num_blocks` blocks of input from `data`
    /// into `state`.
    fn hash_blocks(state: &mut [u32; H], data: &[u8], num_blocks: usize);
}

/// crypto_md32_update hashes `input` to `ctx`.
#[inline(always)]
pub(super) fn crypto_md32_update<const H: usize, const BLOCK: usize, C: HashTraits<H, BLOCK>>(
    ctx: &mut C,
    mut input: &[u8],
) {
    let ctx = ctx.state();
    if input.is_empty() {
        return;
    }

    let l = ctx.nl.wrapping_add((input.len() as u32) << 3);
    if l < *ctx.nl {
        // Handle carries.
        *ctx.nh = ctx.nh.wrapping_add(1);
    }
    *ctx.nh = ctx.nh.wrapping_add((input.len() >> 29) as u32);
    *ctx.nl = l;

    let mut n = *ctx.num as usize;
    if n != 0 {
        if input.len() >= BLOCK || input.len() + n >= BLOCK {
            ctx.data[n..].copy_from_slice(&input[..BLOCK - n]);
            C::hash_blocks(ctx.h, ctx.data, 1);
            input = &input[BLOCK - n..];
            *ctx.num = 0;
            // Keep `data` zeroed when unused.
            ctx.data.fill(0);
        } else {
            ctx.data[n..n + input.len()].copy_from_slice(input);
            *ctx.num += input.len() as u32;
            return;
        }
    }

    n = input.len() / BLOCK;
    if n > 0 {
        C::hash_blocks(ctx.h, input, n);
        input = &input[n * BLOCK..];
    }

    if !input.is_empty() {
        *ctx.num = input.len() as u32;
        ctx.data[..input.len()].copy_from_slice(input);
    }
}

/// crypto_md32_final incorporates the partial block and trailing length into the
/// digest state in `ctx`. The trailing length is encoded in big-endian. On
/// return, this function clears the partial block in `data` and `num`.
///
/// This function does not serialize `h` into a final digest. This is the
/// responsibility of the caller.
#[inline(always)]
pub(super) fn crypto_md32_final<const H: usize, const BLOCK: usize, C: HashTraits<H, BLOCK>>(ctx: &mut C) {
    let ctx = ctx.state();
    // `data` always has room for at least one byte. A full block would have
    // been consumed.
    let mut n = *ctx.num as usize;
    debug_assert!(n < BLOCK);
    ctx.data[n] = 0x80;
    n += 1;

    // Fill the block with zeros if there isn't room for a 64-bit length.
    if n > BLOCK - 8 {
        ctx.data[n..].fill(0);
        n = 0;
        C::hash_blocks(ctx.h, ctx.data, 1);
    }
    ctx.data[n..BLOCK - 8].fill(0);

    // Append a 64-bit length to the block and process it.
    crypto_store_u32_be(&mut ctx.data[BLOCK - 8..], *ctx.nh);
    crypto_store_u32_be(&mut ctx.data[BLOCK - 4..], *ctx.nl);
    C::hash_blocks(ctx.h, ctx.data, 1);
    *ctx.num = 0;
    ctx.data.fill(0);
}
