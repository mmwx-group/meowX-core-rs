// Copyright 2008-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/aes/ctr.cc.inc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/cipher here.

use super::*;

// increment upper 96 bits of 128-bit counter by 1
fn ctr96_inc(counter: &mut [u8; 16]) {
    let mut n = 12;
    let mut c: u32 = 1;

    loop {
        n -= 1;
        c += counter[n] as u32;
        counter[n] = c as u8;
        c >>= 8;
        if n == 0 {
            break;
        }
    }
}

/// crypto_ctr128_encrypt_ctr32 encrypts (or decrypts, it's the same in CTR mode) `inout` in place
/// using `func` in counter mode. There's no requirement that `inout.len()` be a multiple of any
/// value and any partial blocks are stored in `ecount_buf` and `*num`, which must be zeroed
/// before the initial call. The counter is a 128-bit, big-endian value in `ivec` and is
/// incremented by this function. If the counter overflows, it wraps around. `func` must be a
/// function that performs CTR mode but only deals with the lower 32 bits of the counter.
pub(super) fn crypto_ctr128_encrypt_ctr32(
    mut inout: &mut [u8],
    key: &AesKey,
    ivec: &mut [u8; 16],
    ecount_buf: &mut [u8; 16],
    num: &mut u32,
    func: Ctr128F,
) {
    debug_assert!(*num < 16);

    let mut n = *num as usize;

    while n != 0 && !inout.is_empty() {
        inout[0] ^= ecount_buf[n];
        inout = &mut inout[1..];
        n = (n + 1) % 16;
    }

    let mut ctr32 = crypto_load_u32_be(&ivec[12..]);
    while inout.len() >= 16 {
        let mut blocks = inout.len() / 16;
        // 1<<28 is just a not-so-small yet not-so-large number...
        // Below condition is practically never met, but it has to
        // be checked for code correctness.
        if core::mem::size_of::<usize>() > core::mem::size_of::<u32>() && blocks > (1 << 28) {
            blocks = 1 << 28;
        }
        // As (*func) operates on 32-bit counter, caller
        // has to handle overflow. 'if' below detects the
        // overflow, which is then handled by limiting the
        // amount of blocks to the exact overflow point...
        ctr32 = ctr32.wrapping_add(blocks as u32);
        if (ctr32 as usize) < blocks {
            blocks -= ctr32 as usize;
            ctr32 = 0;
        }
        func(inout, blocks, key, ivec);
        // (*func) does not update ivec, caller does:
        crypto_store_u32_be(&mut ivec[12..], ctr32);
        // ... overflow was detected, propagate carry.
        if ctr32 == 0 {
            ctr96_inc(ivec);
        }
        blocks *= 16;
        inout = &mut inout[blocks..];
    }
    if !inout.is_empty() {
        *ecount_buf = [0; 16];
        func(ecount_buf, 1, key, ivec);
        ctr32 = ctr32.wrapping_add(1);
        crypto_store_u32_be(&mut ivec[12..], ctr32);
        if ctr32 == 0 {
            ctr96_inc(ivec);
        }
        while n < inout.len() {
            inout[n] ^= ecount_buf[n];
            n += 1;
        }
    }

    *num = n as u32;
}
