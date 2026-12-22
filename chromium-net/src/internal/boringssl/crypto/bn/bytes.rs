// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/bytes.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::*;

/// bn_big_endian_to_words interprets `input` as a big-endian, unsigned integer
/// and writes the result to `out`. `out` must be large enough to represent any
/// `input.len()`-byte value. That is, `input.len()` must be at most
/// `BN_BYTES * out.len()`.
pub fn bn_big_endian_to_words(out: &mut [BnUlong], input: &[u8]) {
    // The caller should have sized `out` to fit `in` without truncating. This
    // condition ensures we do not overflow `out`, so use a runtime check.
    assert!(input.len() <= out.len() * BN_BYTES);

    let mut in_len = input.len();
    let mut i = 0;

    // Load whole words.
    while in_len >= BN_BYTES {
        in_len -= BN_BYTES;
        let mut word = [0u8; BN_BYTES];
        word.copy_from_slice(&input[in_len..in_len + BN_BYTES]);
        out[i] = BnUlong::from_be_bytes(word);
        i += 1;
    }

    // Load the last partial word.
    if in_len != 0 {
        let mut word: BnUlong = 0;
        for &b in &input[..in_len] {
            word = (word << 8) | b as BnUlong;
        }
        out[i] = word;
        i += 1;
    }

    // Fill the remainder with zeros.
    out[i..].fill(0);
}

pub fn bn_bin2bn(input: &[u8], ret: &mut BigNum) -> bool {
    if input.is_empty() {
        ret.width = 0;
        ret.neg = false;
        return true;
    }

    let num_words = ((input.len() - 1) / BN_BYTES) + 1;
    if !bn_wexpand(ret, num_words) {
        return false;
    }

    ret.width = num_words;
    ret.neg = false;

    bn_big_endian_to_words(&mut ret.d[..num_words], input);
    true
}

// byte_at returns byte `i` of the little-endian representation of `words`. The C
// code reads the words through a byte pointer, relying on the platform being
// little-endian.
#[inline(always)]
fn byte_at(words: &[BnUlong], i: usize) -> u8 {
    (words[i / BN_BYTES] >> (8 * (i % BN_BYTES))) as u8
}

fn fits_in_bytes(words: &[BnUlong], num_bytes: usize) -> bool {
    let tot_bytes = words.len() * BN_BYTES;
    let mut mask: u8 = 0;
    for i in num_bytes..tot_bytes {
        mask |= byte_at(words, i);
    }
    mask == 0
}

/// bn_words_to_big_endian represents `input` as a big-endian, unsigned integer
/// in `out.len()` bytes. It writes the result to `out`. `out` must be large
/// enough to represent `input` without truncation.
///
/// Note `out.len()` may be less than `BN_BYTES * input.len()` if `input` is known
/// to have leading zeros.
pub fn bn_words_to_big_endian(out: &mut [u8], input: &[BnUlong]) {
    // The caller should have selected an output length without truncation.
    debug_assert!(fits_in_bytes(input, out.len()));

    let out_len = out.len();
    let mut num_bytes = input.len() * BN_BYTES;
    if out_len < num_bytes {
        num_bytes = out_len;
    }

    for i in 0..num_bytes {
        out[out_len - i - 1] = byte_at(input, i);
    }
    // Pad out the rest of the buffer with zeroes.
    out[..out_len - num_bytes].fill(0);
}

/// BN_bn2bin writes the absolute value of `input` to the front of `out`, without
/// leading zeros, and returns the number of bytes written.
pub fn bn_bn2bin(input: &BigNum, out: &mut [u8]) -> usize {
    let n = bn_num_bytes(input) as usize;
    bn_words_to_big_endian(&mut out[..n], &input.d[..input.width]);
    n
}

/// BN_bn2bin_padded serialises the absolute value of `input` to `out` as a
/// big-endian integer, padded with leading zeros up to size `out.len()`. If
/// `out.len()` is smaller than `BN_num_bytes`, the function fails and returns
/// false without touching `out`.
pub fn bn_bn2bin_padded(out: &mut [u8], input: &BigNum) -> bool {
    if !fits_in_bytes(&input.d[..input.width], out.len()) {
        return false;
    }

    bn_words_to_big_endian(out, &input.d[..input.width]);
    true
}

pub fn bn_get_u64(bn: &BigNum, out: &mut u64) -> bool {
    match bn_minimal_width(bn) {
        0 => {
            *out = 0;
            true
        }
        1 => {
            *out = bn.d[0] as u64;
            true
        }
        #[cfg(target_pointer_width = "32")]
        2 => {
            *out = bn.d[0] as u64 | ((bn.d[1] as u64) << 32);
            true
        }
        _ => false,
    }
}
