// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/chacha/chacha.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package chacha implements ChaCha20, Poly1305 and their AEAD construction.

/// CRYPTO_load_u32_le on the four bytes at `offset`.
#[inline(always)]
pub(super) fn load_u32_le(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([b[offset], b[offset + 1], b[offset + 2], b[offset + 3]])
}

// Adapted by BoringSSL from the public domain eSTREAM code by D. Bernstein.
#[inline(always)]
fn quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

fn chacha_core(out: &mut [u8; 64], input: &[u32; 16]) {
    let mut x = *input;
    let mut i = 20;
    while i > 0 {
        quarter_round(&mut x, 0, 4, 8, 12);
        quarter_round(&mut x, 1, 5, 9, 13);
        quarter_round(&mut x, 2, 6, 10, 14);
        quarter_round(&mut x, 3, 7, 11, 15);
        quarter_round(&mut x, 0, 5, 10, 15);
        quarter_round(&mut x, 1, 6, 11, 12);
        quarter_round(&mut x, 2, 7, 8, 13);
        quarter_round(&mut x, 3, 4, 9, 14);
        i -= 2;
    }
    for i in 0..16 {
        x[i] = x[i].wrapping_add(input[i]);
    }
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].to_le_bytes());
    }
}

/// ChaCha20 XORs `in_` into `out`, starting at the given 32-bit counter.
///
/// Go and C allow the input and output to be identical; use
/// [`chacha20_in_place`] for that.
pub fn chacha20(out: &mut [u8], in_: &[u8], key: &[u8], nonce: &[u8], counter: u32) {
    if out.len() < in_.len() {
        panic!("ChaCha20: invalid buffer size");
    }
    chacha20_xor(&mut out[..in_.len()], Some(in_), key, nonce, counter);
}

/// [`chacha20`] with identical input and output.
pub fn chacha20_in_place(in_out: &mut [u8], key: &[u8], nonce: &[u8], counter: u32) {
    chacha20_xor(in_out, None, key, nonce, counter);
}

/// The body of Go's ChaCha20. `in_` is `None` when the input is `out` itself,
/// and has the length of `out` otherwise.
pub(super) fn chacha20_xor(mut out: &mut [u8], mut in_: Option<&[u8]>, key: &[u8], nonce: &[u8], counter: u32) {
    if in_.is_some_and(|v| v.len() != out.len()) || key.len() != 32 || nonce.len() != 12 {
        panic!("ChaCha20: invalid buffer size");
    }
    const SIGMA: &[u8; 16] = b"expand 32-byte k";
    let mut input = [0u32; 16];
    let mut buf = [0u8; 64];
    input[0] = load_u32_le(SIGMA, 0);
    input[1] = load_u32_le(SIGMA, 4);
    input[2] = load_u32_le(SIGMA, 8);
    input[3] = load_u32_le(SIGMA, 12);
    input[4] = load_u32_le(key, 0);
    input[5] = load_u32_le(key, 4);
    input[6] = load_u32_le(key, 8);
    input[7] = load_u32_le(key, 12);
    input[8] = load_u32_le(key, 16);
    input[9] = load_u32_le(key, 20);
    input[10] = load_u32_le(key, 24);
    input[11] = load_u32_le(key, 28);
    input[12] = counter;
    input[13] = load_u32_le(nonce, 0);
    input[14] = load_u32_le(nonce, 4);
    input[15] = load_u32_le(nonce, 8);
    while !out.is_empty() {
        let mut todo = buf.len();
        if out.len() < todo {
            todo = out.len();
        }
        chacha_core(&mut buf, &input);
        let (head, tail) = out.split_at_mut(todo);
        match in_ {
            Some(v) => {
                for i in 0..todo {
                    head[i] = v[i] ^ buf[i];
                }
                in_ = Some(&v[todo..]);
            }
            None => {
                for i in 0..todo {
                    head[i] ^= buf[i];
                }
            }
        }
        out = tail;
        input[12] = input[12].wrapping_add(1);
    }
}
