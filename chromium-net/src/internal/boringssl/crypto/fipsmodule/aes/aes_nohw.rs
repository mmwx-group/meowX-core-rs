// Copyright 2019 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/aes/aes_nohw.cc.inc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/aes here.

// This file contains a constant-time implementation of AES, bitsliced with
// 32-bit or 64-bit words, operating on two- and four-block batches,
// respectively. (The C code also has a 128-bit variant built on SSE2
// intrinsics with eight-block batches. It is not translated; x86 targets use
// the variant for their word size.)
//
// This implementation is based on the algorithms described in the following
// references:
// - https://bearssl.org/constanttime.html#aes
// - https://eprint.iacr.org/2009/129.pdf
// - https://eprint.iacr.org/2009/191.pdf

use super::*;

// Word operations.
//
// An `AesWord` is the word used for this AES implementation. Throughout this
// file, bits and bytes are ordered little-endian, though "left" and "right"
// shifts match the operations themselves, which makes them reversed in a
// little-endian, left-to-right reading.
//
// Eight `AesWord`s contain `AES_NOHW_BATCH_SIZE` blocks. The bits in an
// `AesWord` are divided into 16 consecutive groups of `AES_NOHW_BATCH_SIZE`
// bits each, each corresponding to a byte in an AES block in column-major
// order (AES's byte order). We refer to these as "logical bytes". Note, in the
// 32-bit and 64-bit implementations, they are smaller than a byte. (The
// contents of a logical byte will be described later.)
//
// Note `aes_nohw_shift_left` and `aes_nohw_shift_right` measure the shift in
// logical bytes. That is, the shift value ranges from 0 to 15 independent of
// `AesWord` and `AES_NOHW_BATCH_SIZE`.
//
// This ordering is different from https://eprint.iacr.org/2009/129.pdf, which
// uses row-major order. Matching the AES order was easier to reason about, and
// we do not have PSHUFB available to arbitrarily permute bytes.

#[cfg(target_pointer_width = "64")]
mod word {
    pub(super) type AesWord = u64;
    pub(super) const AES_NOHW_WORD_SIZE: usize = 8;
    pub(super) const AES_NOHW_BATCH_SIZE: usize = 4;
    pub(super) const AES_NOHW_ROW0_MASK: AesWord = 0x000f000f000f000f;
    pub(super) const AES_NOHW_ROW1_MASK: AesWord = 0x00f000f000f000f0;
    pub(super) const AES_NOHW_ROW2_MASK: AesWord = 0x0f000f000f000f00;
    pub(super) const AES_NOHW_ROW3_MASK: AesWord = 0xf000f000f000f000;
    pub(super) const AES_NOHW_COL01_MASK: AesWord = 0x00000000ffffffff;
    pub(super) const AES_NOHW_COL2_MASK: AesWord = 0x0000ffff00000000;
    pub(super) const AES_NOHW_COL3_MASK: AesWord = 0xffff000000000000;
}
#[cfg(target_pointer_width = "32")]
mod word {
    pub(super) type AesWord = u32;
    pub(super) const AES_NOHW_WORD_SIZE: usize = 4;
    pub(super) const AES_NOHW_BATCH_SIZE: usize = 2;
    pub(super) const AES_NOHW_ROW0_MASK: AesWord = 0x03030303;
    pub(super) const AES_NOHW_ROW1_MASK: AesWord = 0x0c0c0c0c;
    pub(super) const AES_NOHW_ROW2_MASK: AesWord = 0x30303030;
    pub(super) const AES_NOHW_ROW3_MASK: AesWord = 0xc0c0c0c0;
    pub(super) const AES_NOHW_COL01_MASK: AesWord = 0x0000ffff;
    pub(super) const AES_NOHW_COL2_MASK: AesWord = 0x00ff0000;
    pub(super) const AES_NOHW_COL3_MASK: AesWord = 0xff000000;
}
use word::*;

#[inline(always)]
fn aes_nohw_and(a: AesWord, b: AesWord) -> AesWord {
    a & b
}

#[inline(always)]
fn aes_nohw_or(a: AesWord, b: AesWord) -> AesWord {
    a | b
}

#[inline(always)]
fn aes_nohw_xor(a: AesWord, b: AesWord) -> AesWord {
    a ^ b
}

#[inline(always)]
fn aes_nohw_not(a: AesWord) -> AesWord {
    !a
}

#[inline(always)]
fn aes_nohw_shift_left(a: AesWord, i: usize) -> AesWord {
    a << (i * AES_NOHW_BATCH_SIZE)
}

#[inline(always)]
fn aes_nohw_shift_right(a: AesWord, i: usize) -> AesWord {
    a >> (i * AES_NOHW_BATCH_SIZE)
}

// batch size must match word size.
const _: () = assert!(AES_NOHW_BATCH_SIZE * 128 == 8 * 8 * core::mem::size_of::<AesWord>());
const _: () = assert!(AES_NOHW_WORD_SIZE == core::mem::size_of::<AesWord>());

// Block representations.
//
// This implementation uses three representations for AES blocks. First, the
// public API represents blocks as `[u8; 16]` in the usual way. Second, most
// AES steps are evaluated in bitsliced form, stored in an `AesNohwBatch`.
// This stores `AES_NOHW_BATCH_SIZE` blocks in bitsliced order. For 64-bit words
// containing bitsliced blocks a, b, c, d, this would be as follows (vertical
// bars divide logical bytes):
//
//   batch.w[0] = a0 b0 c0 d0 |  a8  b8  c8  d8 | a16 b16 c16 d16 ...
//   batch.w[1] = a1 b1 c1 d1 |  a9  b9  c9  d9 | a17 b17 c17 d17 ...
//   batch.w[2] = a2 b2 c2 d2 | a10 b10 c10 d10 | a18 b18 c18 d18 ...
//   batch.w[3] = a3 b3 c3 d3 | a11 b11 c11 d11 | a19 b19 c19 d19 ...
//   ...
//
// Finally, an individual block may be stored as an intermediate form in an
// `[AesWord; AES_NOHW_BLOCK_WORDS]`. In this form, we permute the bits in each
// block, so that block[0]'s ith logical byte contains least-significant
// `AES_NOHW_BATCH_SIZE` bits of byte i, block[1] contains the next group of
// `AES_NOHW_BATCH_SIZE` bits, and so on. We refer to this transformation as
// "compacting" the block. Note this is no-op with 128-bit words because then
// `AES_NOHW_BLOCK_WORDS` is one and `AES_NOHW_BATCH_SIZE` is eight. For 64-bit
// words, one block would be stored in two words:
//
//   block[0] = a0 a1 a2 a3 |  a8  a9 a10 a11 | a16 a17 a18 a19 ...
//   block[1] = a4 a5 a6 a7 | a12 a13 a14 a15 | a20 a21 a22 a23 ...
//
// Observe that the distances between corresponding bits in bitsliced and
// compact bit orders match. If we line up corresponding words of each block,
// the bitsliced and compact representations may be converted by transposing
// bits in corresponding logical bytes. Continuing the 64-bit example:
//
//   block_a[0] = a0 a1 a2 a3 |  a8  a9 a10 a11 | a16 a17 a18 a19 ...
//   block_b[0] = b0 b1 b2 b3 |  b8  b9 b10 b11 | b16 b17 b18 b19 ...
//   block_c[0] = c0 c1 c2 c3 |  c8  c9 c10 c11 | c16 c17 c18 c19 ...
//   block_d[0] = d0 d1 d2 d3 |  d8  d9 d10 d11 | d16 d17 d18 d19 ...
//
//   batch.w[0] = a0 b0 c0 d0 |  a8  b8  c8  d8 | a16 b16 c16 d16 ...
//   batch.w[1] = a1 b1 c1 d1 |  a9  b9  c9  d9 | a17 b17 c17 d17 ...
//   batch.w[2] = a2 b2 c2 d2 | a10 b10 c10 d10 | a18 b18 c18 d18 ...
//   batch.w[3] = a3 b3 c3 d3 | a11 b11 c11 d11 | a19 b19 c19 d19 ...
//
// Note also that bitwise operations and (logical) byte permutations on an
// `AesWord` work equally for the bitsliced and compact words.
//
// We use the compact form in the `AesKey` representation to save work
// inflating round keys into `AesNohwBatch`. The compact form also exists
// temporarily while moving blocks in or out of an `AesNohwBatch`, immediately
// before or after `aes_nohw_transpose`.

const AES_NOHW_BLOCK_WORDS: usize = 16 / core::mem::size_of::<AesWord>();

type AesNohwBlock = [AesWord; AES_NOHW_BLOCK_WORDS];

// An AesNohwBatch stores `AES_NOHW_BATCH_SIZE` blocks. Unless otherwise
// specified, it is in bitsliced form.
#[derive(Clone, Copy)]
struct AesNohwBatch {
    w: [AesWord; 8],
}

impl AesNohwBatch {
    const ZERO: AesNohwBatch = AesNohwBatch { w: [0; 8] };
}

// An AesNohwSchedule is an expanded bitsliced AES key schedule. It is
// suitable for encryption or decryption. It is as large as
// `AES_NOHW_BATCH_SIZE` `AesKey`s so it should not be used as a long-term key
// representation.
struct AesNohwSchedule {
    // keys is an array of batches, one for each round key. Each batch stores
    // `AES_NOHW_BATCH_SIZE` copies of the round key in bitsliced form.
    keys: [AesNohwBatch; AES_MAXNR + 1],
}

impl AesNohwSchedule {
    const ZERO: AesNohwSchedule = AesNohwSchedule { keys: [AesNohwBatch::ZERO; AES_MAXNR + 1] };
}

// aes_nohw_batch_set sets the `i`th block of `batch` to `input`. `batch` is in
// compact form.
#[inline(always)]
fn aes_nohw_batch_set(batch: &mut AesNohwBatch, input: &AesNohwBlock, i: usize) {
    // Note the words are interleaved. The order comes from `aes_nohw_transpose`.
    // If `i` is zero and this is the 64-bit implementation, input[0] contains
    // bits 0-3 and input[1] contains bits 4-7. We place input[0] at w[0] and
    // input[1] at w[4] so that bits 0 and 4 are in the correct position. (In
    // general, bits along diagonals of `AES_NOHW_BATCH_SIZE` by
    // `AES_NOHW_BATCH_SIZE` squares will be correctly placed.)
    debug_assert!(i < AES_NOHW_BATCH_SIZE);
    #[cfg(target_pointer_width = "64")]
    {
        batch.w[i] = input[0];
        batch.w[i + 4] = input[1];
    }
    #[cfg(target_pointer_width = "32")]
    {
        batch.w[i] = input[0];
        batch.w[i + 2] = input[1];
        batch.w[i + 4] = input[2];
        batch.w[i + 6] = input[3];
    }
}

// aes_nohw_batch_get writes the `i`th block of `batch` to `out`. `batch` is in
// compact form.
#[inline(always)]
fn aes_nohw_batch_get(batch: &AesNohwBatch, out: &mut AesNohwBlock, i: usize) {
    debug_assert!(i < AES_NOHW_BATCH_SIZE);
    #[cfg(target_pointer_width = "64")]
    {
        out[0] = batch.w[i];
        out[1] = batch.w[i + 4];
    }
    #[cfg(target_pointer_width = "32")]
    {
        out[0] = batch.w[i];
        out[1] = batch.w[i + 2];
        out[2] = batch.w[i + 4];
        out[3] = batch.w[i + 6];
    }
}

// aes_nohw_delta_swap returns `a` with bits |a & mask| and
// |a & (mask << shift)| swapped. `mask` and |mask << shift| may not overlap.
#[inline(always)]
fn aes_nohw_delta_swap(a: AesWord, mask: AesWord, shift: u32) -> AesWord {
    // See
    // https://reflectionsonsecurity.wordpress.com/2014/05/11/efficient-bit-permutation-using-delta-swaps/
    let b = (a ^ (a >> shift)) & mask;
    a ^ b ^ (b << shift)
}

// In the 32-bit and 64-bit implementations, a block spans multiple words.
// `aes_nohw_compact_block` must permute bits across different words. First we
// implement `aes_nohw_compact_word` which performs a smaller version of the
// transformation which stays within a single word.
//
// These transformations are generalizations of the output of
// http://programming.sirrida.de/calcperm.php on smaller inputs.
#[cfg(target_pointer_width = "64")]
#[inline(always)]
fn aes_nohw_compact_word(mut a: u64) -> u64 {
    // Numbering the 64/2 = 16 4-bit chunks, least to most significant, we swap
    // quartets of those chunks:
    //   0 1 2 3 | 4 5 6 7 | 8  9 10 11 | 12 13 14 15 =>
    //   0 2 1 3 | 4 6 5 7 | 8 10  9 11 | 12 14 13 15
    a = aes_nohw_delta_swap(a, 0x00f000f000f000f0, 4);
    // Swap quartets of 8-bit chunks (still numbering by 4-bit chunks):
    //   0 2 1 3 | 4 6 5 7 | 8 10  9 11 | 12 14 13 15 =>
    //   0 2 4 6 | 1 3 5 7 | 8 10 12 14 |  9 11 13 15
    a = aes_nohw_delta_swap(a, 0x0000ff000000ff00, 8);
    // Swap quartets of 16-bit chunks (still numbering by 4-bit chunks):
    //   0 2 4 6 | 1  3  5  7 | 8 10 12 14 | 9 11 13 15 =>
    //   0 2 4 6 | 8 10 12 14 | 1  3  5  7 | 9 11 13 15
    a = aes_nohw_delta_swap(a, 0x00000000ffff0000, 16);
    a
}

#[cfg(target_pointer_width = "64")]
#[inline(always)]
fn aes_nohw_uncompact_word(mut a: u64) -> u64 {
    // Reverse the steps of `aes_nohw_compact_word`.
    a = aes_nohw_delta_swap(a, 0x00000000ffff0000, 16);
    a = aes_nohw_delta_swap(a, 0x0000ff000000ff00, 8);
    a = aes_nohw_delta_swap(a, 0x00f000f000f000f0, 4);
    a
}

#[cfg(target_pointer_width = "32")]
#[inline(always)]
fn aes_nohw_compact_word(mut a: u32) -> u32 {
    // Numbering the 32/2 = 16 pairs of bits, least to most significant, we swap:
    //   0 1 2 3 | 4 5 6 7 | 8  9 10 11 | 12 13 14 15 =>
    //   0 4 2 6 | 1 5 3 7 | 8 12 10 14 |  9 13 11 15
    // Note:  0x00cc = 0b0000_0000_1100_1100
    //   0x00cc << 6 = 0b0011_0011_0000_0000
    a = aes_nohw_delta_swap(a, 0x00cc00cc, 6);
    // Now we swap groups of four bits (still numbering by pairs):
    //   0 4 2  6 | 1 5 3  7 | 8 12 10 14 | 9 13 11 15 =>
    //   0 4 8 12 | 1 5 9 13 | 2  6 10 14 | 3  7 11 15
    // Note: 0x0000_f0f0 << 12 = 0x0f0f_0000
    a = aes_nohw_delta_swap(a, 0x0000f0f0, 12);
    a
}

#[cfg(target_pointer_width = "32")]
#[inline(always)]
fn aes_nohw_uncompact_word(mut a: u32) -> u32 {
    // Reverse the steps of `aes_nohw_compact_word`.
    a = aes_nohw_delta_swap(a, 0x0000f0f0, 12);
    a = aes_nohw_delta_swap(a, 0x00cc00cc, 6);
    a
}

// The C function takes `uint8_t` parameters and its callers rely on the
// implicit truncation; here the truncation is written out.
#[cfg(target_pointer_width = "32")]
#[inline(always)]
fn aes_nohw_word_from_bytes(a0: u32, a1: u32, a2: u32, a3: u32) -> u32 {
    (a0 as u8 as u32) | ((a1 as u8 as u32) << 8) | ((a2 as u8 as u32) << 16) | ((a3 as u8 as u32) << 24)
}

// aes_nohw_load_word and aes_nohw_store_word stand in for the `memcpy`s between
// bytes and an `aes_word_t` in the C code, which assumes a little-endian host.
#[inline(always)]
fn aes_nohw_load_word(input: &[u8]) -> AesWord {
    let mut bytes = [0u8; AES_NOHW_WORD_SIZE];
    bytes.copy_from_slice(&input[..AES_NOHW_WORD_SIZE]);
    AesWord::from_le_bytes(bytes)
}

#[inline(always)]
fn aes_nohw_store_word(out: &mut [u8], w: AesWord) {
    out[..AES_NOHW_WORD_SIZE].copy_from_slice(&w.to_le_bytes());
}

#[inline(always)]
fn aes_nohw_compact_block(out: &mut AesNohwBlock, input: &[u8; 16]) {
    for i in 0..AES_NOHW_BLOCK_WORDS {
        out[i] = aes_nohw_load_word(&input[i * AES_NOHW_WORD_SIZE..]);
    }
    #[cfg(target_pointer_width = "64")]
    {
        let a0 = aes_nohw_compact_word(out[0]);
        let a1 = aes_nohw_compact_word(out[1]);
        out[0] = (a0 & 0x00000000ffffffff) | (a1 << 32);
        out[1] = (a1 & 0xffffffff00000000) | (a0 >> 32);
    }
    #[cfg(target_pointer_width = "32")]
    {
        let a0 = aes_nohw_compact_word(out[0]);
        let a1 = aes_nohw_compact_word(out[1]);
        let a2 = aes_nohw_compact_word(out[2]);
        let a3 = aes_nohw_compact_word(out[3]);
        // Note clang, when building for ARM Thumb2, will sometimes miscompile
        // expressions such as (a0 & 0x0000ff00) << 8, particularly when building
        // without optimizations. This bug was introduced in
        // https://reviews.llvm.org/rL340261 and fixed in
        // https://reviews.llvm.org/rL351310. The following is written to avoid this.
        out[0] = aes_nohw_word_from_bytes(a0, a1, a2, a3);
        out[1] = aes_nohw_word_from_bytes(a0 >> 8, a1 >> 8, a2 >> 8, a3 >> 8);
        out[2] = aes_nohw_word_from_bytes(a0 >> 16, a1 >> 16, a2 >> 16, a3 >> 16);
        out[3] = aes_nohw_word_from_bytes(a0 >> 24, a1 >> 24, a2 >> 24, a3 >> 24);
    }
}

#[inline(always)]
fn aes_nohw_uncompact_block(out: &mut [u8; 16], input: &AesNohwBlock) {
    #[cfg(target_pointer_width = "64")]
    {
        let a0 = input[0];
        let a1 = input[1];
        let b0 = aes_nohw_uncompact_word((a0 & 0x00000000ffffffff) | (a1 << 32));
        let b1 = aes_nohw_uncompact_word((a1 & 0xffffffff00000000) | (a0 >> 32));
        aes_nohw_store_word(&mut out[0..], b0);
        aes_nohw_store_word(&mut out[8..], b1);
    }
    #[cfg(target_pointer_width = "32")]
    {
        let a0 = input[0];
        let a1 = input[1];
        let a2 = input[2];
        let a3 = input[3];
        // Note clang, when building for ARM Thumb2, will sometimes miscompile
        // expressions such as (a0 & 0x0000ff00) << 8, particularly when building
        // without optimizations. This bug was introduced in
        // https://reviews.llvm.org/rL340261 and fixed in
        // https://reviews.llvm.org/rL351310. The following is written to avoid this.
        let mut b0 = aes_nohw_word_from_bytes(a0, a1, a2, a3);
        let mut b1 = aes_nohw_word_from_bytes(a0 >> 8, a1 >> 8, a2 >> 8, a3 >> 8);
        let mut b2 = aes_nohw_word_from_bytes(a0 >> 16, a1 >> 16, a2 >> 16, a3 >> 16);
        let mut b3 = aes_nohw_word_from_bytes(a0 >> 24, a1 >> 24, a2 >> 24, a3 >> 24);
        b0 = aes_nohw_uncompact_word(b0);
        b1 = aes_nohw_uncompact_word(b1);
        b2 = aes_nohw_uncompact_word(b2);
        b3 = aes_nohw_uncompact_word(b3);
        aes_nohw_store_word(&mut out[0..], b0);
        aes_nohw_store_word(&mut out[4..], b1);
        aes_nohw_store_word(&mut out[8..], b2);
        aes_nohw_store_word(&mut out[12..], b3);
    }
}

// aes_nohw_swap_bits is a variation on a delta swap. It swaps the bits in
// `w[a] & (mask << shift)` with the bits in `w[b] & mask`. `mask` and
// `mask << shift` must not overlap. `mask` is specified as a `u32`, but it
// is repeated to the full width of `AesWord`. (The C function takes two
// pointers into the batch; here they are indices.)
#[inline(always)]
fn aes_nohw_swap_bits(w: &mut [AesWord; 8], a: usize, b: usize, mask: u32, shift: u32) {
    #[cfg(target_pointer_width = "64")]
    let mask_w: AesWord = ((mask as u64) << 32) | mask as u64;
    #[cfg(target_pointer_width = "32")]
    let mask_w: AesWord = mask;
    // This is a variation on a delta swap.
    let swap = ((w[a] >> shift) ^ w[b]) & mask_w;
    w[a] ^= swap << shift;
    w[b] ^= swap;
}

// aes_nohw_transpose converts `batch` to and from bitsliced form. It divides
// the 8 × word_size bits into AES_NOHW_BATCH_SIZE × AES_NOHW_BATCH_SIZE squares
// and transposes each square.
#[inline(always)]
fn aes_nohw_transpose(batch: &mut AesNohwBatch) {
    // Swap bits with index 0 and 1 mod 2 (0x55 = 0b01010101).
    aes_nohw_swap_bits(&mut batch.w, 0, 1, 0x55555555, 1);
    aes_nohw_swap_bits(&mut batch.w, 2, 3, 0x55555555, 1);
    aes_nohw_swap_bits(&mut batch.w, 4, 5, 0x55555555, 1);
    aes_nohw_swap_bits(&mut batch.w, 6, 7, 0x55555555, 1);

    // AES_NOHW_BATCH_SIZE >= 4
    #[cfg(target_pointer_width = "64")]
    {
        // Swap bits with index 0-1 and 2-3 mod 4 (0x33 = 0b00110011).
        aes_nohw_swap_bits(&mut batch.w, 0, 2, 0x33333333, 2);
        aes_nohw_swap_bits(&mut batch.w, 1, 3, 0x33333333, 2);
        aes_nohw_swap_bits(&mut batch.w, 4, 6, 0x33333333, 2);
        aes_nohw_swap_bits(&mut batch.w, 5, 7, 0x33333333, 2);
    }
}

// aes_nohw_to_batch initializes `out` with the `num_blocks` blocks from
// `input`. `num_blocks` must be at most `AES_NOHW_BATCH_SIZE`.
fn aes_nohw_to_batch(out: &mut AesNohwBatch, input: &[u8], num_blocks: usize) {
    // Don't leave unused blocks uninitialized.
    *out = AesNohwBatch::ZERO;
    debug_assert!(num_blocks <= AES_NOHW_BATCH_SIZE);
    for i in 0..num_blocks {
        let mut block: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
        aes_nohw_compact_block(&mut block, block16(input, 16 * i));
        aes_nohw_batch_set(out, &block, i);
    }

    aes_nohw_transpose(out);
}

// aes_nohw_from_batch writes the first `num_blocks` blocks in `batch` to `out`.
// `num_blocks` must be at most `AES_NOHW_BATCH_SIZE`.
fn aes_nohw_from_batch(out: &mut [u8], num_blocks: usize, batch: &AesNohwBatch) {
    let mut copy = *batch;
    aes_nohw_transpose(&mut copy);

    debug_assert!(num_blocks <= AES_NOHW_BATCH_SIZE);
    for i in 0..num_blocks {
        let mut block: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
        aes_nohw_batch_get(&copy, &mut block, i);
        aes_nohw_uncompact_block(block16_mut(out, 16 * i), &block);
    }
}

// AES round steps.

#[inline(always)]
fn aes_nohw_add_round_key(batch: &mut AesNohwBatch, key: &AesNohwBatch) {
    for i in 0..8 {
        batch.w[i] = aes_nohw_xor(batch.w[i], key.w[i]);
    }
}

fn aes_nohw_sub_bytes(batch: &mut AesNohwBatch) {
    // See https://eprint.iacr.org/2009/191.pdf, Appendix C.
    let x0 = batch.w[7];
    let x1 = batch.w[6];
    let x2 = batch.w[5];
    let x3 = batch.w[4];
    let x4 = batch.w[3];
    let x5 = batch.w[2];
    let x6 = batch.w[1];
    let x7 = batch.w[0];

    // Figure 2, the top linear transformation.
    let y14 = aes_nohw_xor(x3, x5);
    let y13 = aes_nohw_xor(x0, x6);
    let y9 = aes_nohw_xor(x0, x3);
    let y8 = aes_nohw_xor(x0, x5);
    let t0 = aes_nohw_xor(x1, x2);
    let y1 = aes_nohw_xor(t0, x7);
    let y4 = aes_nohw_xor(y1, x3);
    let y12 = aes_nohw_xor(y13, y14);
    let y2 = aes_nohw_xor(y1, x0);
    let y5 = aes_nohw_xor(y1, x6);
    let y3 = aes_nohw_xor(y5, y8);
    let t1 = aes_nohw_xor(x4, y12);
    let y15 = aes_nohw_xor(t1, x5);
    let y20 = aes_nohw_xor(t1, x1);
    let y6 = aes_nohw_xor(y15, x7);
    let y10 = aes_nohw_xor(y15, t0);
    let y11 = aes_nohw_xor(y20, y9);
    let y7 = aes_nohw_xor(x7, y11);
    let y17 = aes_nohw_xor(y10, y11);
    let y19 = aes_nohw_xor(y10, y8);
    let y16 = aes_nohw_xor(t0, y11);
    let y21 = aes_nohw_xor(y13, y16);
    let y18 = aes_nohw_xor(x0, y16);

    // Figure 3, the middle non-linear section.
    let t2 = aes_nohw_and(y12, y15);
    let t3 = aes_nohw_and(y3, y6);
    let t4 = aes_nohw_xor(t3, t2);
    let t5 = aes_nohw_and(y4, x7);
    let t6 = aes_nohw_xor(t5, t2);
    let t7 = aes_nohw_and(y13, y16);
    let t8 = aes_nohw_and(y5, y1);
    let t9 = aes_nohw_xor(t8, t7);
    let t10 = aes_nohw_and(y2, y7);
    let t11 = aes_nohw_xor(t10, t7);
    let t12 = aes_nohw_and(y9, y11);
    let t13 = aes_nohw_and(y14, y17);
    let t14 = aes_nohw_xor(t13, t12);
    let t15 = aes_nohw_and(y8, y10);
    let t16 = aes_nohw_xor(t15, t12);
    let t17 = aes_nohw_xor(t4, t14);
    let t18 = aes_nohw_xor(t6, t16);
    let t19 = aes_nohw_xor(t9, t14);
    let t20 = aes_nohw_xor(t11, t16);
    let t21 = aes_nohw_xor(t17, y20);
    let t22 = aes_nohw_xor(t18, y19);
    let t23 = aes_nohw_xor(t19, y21);
    let t24 = aes_nohw_xor(t20, y18);
    let t25 = aes_nohw_xor(t21, t22);
    let t26 = aes_nohw_and(t21, t23);
    let t27 = aes_nohw_xor(t24, t26);
    let t28 = aes_nohw_and(t25, t27);
    let t29 = aes_nohw_xor(t28, t22);
    let t30 = aes_nohw_xor(t23, t24);
    let t31 = aes_nohw_xor(t22, t26);
    let t32 = aes_nohw_and(t31, t30);
    let t33 = aes_nohw_xor(t32, t24);
    let t34 = aes_nohw_xor(t23, t33);
    let t35 = aes_nohw_xor(t27, t33);
    let t36 = aes_nohw_and(t24, t35);
    let t37 = aes_nohw_xor(t36, t34);
    let t38 = aes_nohw_xor(t27, t36);
    let t39 = aes_nohw_and(t29, t38);
    let t40 = aes_nohw_xor(t25, t39);
    let t41 = aes_nohw_xor(t40, t37);
    let t42 = aes_nohw_xor(t29, t33);
    let t43 = aes_nohw_xor(t29, t40);
    let t44 = aes_nohw_xor(t33, t37);
    let t45 = aes_nohw_xor(t42, t41);
    let z0 = aes_nohw_and(t44, y15);
    let z1 = aes_nohw_and(t37, y6);
    let z2 = aes_nohw_and(t33, x7);
    let z3 = aes_nohw_and(t43, y16);
    let z4 = aes_nohw_and(t40, y1);
    let z5 = aes_nohw_and(t29, y7);
    let z6 = aes_nohw_and(t42, y11);
    let z7 = aes_nohw_and(t45, y17);
    let z8 = aes_nohw_and(t41, y10);
    let z9 = aes_nohw_and(t44, y12);
    let z10 = aes_nohw_and(t37, y3);
    let z11 = aes_nohw_and(t33, y4);
    let z12 = aes_nohw_and(t43, y13);
    let z13 = aes_nohw_and(t40, y5);
    let z14 = aes_nohw_and(t29, y2);
    let z15 = aes_nohw_and(t42, y9);
    let z16 = aes_nohw_and(t45, y14);
    let z17 = aes_nohw_and(t41, y8);

    // Figure 4, bottom linear transformation.
    let t46 = aes_nohw_xor(z15, z16);
    let t47 = aes_nohw_xor(z10, z11);
    let t48 = aes_nohw_xor(z5, z13);
    let t49 = aes_nohw_xor(z9, z10);
    let t50 = aes_nohw_xor(z2, z12);
    let t51 = aes_nohw_xor(z2, z5);
    let t52 = aes_nohw_xor(z7, z8);
    let t53 = aes_nohw_xor(z0, z3);
    let t54 = aes_nohw_xor(z6, z7);
    let t55 = aes_nohw_xor(z16, z17);
    let t56 = aes_nohw_xor(z12, t48);
    let t57 = aes_nohw_xor(t50, t53);
    let t58 = aes_nohw_xor(z4, t46);
    let t59 = aes_nohw_xor(z3, t54);
    let t60 = aes_nohw_xor(t46, t57);
    let t61 = aes_nohw_xor(z14, t57);
    let t62 = aes_nohw_xor(t52, t58);
    let t63 = aes_nohw_xor(t49, t58);
    let t64 = aes_nohw_xor(z4, t59);
    let t65 = aes_nohw_xor(t61, t62);
    let t66 = aes_nohw_xor(z1, t63);
    let s0 = aes_nohw_xor(t59, t63);
    let s6 = aes_nohw_xor(t56, aes_nohw_not(t62));
    let s7 = aes_nohw_xor(t48, aes_nohw_not(t60));
    let t67 = aes_nohw_xor(t64, t65);
    let s3 = aes_nohw_xor(t53, t66);
    let s4 = aes_nohw_xor(t51, t66);
    let s5 = aes_nohw_xor(t47, t65);
    let s1 = aes_nohw_xor(t64, aes_nohw_not(s3));
    let s2 = aes_nohw_xor(t55, aes_nohw_not(t67));

    batch.w[0] = s7;
    batch.w[1] = s6;
    batch.w[2] = s5;
    batch.w[3] = s4;
    batch.w[4] = s3;
    batch.w[5] = s2;
    batch.w[6] = s1;
    batch.w[7] = s0;
}

// aes_nohw_sub_bytes_inv_affine inverts the affine transform portion of the AES
// S-box, defined in FIPS PUB 197, section 5.1.1, step 2.
#[inline(always)]
fn aes_nohw_sub_bytes_inv_affine(batch: &mut AesNohwBatch) {
    let a0 = batch.w[0];
    let a1 = batch.w[1];
    let a2 = batch.w[2];
    let a3 = batch.w[3];
    let a4 = batch.w[4];
    let a5 = batch.w[5];
    let a6 = batch.w[6];
    let a7 = batch.w[7];

    // Apply the circulant [0 0 1 0 0 1 0 1]. This is the inverse of the circulant
    // [1 0 0 0 1 1 1 1].
    let b0 = aes_nohw_xor(a2, aes_nohw_xor(a5, a7));
    let b1 = aes_nohw_xor(a3, aes_nohw_xor(a6, a0));
    let b2 = aes_nohw_xor(a4, aes_nohw_xor(a7, a1));
    let b3 = aes_nohw_xor(a5, aes_nohw_xor(a0, a2));
    let b4 = aes_nohw_xor(a6, aes_nohw_xor(a1, a3));
    let b5 = aes_nohw_xor(a7, aes_nohw_xor(a2, a4));
    let b6 = aes_nohw_xor(a0, aes_nohw_xor(a3, a5));
    let b7 = aes_nohw_xor(a1, aes_nohw_xor(a4, a6));

    // XOR 0x05. Equivalently, we could XOR 0x63 before applying the circulant,
    // but 0x05 has lower Hamming weight. (0x05 is the circulant applied to 0x63.)
    batch.w[0] = aes_nohw_not(b0);
    batch.w[1] = b1;
    batch.w[2] = aes_nohw_not(b2);
    batch.w[3] = b3;
    batch.w[4] = b4;
    batch.w[5] = b5;
    batch.w[6] = b6;
    batch.w[7] = b7;
}

fn aes_nohw_inv_sub_bytes(batch: &mut AesNohwBatch) {
    // We implement the inverse S-box using the forwards implementation with the
    // technique described in https://www.bearssl.org/constanttime.html#aes.
    //
    // The forwards S-box inverts its input and applies an affine transformation:
    // S(x) = A(Inv(x)). Thus Inv(x) = InvA(S(x)). The inverse S-box is then:
    //
    //   InvS(x) = Inv(InvA(x)).
    //           = InvA(S(InvA(x)))
    aes_nohw_sub_bytes_inv_affine(batch);
    aes_nohw_sub_bytes(batch);
    aes_nohw_sub_bytes_inv_affine(batch);
}

// aes_nohw_rotate_cols_right returns `v` with the columns in each row rotated
// to the right by `n`.
#[inline(always)]
fn aes_nohw_rotate_cols_right(v: AesWord, n: usize) -> AesWord {
    aes_nohw_or(aes_nohw_shift_right(v, n * 4), aes_nohw_shift_left(v, 16 - n * 4))
}

fn aes_nohw_shift_rows(batch: &mut AesNohwBatch) {
    for i in 0..8 {
        let row0 = aes_nohw_and(batch.w[i], AES_NOHW_ROW0_MASK);
        let mut row1 = aes_nohw_and(batch.w[i], AES_NOHW_ROW1_MASK);
        let mut row2 = aes_nohw_and(batch.w[i], AES_NOHW_ROW2_MASK);
        let mut row3 = aes_nohw_and(batch.w[i], AES_NOHW_ROW3_MASK);
        row1 = aes_nohw_rotate_cols_right(row1, 1);
        row2 = aes_nohw_rotate_cols_right(row2, 2);
        row3 = aes_nohw_rotate_cols_right(row3, 3);
        batch.w[i] = aes_nohw_or(aes_nohw_or(row0, row1), aes_nohw_or(row2, row3));
    }
}

fn aes_nohw_inv_shift_rows(batch: &mut AesNohwBatch) {
    for i in 0..8 {
        let row0 = aes_nohw_and(batch.w[i], AES_NOHW_ROW0_MASK);
        let mut row1 = aes_nohw_and(batch.w[i], AES_NOHW_ROW1_MASK);
        let mut row2 = aes_nohw_and(batch.w[i], AES_NOHW_ROW2_MASK);
        let mut row3 = aes_nohw_and(batch.w[i], AES_NOHW_ROW3_MASK);
        row1 = aes_nohw_rotate_cols_right(row1, 3);
        row2 = aes_nohw_rotate_cols_right(row2, 2);
        row3 = aes_nohw_rotate_cols_right(row3, 1);
        batch.w[i] = aes_nohw_or(aes_nohw_or(row0, row1), aes_nohw_or(row2, row3));
    }
}

// aes_nohw_rotate_rows_down returns `v` with the rows in each column rotated
// down by one.
#[cfg(target_pointer_width = "64")]
#[inline(always)]
fn aes_nohw_rotate_rows_down(v: AesWord) -> AesWord {
    ((v >> 4) & 0x0fff0fff0fff0fff) | ((v << 12) & 0xf000f000f000f000)
}
#[cfg(target_pointer_width = "32")]
#[inline(always)]
fn aes_nohw_rotate_rows_down(v: AesWord) -> AesWord {
    ((v >> 2) & 0x3f3f3f3f) | ((v << 6) & 0xc0c0c0c0)
}

// aes_nohw_rotate_rows_twice returns `v` with the rows in each column rotated
// by two.
#[cfg(target_pointer_width = "64")]
#[inline(always)]
fn aes_nohw_rotate_rows_twice(v: AesWord) -> AesWord {
    ((v >> 8) & 0x00ff00ff00ff00ff) | ((v << 8) & 0xff00ff00ff00ff00)
}
#[cfg(target_pointer_width = "32")]
#[inline(always)]
fn aes_nohw_rotate_rows_twice(v: AesWord) -> AesWord {
    ((v >> 4) & 0x0f0f0f0f) | ((v << 4) & 0xf0f0f0f0)
}

fn aes_nohw_mix_columns(batch: &mut AesNohwBatch) {
    // See https://eprint.iacr.org/2009/129.pdf, section 4.4 and appendix A.
    let a0 = batch.w[0];
    let a1 = batch.w[1];
    let a2 = batch.w[2];
    let a3 = batch.w[3];
    let a4 = batch.w[4];
    let a5 = batch.w[5];
    let a6 = batch.w[6];
    let a7 = batch.w[7];

    let r0 = aes_nohw_rotate_rows_down(a0);
    let a0_r0 = aes_nohw_xor(a0, r0);
    let r1 = aes_nohw_rotate_rows_down(a1);
    let a1_r1 = aes_nohw_xor(a1, r1);
    let r2 = aes_nohw_rotate_rows_down(a2);
    let a2_r2 = aes_nohw_xor(a2, r2);
    let r3 = aes_nohw_rotate_rows_down(a3);
    let a3_r3 = aes_nohw_xor(a3, r3);
    let r4 = aes_nohw_rotate_rows_down(a4);
    let a4_r4 = aes_nohw_xor(a4, r4);
    let r5 = aes_nohw_rotate_rows_down(a5);
    let a5_r5 = aes_nohw_xor(a5, r5);
    let r6 = aes_nohw_rotate_rows_down(a6);
    let a6_r6 = aes_nohw_xor(a6, r6);
    let r7 = aes_nohw_rotate_rows_down(a7);
    let a7_r7 = aes_nohw_xor(a7, r7);

    batch.w[0] = aes_nohw_xor(aes_nohw_xor(a7_r7, r0), aes_nohw_rotate_rows_twice(a0_r0));
    batch.w[1] =
        aes_nohw_xor(aes_nohw_xor(a0_r0, a7_r7), aes_nohw_xor(r1, aes_nohw_rotate_rows_twice(a1_r1)));
    batch.w[2] = aes_nohw_xor(aes_nohw_xor(a1_r1, r2), aes_nohw_rotate_rows_twice(a2_r2));
    batch.w[3] =
        aes_nohw_xor(aes_nohw_xor(a2_r2, a7_r7), aes_nohw_xor(r3, aes_nohw_rotate_rows_twice(a3_r3)));
    batch.w[4] =
        aes_nohw_xor(aes_nohw_xor(a3_r3, a7_r7), aes_nohw_xor(r4, aes_nohw_rotate_rows_twice(a4_r4)));
    batch.w[5] = aes_nohw_xor(aes_nohw_xor(a4_r4, r5), aes_nohw_rotate_rows_twice(a5_r5));
    batch.w[6] = aes_nohw_xor(aes_nohw_xor(a5_r5, r6), aes_nohw_rotate_rows_twice(a6_r6));
    batch.w[7] = aes_nohw_xor(aes_nohw_xor(a6_r6, r7), aes_nohw_rotate_rows_twice(a7_r7));
}

fn aes_nohw_inv_mix_columns(batch: &mut AesNohwBatch) {
    let a0 = batch.w[0];
    let a1 = batch.w[1];
    let a2 = batch.w[2];
    let a3 = batch.w[3];
    let a4 = batch.w[4];
    let a5 = batch.w[5];
    let a6 = batch.w[6];
    let a7 = batch.w[7];

    // bsaes-x86_64.pl describes the following decomposition of the inverse
    // MixColumns matrix, credited to Jussi Kivilinna. This gives a much simpler
    // multiplication.
    //
    // | 0e 0b 0d 09 |   | 02 03 01 01 |   | 05 00 04 00 |
    // | 09 0e 0b 0d | = | 01 02 03 01 | x | 00 05 00 04 |
    // | 0d 09 0e 0b |   | 01 01 02 03 |   | 04 00 05 00 |
    // | 0b 0d 09 0e |   | 03 01 01 02 |   | 00 04 00 05 |
    //
    // First, apply the [5 0 4 0] matrix. Multiplying by 4 in F_(2^8) is described
    // by the following bit equations:
    //
    //   b0 = a6
    //   b1 = a6 ^ a7
    //   b2 = a0 ^ a7
    //   b3 = a1 ^ a6
    //   b4 = a2 ^ a6 ^ a7
    //   b5 = a3 ^ a7
    //   b6 = a4
    //   b7 = a5
    //
    // Each coefficient is given by:
    //
    //   b_ij = 05·a_ij ⊕ 04·a_i(j+2) = 04·(a_ij ⊕ a_i(j+2)) ⊕ a_ij
    //
    // We combine the two equations below. Note a_i(j+2) is a row rotation.
    let a0_r0 = aes_nohw_xor(a0, aes_nohw_rotate_rows_twice(a0));
    let a1_r1 = aes_nohw_xor(a1, aes_nohw_rotate_rows_twice(a1));
    let a2_r2 = aes_nohw_xor(a2, aes_nohw_rotate_rows_twice(a2));
    let a3_r3 = aes_nohw_xor(a3, aes_nohw_rotate_rows_twice(a3));
    let a4_r4 = aes_nohw_xor(a4, aes_nohw_rotate_rows_twice(a4));
    let a5_r5 = aes_nohw_xor(a5, aes_nohw_rotate_rows_twice(a5));
    let a6_r6 = aes_nohw_xor(a6, aes_nohw_rotate_rows_twice(a6));
    let a7_r7 = aes_nohw_xor(a7, aes_nohw_rotate_rows_twice(a7));

    batch.w[0] = aes_nohw_xor(a0, a6_r6);
    batch.w[1] = aes_nohw_xor(a1, aes_nohw_xor(a6_r6, a7_r7));
    batch.w[2] = aes_nohw_xor(a2, aes_nohw_xor(a0_r0, a7_r7));
    batch.w[3] = aes_nohw_xor(a3, aes_nohw_xor(a1_r1, a6_r6));
    batch.w[4] = aes_nohw_xor(aes_nohw_xor(a4, a2_r2), aes_nohw_xor(a6_r6, a7_r7));
    batch.w[5] = aes_nohw_xor(a5, aes_nohw_xor(a3_r3, a7_r7));
    batch.w[6] = aes_nohw_xor(a6, a4_r4);
    batch.w[7] = aes_nohw_xor(a7, a5_r5);

    // Apply the [02 03 01 01] matrix, which is just MixColumns.
    aes_nohw_mix_columns(batch);
}

fn aes_nohw_encrypt_batch(key: &AesNohwSchedule, num_rounds: usize, batch: &mut AesNohwBatch) {
    aes_nohw_add_round_key(batch, &key.keys[0]);
    for i in 1..num_rounds {
        aes_nohw_sub_bytes(batch);
        aes_nohw_shift_rows(batch);
        aes_nohw_mix_columns(batch);
        aes_nohw_add_round_key(batch, &key.keys[i]);
    }
    aes_nohw_sub_bytes(batch);
    aes_nohw_shift_rows(batch);
    aes_nohw_add_round_key(batch, &key.keys[num_rounds]);
}

fn aes_nohw_decrypt_batch(key: &AesNohwSchedule, num_rounds: usize, batch: &mut AesNohwBatch) {
    aes_nohw_add_round_key(batch, &key.keys[num_rounds]);
    aes_nohw_inv_shift_rows(batch);
    aes_nohw_inv_sub_bytes(batch);
    for i in (1..num_rounds).rev() {
        aes_nohw_add_round_key(batch, &key.keys[i]);
        aes_nohw_inv_mix_columns(batch);
        aes_nohw_inv_shift_rows(batch);
        aes_nohw_inv_sub_bytes(batch);
    }
    aes_nohw_add_round_key(batch, &key.keys[0]);
}

// Key schedule.

// aes_nohw_set_round_key and aes_nohw_get_round_key stand in for the `memcpy`s
// between `key->rd_key + 4 * i` and a compact block in the C code.
fn aes_nohw_set_round_key(key: &mut AesKey, i: usize, block: &AesNohwBlock) {
    #[cfg(target_pointer_width = "64")]
    for j in 0..AES_NOHW_BLOCK_WORDS {
        key.rd_key[4 * i + 2 * j] = block[j] as u32;
        key.rd_key[4 * i + 2 * j + 1] = (block[j] >> 32) as u32;
    }
    #[cfg(target_pointer_width = "32")]
    key.rd_key[4 * i..4 * i + 4].copy_from_slice(block);
}

fn aes_nohw_get_round_key(block: &mut AesNohwBlock, key: &AesKey, i: usize) {
    #[cfg(target_pointer_width = "64")]
    for j in 0..AES_NOHW_BLOCK_WORDS {
        block[j] = key.rd_key[4 * i + 2 * j] as u64 | ((key.rd_key[4 * i + 2 * j + 1] as u64) << 32);
    }
    #[cfg(target_pointer_width = "32")]
    block.copy_from_slice(&key.rd_key[4 * i..4 * i + 4]);
}

fn aes_nohw_expand_round_keys(out: &mut AesNohwSchedule, key: &AesKey) {
    for i in 0..=key.rounds as usize {
        // Copy the round key into each block in the batch.
        for j in 0..AES_NOHW_BATCH_SIZE {
            let mut tmp: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
            aes_nohw_get_round_key(&mut tmp, key, i);
            aes_nohw_batch_set(&mut out.keys[i], &tmp, j);
        }
        aes_nohw_transpose(&mut out.keys[i]);
    }
}

const AES_NOHW_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

// aes_nohw_rcon_slice returns the `i`th group of `AES_NOHW_BATCH_SIZE` bits in
// `rcon`, stored in an `AesWord`.
#[inline(always)]
fn aes_nohw_rcon_slice(rcon: u8, i: usize) -> AesWord {
    let rcon = (rcon >> (i * AES_NOHW_BATCH_SIZE)) & ((1 << AES_NOHW_BATCH_SIZE) - 1);
    rcon as AesWord
}

fn aes_nohw_sub_block(out: &mut AesNohwBlock, input: &AesNohwBlock) {
    let mut batch = AesNohwBatch::ZERO;
    aes_nohw_batch_set(&mut batch, input, 0);
    aes_nohw_transpose(&mut batch);
    aes_nohw_sub_bytes(&mut batch);
    aes_nohw_transpose(&mut batch);
    aes_nohw_batch_get(&batch, out, 0);
}

fn aes_nohw_setup_key_128(key: &mut AesKey, input: &[u8; 16]) {
    key.rounds = 10;

    let mut block: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
    aes_nohw_compact_block(&mut block, input);
    aes_nohw_set_round_key(key, 0, &block);

    for i in 1..=10 {
        let mut sub: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
        aes_nohw_sub_block(&mut sub, &block);
        let rcon = AES_NOHW_RCON[i - 1];
        for j in 0..AES_NOHW_BLOCK_WORDS {
            // Incorporate `rcon` and the transformed word into the first word.
            block[j] = aes_nohw_xor(block[j], aes_nohw_rcon_slice(rcon, j));
            block[j] = aes_nohw_xor(block[j], aes_nohw_shift_right(aes_nohw_rotate_rows_down(sub[j]), 12));
            // Propagate to the remaining words. Note this is reordered from the usual
            // formulation to avoid needing masks.
            let v = block[j];
            block[j] = aes_nohw_xor(block[j], aes_nohw_shift_left(v, 4));
            block[j] = aes_nohw_xor(block[j], aes_nohw_shift_left(v, 8));
            block[j] = aes_nohw_xor(block[j], aes_nohw_shift_left(v, 12));
        }
        aes_nohw_set_round_key(key, i, &block);
    }
}

fn aes_nohw_setup_key_192(key: &mut AesKey, input: &[u8; 24]) {
    key.rounds = 12;

    let mut storage1: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
    let mut storage2: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
    let (mut block1, mut block2) = (&mut storage1, &mut storage2);

    // AES-192's key schedule is complex because each key schedule iteration
    // produces six words, but we compute on blocks and each block is four words.
    // We maintain a sliding window of two blocks, filled to 1.5 blocks at a time.
    // We loop below every three blocks or two key schedule iterations.
    //
    // On entry to the loop, `block1` and the first half of `block2` contain the
    // previous key schedule iteration. `block1` has been written to `key`, but
    // `block2` has not as it is incomplete.
    aes_nohw_compact_block(block1, block16(input, 0));
    aes_nohw_set_round_key(key, 0, block1);

    let mut half_block = [0u8; 16];
    half_block[..8].copy_from_slice(&input[16..]);
    aes_nohw_compact_block(block2, &half_block);

    for i in 0..4 {
        let mut sub: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
        aes_nohw_sub_block(&mut sub, block2);
        let mut rcon = AES_NOHW_RCON[2 * i];
        for j in 0..AES_NOHW_BLOCK_WORDS {
            // Compute the first two words of the next key schedule iteration, which
            // go in the second half of `block2`. The first two words of the previous
            // iteration are in the first half of `block1`. Apply `rcon` here too
            // because the shifts match.
            block2[j] = aes_nohw_or(
                block2[j],
                aes_nohw_shift_left(aes_nohw_xor(block1[j], aes_nohw_rcon_slice(rcon, j)), 8),
            );
            // Incorporate the transformed word and propagate. Note the last word of
            // the previous iteration corresponds to the second word of `copy`. This
            // is incorporated into the first word of the next iteration, or the third
            // word of `block2`.
            block2[j] = aes_nohw_xor(
                block2[j],
                aes_nohw_and(
                    aes_nohw_shift_left(aes_nohw_rotate_rows_down(sub[j]), 4),
                    AES_NOHW_COL2_MASK,
                ),
            );
            block2[j] = aes_nohw_xor(
                block2[j],
                aes_nohw_and(aes_nohw_shift_left(block2[j], 4), AES_NOHW_COL3_MASK),
            );

            // Compute the remaining four words, which fill `block1`. Begin by moving
            // the corresponding words of the previous iteration: the second half of
            // `block1` and the first half of `block2`.
            block1[j] = aes_nohw_shift_right(block1[j], 8);
            block1[j] = aes_nohw_or(block1[j], aes_nohw_shift_left(block2[j], 8));
            // Incorporate the second word, computed previously in `block2`, and
            // propagate.
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_shift_right(block2[j], 12));
            let v = block1[j];
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_shift_left(v, 4));
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_shift_left(v, 8));
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_shift_left(v, 12));
        }

        // This completes two round keys. Note half of `block2` was computed in the
        // previous loop iteration but was not yet output.
        aes_nohw_set_round_key(key, 3 * i + 1, block2);
        aes_nohw_set_round_key(key, 3 * i + 2, block1);

        aes_nohw_sub_block(&mut sub, block1);
        rcon = AES_NOHW_RCON[2 * i + 1];
        for j in 0..AES_NOHW_BLOCK_WORDS {
            // Compute the first four words of the next key schedule iteration in
            // `block2`. Begin by moving the corresponding words of the previous
            // iteration: the second half of `block2` and the first half of `block1`.
            block2[j] = aes_nohw_shift_right(block2[j], 8);
            block2[j] = aes_nohw_or(block2[j], aes_nohw_shift_left(block1[j], 8));
            // Incorporate rcon and the transformed word. Note the last word of the
            // previous iteration corresponds to the last word of `copy`.
            block2[j] = aes_nohw_xor(block2[j], aes_nohw_rcon_slice(rcon, j));
            block2[j] =
                aes_nohw_xor(block2[j], aes_nohw_shift_right(aes_nohw_rotate_rows_down(sub[j]), 12));
            // Propagate to the remaining words.
            let v = block2[j];
            block2[j] = aes_nohw_xor(block2[j], aes_nohw_shift_left(v, 4));
            block2[j] = aes_nohw_xor(block2[j], aes_nohw_shift_left(v, 8));
            block2[j] = aes_nohw_xor(block2[j], aes_nohw_shift_left(v, 12));

            // Compute the last two words, which go in the first half of `block1`. The
            // last two words of the previous iteration are in the second half of
            // `block1`.
            block1[j] = aes_nohw_shift_right(block1[j], 8);
            // Propagate blocks and mask off the excess.
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_shift_right(block2[j], 12));
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_shift_left(block1[j], 4));
            block1[j] = aes_nohw_and(block1[j], AES_NOHW_COL01_MASK);
        }

        // `block2` has a complete round key. `block1` will be completed in the next
        // iteration.
        aes_nohw_set_round_key(key, 3 * i + 3, block2);

        // Swap blocks to restore the invariant.
        core::mem::swap(&mut block1, &mut block2);
    }
}

fn aes_nohw_setup_key_256(key: &mut AesKey, input: &[u8; 32]) {
    key.rounds = 14;

    // Each key schedule iteration produces two round keys.
    let mut block1: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
    let mut block2: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
    aes_nohw_compact_block(&mut block1, block16(input, 0));
    aes_nohw_set_round_key(key, 0, &block1);

    aes_nohw_compact_block(&mut block2, block16(input, 16));
    aes_nohw_set_round_key(key, 1, &block2);

    for i in (2..=14).step_by(2) {
        let mut sub: AesNohwBlock = [0; AES_NOHW_BLOCK_WORDS];
        aes_nohw_sub_block(&mut sub, &block2);
        let rcon = AES_NOHW_RCON[i / 2 - 1];
        for j in 0..AES_NOHW_BLOCK_WORDS {
            // Incorporate `rcon` and the transformed word into the first word.
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_rcon_slice(rcon, j));
            block1[j] =
                aes_nohw_xor(block1[j], aes_nohw_shift_right(aes_nohw_rotate_rows_down(sub[j]), 12));
            // Propagate to the remaining words.
            let v = block1[j];
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_shift_left(v, 4));
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_shift_left(v, 8));
            block1[j] = aes_nohw_xor(block1[j], aes_nohw_shift_left(v, 12));
        }
        aes_nohw_set_round_key(key, i, &block1);

        if i == 14 {
            break;
        }

        aes_nohw_sub_block(&mut sub, &block1);
        for j in 0..AES_NOHW_BLOCK_WORDS {
            // Incorporate the transformed word into the first word.
            block2[j] = aes_nohw_xor(block2[j], aes_nohw_shift_right(sub[j], 12));
            // Propagate to the remaining words.
            let v = block2[j];
            block2[j] = aes_nohw_xor(block2[j], aes_nohw_shift_left(v, 4));
            block2[j] = aes_nohw_xor(block2[j], aes_nohw_shift_left(v, 8));
            block2[j] = aes_nohw_xor(block2[j], aes_nohw_shift_left(v, 12));
        }
        aes_nohw_set_round_key(key, i + 1, &block2);
    }
}

// External API.
//
// In the C code `in` and `out` may be the same buffer. The single-block
// functions read all of `input` before writing `out`, so an in-place caller
// passes a copy of the block. The bulk functions take one `inout` buffer.

/// aes_nohw_set_encrypt_key configures `aeskey` with `key`, which must be 16,
/// 24, or 32 bytes. It returns true on success and false if the length is not
/// a valid AES key size. (The C function returns zero on success and one on
/// error, and takes the key length as a separate bit count.)
pub(super) fn aes_nohw_set_encrypt_key(key: &[u8], aeskey: &mut AesKey) -> bool {
    if let Ok(key) = <&[u8; 16]>::try_from(key) {
        aes_nohw_setup_key_128(aeskey, key);
        return true;
    }
    if let Ok(key) = <&[u8; 24]>::try_from(key) {
        aes_nohw_setup_key_192(aeskey, key);
        return true;
    }
    if let Ok(key) = <&[u8; 32]>::try_from(key) {
        aes_nohw_setup_key_256(aeskey, key);
        return true;
    }
    false
}

/// aes_nohw_set_decrypt_key behaves like `aes_nohw_set_encrypt_key`: this
/// implementation uses the same key schedule in both directions.
pub(super) fn aes_nohw_set_decrypt_key(key: &[u8], aeskey: &mut AesKey) -> bool {
    aes_nohw_set_encrypt_key(key, aeskey)
}

pub(super) fn aes_nohw_encrypt(input: &[u8; 16], out: &mut [u8; 16], key: &AesKey) {
    let mut sched = AesNohwSchedule::ZERO;
    aes_nohw_expand_round_keys(&mut sched, key);
    let mut batch = AesNohwBatch::ZERO;
    aes_nohw_to_batch(&mut batch, input, /*num_blocks=*/ 1);
    aes_nohw_encrypt_batch(&sched, key.rounds as usize, &mut batch);
    aes_nohw_from_batch(out, /*num_blocks=*/ 1, &batch);
}

pub(super) fn aes_nohw_decrypt(input: &[u8; 16], out: &mut [u8; 16], key: &AesKey) {
    let mut sched = AesNohwSchedule::ZERO;
    aes_nohw_expand_round_keys(&mut sched, key);
    let mut batch = AesNohwBatch::ZERO;
    aes_nohw_to_batch(&mut batch, input, /*num_blocks=*/ 1);
    aes_nohw_decrypt_batch(&sched, key.rounds as usize, &mut batch);
    aes_nohw_from_batch(out, /*num_blocks=*/ 1, &batch);
}

// aes_nohw_xor_block sets `out` to `out` XOR `b`. (Every C caller either passes
// `out` as one of the two operands or, in CTR mode, may do so.)
#[inline(always)]
fn aes_nohw_xor_block(out: &mut [u8; 16], b: &[u8; 16]) {
    for i in (0..16).step_by(core::mem::size_of::<AesWord>()) {
        let mut x = aes_nohw_load_word(&out[i..]);
        let y = aes_nohw_load_word(&b[i..]);
        x = aes_nohw_xor(x, y);
        aes_nohw_store_word(&mut out[i..], x);
    }
}

/// aes_nohw_ctr32_encrypt_blocks encrypts the first `blocks` blocks of `inout`
/// in place in CTR mode. Only the low 32 bits of the counter are incremented,
/// wrapping around.
pub(super) fn aes_nohw_ctr32_encrypt_blocks(
    mut inout: &mut [u8],
    mut blocks: usize,
    key: &AesKey,
    ivec: &[u8; 16],
) {
    if blocks == 0 {
        return;
    }

    let mut sched = AesNohwSchedule::ZERO;
    aes_nohw_expand_round_keys(&mut sched, key);

    // Make `AES_NOHW_BATCH_SIZE` copies of `ivec`.
    let mut ivs = [0u8; AES_NOHW_BATCH_SIZE * 16];
    let mut enc_ivs = [0u8; AES_NOHW_BATCH_SIZE * 16];
    for i in 0..AES_NOHW_BATCH_SIZE {
        ivs[16 * i..16 * i + 16].copy_from_slice(ivec);
    }

    let mut ctr = crypto_load_u32_be(&ivs[12..]);
    loop {
        // Update counters.
        for i in 0..AES_NOHW_BATCH_SIZE {
            crypto_store_u32_be(&mut ivs[16 * i + 12..], ctr.wrapping_add(i as u32));
        }

        let todo = if blocks >= AES_NOHW_BATCH_SIZE { AES_NOHW_BATCH_SIZE } else { blocks };
        let mut batch = AesNohwBatch::ZERO;
        aes_nohw_to_batch(&mut batch, &ivs, todo);
        aes_nohw_encrypt_batch(&sched, key.rounds as usize, &mut batch);
        aes_nohw_from_batch(&mut enc_ivs, todo, &batch);

        for i in 0..todo {
            aes_nohw_xor_block(block16_mut(inout, 16 * i), block16(&enc_ivs, 16 * i));
        }

        blocks -= todo;
        if blocks == 0 {
            break;
        }

        inout = &mut inout[16 * AES_NOHW_BATCH_SIZE..];
        ctr = ctr.wrapping_add(AES_NOHW_BATCH_SIZE as u32);
    }
}

/// aes_nohw_cbc_encrypt encrypts (or, if `enc` is false, decrypts) `inout` in
/// place in CBC mode. `inout.len()` must be a multiple of the block size. The
/// IV is updated on return.
pub(super) fn aes_nohw_cbc_encrypt(mut inout: &mut [u8], key: &AesKey, ivec: &mut [u8; 16], enc: bool) {
    debug_assert!(inout.len() % 16 == 0);
    let mut blocks = inout.len() / 16;
    if blocks == 0 {
        return;
    }

    let mut sched = AesNohwSchedule::ZERO;
    aes_nohw_expand_round_keys(&mut sched, key);
    let mut iv = *ivec;

    if enc {
        // CBC encryption is not parallelizable.
        while blocks > 0 {
            aes_nohw_xor_block(&mut iv, block16(inout, 0));

            let mut batch = AesNohwBatch::ZERO;
            aes_nohw_to_batch(&mut batch, &iv, /*num_blocks=*/ 1);
            aes_nohw_encrypt_batch(&sched, key.rounds as usize, &mut batch);
            aes_nohw_from_batch(inout, /*num_blocks=*/ 1, &batch);

            iv = *block16(inout, 0);

            inout = &mut inout[16..];
            blocks -= 1;
        }
        *ivec = iv;
        return;
    }

    loop {
        let todo = if blocks >= AES_NOHW_BATCH_SIZE { AES_NOHW_BATCH_SIZE } else { blocks };
        // Make a copy of the input so we can decrypt in-place.
        let mut copy = [0u8; AES_NOHW_BATCH_SIZE * 16];
        copy[..todo * 16].copy_from_slice(&inout[..todo * 16]);

        let mut batch = AesNohwBatch::ZERO;
        aes_nohw_to_batch(&mut batch, inout, todo);
        aes_nohw_decrypt_batch(&sched, key.rounds as usize, &mut batch);
        aes_nohw_from_batch(inout, todo, &batch);

        aes_nohw_xor_block(block16_mut(inout, 0), &iv);
        for i in 1..todo {
            aes_nohw_xor_block(block16_mut(inout, 16 * i), block16(&copy, 16 * (i - 1)));
        }

        // Save the last block as the IV.
        iv = *block16(&copy, 16 * (todo - 1));

        blocks -= todo;
        if blocks == 0 {
            break;
        }

        inout = &mut inout[16 * AES_NOHW_BATCH_SIZE..];
    }

    *ivec = iv;
}
