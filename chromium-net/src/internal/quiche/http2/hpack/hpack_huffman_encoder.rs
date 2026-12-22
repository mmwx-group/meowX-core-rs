// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/huffman/hpack_huffman_encoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// Returns the size of the Huffman encoding of |plain|, which may be greater
/// than plain.len().
pub fn huffman_size(plain: &[u8]) -> usize {
    let mut bits: u64 = 0;
    for &c in plain {
        bits += HUFFMAN_CODE_LENGTHS[c as usize] as u64;
    }
    let result = (bits + 7) / 8;
    if result > u32::MAX as u64 {
        return plain.len();
    }
    result as usize
}

/// Encode the plain text string |input| with the Huffman encoding defined in
/// the HPACK RFC, 7541. |encoded_size| is used to pre-allocate storage and it
/// should be the value returned by huffman_size(). Appends the result to
/// |*output|.
/// huffman_encode follows the default path of this revision.
/// hpack_huffman_encoder_64bit_accumulator defaults to false.
pub fn huffman_encode(input: &[u8], encoded_size: usize, output: &mut Vec<u8>) {
    let original_size = output.len();
    let final_size = original_size + encoded_size;
    // Reserve an extra four bytes to avoid accessing unallocated memory (even
    // though it would only be OR'd with zeros and thus not modified).
    output.resize(final_size + 4, 0);
    let first = &mut output[original_size..];
    let mut bit_counter: usize = 0;
    for &c in input {
        // Align the Huffman code to byte boundaries as it needs to be written.
        // The longest Huffman code is 30 bits long, and it can be shifted by up to
        // 7 bits, requiring 37 bits in total. The most significant 25 bits and
        // least significant 2 bits of |code| are always zero.
        let code = (HUFFMAN_LEFT_CODES[c as usize] as u64) << (8 - bit_counter % 8);
        // The byte where the first bit of |code| needs to be written.
        let current = &mut first[bit_counter / 8..];
        bit_counter += HUFFMAN_CODE_LENGTHS[c as usize] as usize;
        current[0] |= (code >> 32) as u8;
        // Do not check if this write is zero before executing it, because with
        // uniformly random shifts and an ideal random input distribution
        // corresponding to the Huffman tree it would only be zero in 29% of the
        // cases.
        current[1] |= (code >> 24) as u8;
        // Continue to next input character if there is nothing else to write.
        // (If next byte is zero, then rest must also be zero.)
        if code & 0xff0000 == 0 {
            continue;
        }
        current[2] |= (code >> 16) as u8;
        // Continue to next input character if there is nothing else to write.
        // (If next byte is zero, then rest must also be zero.)
        if code & 0xff00 == 0 {
            continue;
        }
        current[3] |= (code >> 8) as u8;
        // Do not check if this write is zero, because the check would probably be
        // as expensive as the write.
        current[4] |= code as u8;
    }
    // EOF padding.
    if bit_counter % 8 != 0 {
        first[encoded_size - 1] |= 0xffu8 >> (bit_counter & 7);
    }
    output.truncate(final_size);
}
