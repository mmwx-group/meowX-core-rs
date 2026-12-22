// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/huffman/hpack_huffman_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

pub(super) const HUFFMAN_CODE_BIT_COUNT: usize = 32;
pub(super) const HUFFMAN_ACCUMULATOR_BIT_COUNT: usize = 64;
pub(super) const EXTRA_ACCUMULATOR_BIT_COUNT: usize =
    HUFFMAN_ACCUMULATOR_BIT_COUNT - HUFFMAN_CODE_BIT_COUNT;

#[derive(Clone, Copy, Debug)]
pub(super) struct PrefixInfo {
    pub(super) first_code: u32,
    pub(super) code_length: u16,
    pub(super) first_canonical: u16,
}

impl PrefixInfo {
    pub(super) fn decode_to_canonical(self, bits: u32) -> u32 {
        let ordinal_in_length = bits.wrapping_sub(self.first_code)
            >> (HUFFMAN_CODE_BIT_COUNT - self.code_length as usize);
        self.first_canonical as u32 + ordinal_in_length
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HuffmanBitBuffer {
    pub(super) accumulator: u64,
    pub(super) count: usize,
}

impl HuffmanBitBuffer {
    pub fn reset(&mut self) {
        self.accumulator = 0;
        self.count = 0;
    }

    /// Add as many whole bytes to the accumulator as possible, returning the
    /// number of bytes added.
    pub fn append_bytes(&mut self, input: &[u8]) -> usize {
        let mut free_count = self.free_count();
        let bytes_available = input.len();
        if free_count < 8 || bytes_available == 0 {
            return 0;
        }
        let mut bytes_used = 0;
        loop {
            let octet = input[bytes_used] as u64;
            free_count -= 8;
            self.accumulator |= octet << free_count;
            bytes_used += 1;
            if free_count < 8 || bytes_used == bytes_available {
                break;
            }
        }
        self.count += bytes_used * 8;
        bytes_used
    }

    pub(super) fn free_count(&self) -> usize {
        HUFFMAN_ACCUMULATOR_BIT_COUNT - self.count
    }

    /// Remove the first |length| bits of the accumulator.
    pub fn consume_bits(&mut self, length: usize) {
        self.accumulator <<= length;
        self.count -= length;
    }

    /// Are the contents valid for the end of a Huffman encoded string? The RFC
    /// states that EOS (end-of-string) symbol must not be explicitly encoded in
    /// the bit stream, but any unused bits in the final byte must be set to the
    /// prefix of the EOS symbol, which is all 1 bits. So there can be at most 7
    /// such bits.
    pub fn input_properly_terminated(&self) -> bool {
        if self.count < 8 {
            if self.count == 0 {
                return true;
            }
            let expected = !(!0u64 >> self.count);
            return self.accumulator == expected;
        }
        false
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HpackHuffmanDecoder {
    pub(super) bit_buffer: HuffmanBitBuffer,
}

impl HpackHuffmanDecoder {
    /// Prepare for decoding a new Huffman encoded string.
    pub fn reset(&mut self) {
        self.bit_buffer.reset();
    }

    /// Is what remains in the bit_buffer valid at the end of an encoded string?
    pub fn input_properly_terminated(&self) -> bool {
        self.bit_buffer.input_properly_terminated()
    }

    /// Decode the portion of a HPACK Huffman encoded string that is in |input|,
    /// appending the decoded symbols into |*output|. Returns true if no error
    /// has been detected so far.
    /// hpack_huffman_decoder_optimizations defaults to false, selecting DecodeOld.
    pub fn decode(&mut self, mut input: &[u8], output: &mut Vec<u8>) -> bool {
        let b = &mut self.bit_buffer;
        input = &input[b.append_bytes(input)..];
        loop {
            if b.count >= 7 {
                let short_code = (b.accumulator >> (HUFFMAN_ACCUMULATOR_BIT_COUNT - 7)) as u8;
                if (short_code as usize) < SHORT_CODE_TABLE_OLD.len() {
                    let info = SHORT_CODE_TABLE_OLD[short_code as usize];
                    b.consume_bits(info.length as usize);
                    output.push(info.symbol);
                    continue;
                }
            } else {
                let bytes_used = b.append_bytes(input);
                if bytes_used > 0 {
                    input = &input[bytes_used..];
                    continue;
                }
            }
            let code_prefix = (b.accumulator >> EXTRA_ACCUMULATOR_BIT_COUNT) as u32;
            let prefix_info = prefix_to_info(code_prefix);
            if prefix_info.code_length as usize <= b.count {
                let canonical = prefix_info.decode_to_canonical(code_prefix);
                if canonical < 256 {
                    output.push(CANONICAL_TO_SYMBOL[canonical as usize]);
                    b.consume_bits(prefix_info.code_length as usize);
                    continue;
                }
                return false; // explicit EOS
            }
            let bytes_used = b.append_bytes(input);
            if bytes_used == 0 {
                return true;
            }
            input = &input[bytes_used..];
        }
    }
}
