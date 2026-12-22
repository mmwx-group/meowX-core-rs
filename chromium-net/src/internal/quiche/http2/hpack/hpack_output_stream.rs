// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/hpack_output_stream.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// An HpackOutputStream handles all the low-level details of encoding
/// header fields.
#[derive(Debug, Default)]
pub struct HpackOutputStream {
    /// The internal bit buffer.
    pub(super) buffer: Vec<u8>,
    /// If 0, the buffer ends on a byte boundary. If non-zero, the buffer
    /// ends on the nth most significant bit. Guaranteed to be < 8.
    pub(super) bit_offset: usize,
}

impl HpackOutputStream {
    /// Appends the lower |bit_size| bits of |bits| to the internal buffer.
    ///
    /// |bit_size| must be > 0 and <= 8. |bits| must not have any bits
    /// set other than the lower |bit_size| bits.
    pub fn append_bits(&mut self, bits: u8, bit_size: usize) {
        let new_bit_offset = self.bit_offset + bit_size;
        if self.bit_offset == 0 {
            // Buffer ends on a byte boundary.
            self.buffer.push(bits << (8 - bit_size));
        } else if new_bit_offset <= 8 {
            // Buffer does not end on a byte boundary but the given bits fit
            // in the remainder of the last byte.
            *self.buffer.last_mut().unwrap() |= bits << (8 - new_bit_offset);
        } else {
            // Buffer does not end on a byte boundary and the given bits do
            // not fit in the remainder of the last byte.
            *self.buffer.last_mut().unwrap() |= bits >> (new_bit_offset - 8);
            self.buffer.push(bits << (16 - new_bit_offset));
        }
        self.bit_offset = new_bit_offset % 8;
    }

    /// Simply forwards to append_bits(prefix.bits, prefix.bit_size).
    pub fn append_prefix(&mut self, prefix: HpackPrefix) {
        self.append_bits(prefix.bits, prefix.bit_size);
    }

    /// Directly appends |value|.
    pub fn append_bytes(&mut self, value: &[u8]) {
        self.buffer.extend_from_slice(value);
    }

    /// Appends the given integer using the representation described in
    /// 6.1. If the internal buffer ends on a byte boundary, the prefix
    /// length N is taken to be 8; otherwise, it is taken to be the
    /// number of bits to the next byte boundary.
    ///
    /// It is guaranteed that the internal buffer will end on a byte
    /// boundary after this function is called.
    pub fn append_uint32(&mut self, mut i: u32) {
        // The algorithm below is adapted from the pseudocode in 6.1.
        let n = 8 - self.bit_offset;
        let max_first_byte = ((1u32 << n) - 1) as u8;
        if i < max_first_byte as u32 {
            self.append_bits(i as u8, n);
        } else {
            self.append_bits(max_first_byte, n);
            i -= max_first_byte as u32;
            while i & !0x7f != 0 {
                self.buffer.push((i & 0x7f) as u8 | 0x80);
                i >>= 7;
            }
            self.append_bits(i as u8, 8);
        }
    }

    /// Return the internal buffer. |bit_offset| needs to be zero.
    pub fn mutable_string(&mut self) -> &mut Vec<u8> {
        &mut self.buffer
    }

    /// Returns the internal buffer as a string, then resets state.
    pub fn take_string(&mut self) -> Vec<u8> {
        let out = std::mem::take(&mut self.buffer);
        self.bit_offset = 0;
        out
    }

    /// Returns up to |max_size| bytes of the internal buffer. Resets
    /// internal state with the overflow.
    pub fn bounded_take_string(&mut self, max_size: usize) -> Vec<u8> {
        if self.buffer.len() > max_size {
            // Save off overflow bytes to temporary string (causes a copy).
            let overflow = self.buffer[max_size..].to_vec();
            // Resize buffer down to the given limit.
            self.buffer.truncate(max_size);
            // Give buffer to output string and reset state with the overflow.
            return std::mem::replace(&mut self.buffer, overflow);
        }
        self.take_string()
    }

    /// Size in bytes of stream's internal buffer.
    pub fn size(&self) -> usize {
        self.buffer.len()
    }
}
