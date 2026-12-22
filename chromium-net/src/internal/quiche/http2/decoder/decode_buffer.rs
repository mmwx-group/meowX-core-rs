// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/decode_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

/// DecodeBuffer is a non-owning cursor. Like DecodeBuffer in QUICHE its
/// fixed-width accessors are used after the corresponding length checks.
#[derive(Debug)]
pub struct DecodeBuffer<'a> {
    pub(super) data: &'a [u8],
    pub(super) offset: usize,
}

impl<'a> DecodeBuffer<'a> {
    pub fn new(data: &'a [u8]) -> DecodeBuffer<'a> {
        DecodeBuffer { data, offset: 0 }
    }
    pub fn empty(&self) -> bool {
        self.offset >= self.data.len()
    }
    pub fn has_data(&self) -> bool {
        self.offset < self.data.len()
    }
    pub fn remaining(&self) -> usize {
        self.data.len() - self.offset
    }
    pub fn offset(&self) -> usize {
        self.offset
    }
    pub fn full_size(&self) -> usize {
        self.data.len()
    }

    pub fn min_length_remaining(&self, length: usize) -> usize {
        let n = self.remaining();
        if n < length {
            return n;
        }
        length
    }

    pub fn cursor(&self) -> &'a [u8] {
        &self.data[self.offset..]
    }
    pub fn advance_cursor(&mut self, n: usize) {
        self.offset += n;
    }

    pub fn decode_char(&mut self) -> u8 {
        let b = self.data[self.offset];
        self.offset += 1;
        b
    }

    pub fn decode_uint8(&mut self) -> u8 {
        self.decode_char()
    }

    pub fn decode_uint16(&mut self) -> u16 {
        let b1 = self.decode_uint8();
        let b2 = self.decode_uint8();
        (b1 as u16) << 8 | b2 as u16
    }

    pub fn decode_uint24(&mut self) -> u32 {
        let b1 = self.decode_uint8();
        let b2 = self.decode_uint8();
        let b3 = self.decode_uint8();
        (b1 as u32) << 16 | (b2 as u32) << 8 | b3 as u32
    }

    pub fn decode_uint31(&mut self) -> u32 {
        let b1 = self.decode_uint8() & 0x7f;
        let b2 = self.decode_uint8();
        let b3 = self.decode_uint8();
        let b4 = self.decode_uint8();
        (b1 as u32) << 24 | (b2 as u32) << 16 | (b3 as u32) << 8 | b4 as u32
    }

    pub fn decode_uint32(&mut self) -> u32 {
        let b1 = self.decode_uint8();
        let b2 = self.decode_uint8();
        let b3 = self.decode_uint8();
        let b4 = self.decode_uint8();
        (b1 as u32) << 24 | (b2 as u32) << 16 | (b3 as u32) << 8 | b4 as u32
    }

    /// A view of at most `subset_len` bytes that stops at this frame. The
    /// base buffer is advanced by the bytes actually read when the subset
    /// goes out of scope (DecodeBufferSubset's destructor in QUICHE).
    pub fn subset<'b>(&'b mut self, subset_len: usize) -> DecodeBufferSubset<'a, 'b> {
        let subset_len = self.min_length_remaining(subset_len);
        DecodeBufferSubset { buffer: DecodeBuffer::new(&self.cursor()[..subset_len]), base_buffer: self }
    }
}

pub struct DecodeBufferSubset<'a, 'b> {
    buffer: DecodeBuffer<'a>,
    base_buffer: &'b mut DecodeBuffer<'a>,
}

impl<'a, 'b> DecodeBufferSubset<'a, 'b> {
    /// commit ends the decoding scope explicitly; dropping the subset does the same.
    pub fn commit(self) {}
}

impl<'a, 'b> std::ops::Deref for DecodeBufferSubset<'a, 'b> {
    type Target = DecodeBuffer<'a>;
    fn deref(&self) -> &DecodeBuffer<'a> {
        &self.buffer
    }
}

impl<'a, 'b> std::ops::DerefMut for DecodeBufferSubset<'a, 'b> {
    fn deref_mut(&mut self) -> &mut DecodeBuffer<'a> {
        &mut self.buffer
    }
}

impl<'a, 'b> Drop for DecodeBufferSubset<'a, 'b> {
    /// A subset only consumes bytes actually read from it.
    fn drop(&mut self) {
        let offset = self.buffer.offset();
        self.base_buffer.advance_cursor(offset);
    }
}
