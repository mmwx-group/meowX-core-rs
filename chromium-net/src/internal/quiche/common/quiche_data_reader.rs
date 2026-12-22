// Copyright (c) 2020 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/quiche_data_reader.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

/// DataReader is QuicheDataReader in NETWORK_BYTE_ORDER. Fixed-length reads
/// exhaust the input on failure. An incomplete VarInt62 leaves the cursor alone.
///
/// The reader borrows its input; the pieces it hands out borrow the same
/// input and outlive the reader. Sizes and positions are `usize` (size_t in
/// QUICHE), so the negative arguments the Go baseline rejects cannot be
/// expressed. Results are written through `&mut` parameters as in QUICHE,
/// because a failed read must leave the caller's value as documented per method.
#[derive(Clone, Debug)]
pub struct DataReader<'a> {
    pub(super) data: &'a [u8],
    pub(super) pos: usize,
}

impl<'a> DataReader<'a> {
    pub fn new(data: &'a [u8]) -> DataReader<'a> {
        DataReader { data, pos: 0 }
    }

    pub fn read_uint8(&mut self, result: &mut u8) -> bool {
        let mut data = [0u8; 1];
        if !self.read_bytes(&mut data) {
            return false;
        }
        *result = data[0];
        true
    }

    pub fn read_uint16(&mut self, result: &mut u16) -> bool {
        let mut data = [0u8; 2];
        if !self.read_bytes(&mut data) {
            return false;
        }
        *result = u16::from_be_bytes(data);
        true
    }

    pub fn read_uint24(&mut self, result: &mut u32) -> bool {
        *result = 0;
        let mut data = [0u8; 4];
        if !self.read_bytes(&mut data[1..]) {
            return false;
        }
        *result = u32::from_be_bytes(data);
        true
    }

    pub fn read_uint32(&mut self, result: &mut u32) -> bool {
        let mut data = [0u8; 4];
        if !self.read_bytes(&mut data) {
            return false;
        }
        *result = u32::from_be_bytes(data);
        true
    }

    pub fn read_uint64(&mut self, result: &mut u64) -> bool {
        let mut data = [0u8; 8];
        if !self.read_bytes(&mut data) {
            return false;
        }
        *result = u64::from_be_bytes(data);
        true
    }

    pub fn read_bytes_to_uint64(&mut self, num_bytes: usize, result: &mut u64) -> bool {
        *result = 0;
        let mut data = [0u8; 8];
        if num_bytes > data.len() {
            return false;
        }
        let start = data.len() - num_bytes;
        if !self.read_bytes(&mut data[start..]) {
            return false;
        }
        *result = u64::from_be_bytes(data);
        true
    }

    pub fn read_string_piece16(&mut self, result: &mut &'a [u8]) -> bool {
        let mut result_len: u16 = 0;
        if !self.read_uint16(&mut result_len) {
            return false;
        }
        self.read_string_piece(result, result_len as u64)
    }

    pub fn read_string_piece8(&mut self, result: &mut &'a [u8]) -> bool {
        let mut result_len: u8 = 0;
        if !self.read_uint8(&mut result_len) {
            return false;
        }
        self.read_string_piece(result, result_len as u64)
    }

    pub fn read_string_piece(&mut self, result: &mut &'a [u8], size: u64) -> bool {
        if !self.can_read(size) {
            self.on_failure();
            return false;
        }
        let end = self.pos + size as usize;
        *result = &self.data[self.pos..end];
        self.pos = end;
        true
    }

    pub fn read_at_most(&mut self, size: usize) -> &'a [u8] {
        let mut actual_size = size;
        if actual_size > self.bytes_remaining() {
            actual_size = self.bytes_remaining();
        }
        let result = &self.data[self.pos..self.pos + actual_size];
        self.advance_pos(actual_size);
        result
    }

    pub fn read_tag(&mut self, tag: &mut u32) -> bool {
        let mut data = [0u8; 4];
        if !self.read_bytes(&mut data) {
            return false;
        }
        // QUIC tags use the native byte layout of the little-endian reference.
        *tag = u32::from_le_bytes(data);
        true
    }

    pub fn peek_var_int62_length(&self) -> usize {
        let next = &self.data[self.pos..];
        if self.bytes_remaining() == 0 {
            return 0;
        }
        1 << ((next[0] & 0b11000000) >> 6)
    }

    pub fn read_var_int62(&mut self, result: &mut u64) -> bool {
        let remaining = self.bytes_remaining();
        let next = &self.data[self.pos..];
        if remaining != 0 {
            match next[0] & 0xc0 {
                0xc0 => {
                    if remaining >= 8 {
                        *result = (((next[0] & 0x3f) as u64) << 56)
                            + ((next[1] as u64) << 48)
                            + ((next[2] as u64) << 40)
                            + ((next[3] as u64) << 32)
                            + ((next[4] as u64) << 24)
                            + ((next[5] as u64) << 16)
                            + ((next[6] as u64) << 8)
                            + (next[7] as u64);
                        self.advance_pos(8);
                        return true;
                    }
                    return false;
                }
                0x80 => {
                    if remaining >= 4 {
                        *result = (((next[0] & 0x3f) as u64) << 24)
                            + ((next[1] as u64) << 16)
                            + ((next[2] as u64) << 8)
                            + (next[3] as u64);
                        self.advance_pos(4);
                        return true;
                    }
                    return false;
                }
                0x40 => {
                    if remaining >= 2 {
                        *result = (((next[0] & 0x3f) as u64) << 8) + (next[1] as u64);
                        self.advance_pos(2);
                        return true;
                    }
                    return false;
                }
                0x00 => {
                    *result = (next[0] & 0x3f) as u64;
                    self.advance_pos(1);
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    pub fn read_string_piece_var_int62(&mut self, result: &mut &'a [u8]) -> bool {
        let mut result_length: u64 = 0;
        if !self.read_var_int62(&mut result_length) {
            return false;
        }
        self.read_string_piece(result, result_length)
    }

    pub fn read_remaining_payload(&mut self) -> &'a [u8] {
        let payload = self.peek_remaining_payload();
        self.pos = self.data.len();
        payload
    }

    pub fn peek_remaining_payload(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    pub fn full_payload(&self) -> &'a [u8] {
        self.data
    }

    pub fn previously_read_payload(&self) -> &'a [u8] {
        &self.data[..self.pos]
    }

    pub fn read_bytes(&mut self, result: &mut [u8]) -> bool {
        let size = result.len();
        if !self.can_read(size as u64) {
            self.on_failure();
            return false;
        }
        result.copy_from_slice(&self.data[self.pos..self.pos + size]);
        self.pos += size;
        true
    }

    pub fn seek(&mut self, size: usize) -> bool {
        if !self.can_read(size as u64) {
            self.on_failure();
            return false;
        }
        self.pos += size;
        true
    }

    pub fn is_done_reading(&self) -> bool {
        self.data.len() == self.pos
    }

    pub fn bytes_remaining(&self) -> usize {
        if self.pos > self.data.len() {
            return 0;
        }
        self.data.len() - self.pos
    }

    pub fn truncate_remaining(&mut self, truncation_length: usize) -> bool {
        if truncation_length > self.bytes_remaining() {
            return false;
        }
        self.data = &self.data[..self.pos + truncation_length];
        true
    }

    pub fn can_read(&self, bytes: u64) -> bool {
        if self.pos > self.data.len() {
            return false;
        }
        bytes <= (self.data.len() - self.pos) as u64
    }

    pub(super) fn on_failure(&mut self) {
        self.pos = self.data.len();
    }

    pub fn peek_byte(&self) -> u8 {
        if self.pos >= self.data.len() {
            return 0;
        }
        self.data[self.pos]
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn advance_pos(&mut self, amount: usize) {
        self.pos += amount;
    }
}
