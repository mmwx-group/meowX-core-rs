// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/quiche_data_writer.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

pub const VAR_INT62_MAX_VALUE: u64 = 0x3fffffffffffffff;
pub(super) const VAR_INT62_ERROR_MASK: u64 = 0xc000000000000000;
pub(super) const VAR_INT62_MASK8_BYTES: u64 = 0x3fffffffc0000000;
pub(super) const VAR_INT62_MASK4_BYTES: u64 = 0x000000003fffc000;
pub(super) const VAR_INT62_MASK2_BYTES: u64 = 0x0000000000003fc0;

/// DataWriter is QuicheDataWriter in NETWORK_BYTE_ORDER. The initial length
/// of buffer is the writer's capacity. A failed write never grows it.
///
/// The buffer is not owned: the writer fills the slice its caller lends it,
/// as QuicheDataWriter(size, buffer) does. Sizes are `usize` (size_t in
/// QUICHE), so the negative arguments the Go baseline rejects cannot be
/// expressed.
#[derive(Debug)]
pub struct DataWriter<'a> {
    pub(super) buffer: &'a mut [u8],
    pub(super) length: usize,
}

impl<'a> DataWriter<'a> {
    pub fn new(buffer: &'a mut [u8]) -> DataWriter<'a> {
        DataWriter { buffer, length: 0 }
    }

    pub fn length(&self) -> usize {
        self.length
    }

    /// The bytes written so far.
    pub fn data(&self) -> &[u8] {
        &self.buffer[..self.length]
    }

    pub fn write_uint8(&mut self, value: u8) -> bool {
        self.write_bytes(&[value])
    }

    pub fn write_uint16(&mut self, value: u16) -> bool {
        let data = value.to_be_bytes();
        self.write_bytes(&data)
    }

    pub fn write_uint32(&mut self, value: u32) -> bool {
        let data = value.to_be_bytes();
        self.write_bytes(&data)
    }

    pub fn write_uint64(&mut self, value: u64) -> bool {
        let data = value.to_be_bytes();
        self.write_bytes(&data)
    }

    pub fn write_bytes_to_uint64(&mut self, num_bytes: usize, value: u64) -> bool {
        let data = value.to_be_bytes();
        if num_bytes > data.len() {
            return false;
        }
        self.write_bytes(&data[data.len() - num_bytes..])
    }

    pub fn write_string_piece16(&mut self, val: &[u8]) -> bool {
        if val.len() > 0xffff {
            return false;
        }
        if !self.write_uint16(val.len() as u16) {
            return false;
        }
        self.write_bytes(val)
    }

    /// The next `length` unwritten bytes, or None when they do not fit.
    /// Writing through the returned slice does not advance the writer.
    pub fn begin_write(&mut self, length: usize) -> Option<&mut [u8]> {
        if self.length > self.buffer.len() {
            return None;
        }
        if self.buffer.len() - self.length < length {
            return None;
        }
        Some(&mut self.buffer[self.length..self.length + length])
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> bool {
        let Some(dest) = self.begin_write(data.len()) else {
            return false;
        };
        dest.copy_from_slice(data);
        self.length += data.len();
        true
    }

    pub fn write_repeated_byte(&mut self, value: u8, count: usize) -> bool {
        let Some(dest) = self.begin_write(count) else {
            return false;
        };
        for i in 0..dest.len() {
            dest[i] = value;
        }
        self.length += count;
        true
    }

    pub fn write_padding(&mut self) {
        if self.length > self.buffer.len() {
            return;
        }
        for i in self.length..self.buffer.len() {
            self.buffer[i] = 0;
        }
        self.length = self.buffer.len();
    }

    pub fn write_padding_bytes(&mut self, count: usize) -> bool {
        self.write_repeated_byte(0, count)
    }

    pub fn write_tag(&mut self, tag: u32) -> bool {
        let data = tag.to_le_bytes();
        self.write_bytes(&data)
    }

    pub fn write_var_int62(&mut self, value: u64) -> bool {
        let remaining_bytes = self.remaining();
        let next = &mut self.buffer[self.length..];
        if (value & VAR_INT62_ERROR_MASK) == 0 {
            if (value & VAR_INT62_MASK8_BYTES) != 0 {
                if remaining_bytes >= 8 {
                    next[0] = (((value >> 56) & 0x3f) as u8) + 0xc0;
                    next[1] = (value >> 48) as u8;
                    next[2] = (value >> 40) as u8;
                    next[3] = (value >> 32) as u8;
                    next[4] = (value >> 24) as u8;
                    next[5] = (value >> 16) as u8;
                    next[6] = (value >> 8) as u8;
                    next[7] = value as u8;
                    self.increase_length(8);
                    return true;
                }
                return false;
            }
            if (value & VAR_INT62_MASK4_BYTES) != 0 {
                if remaining_bytes >= 4 {
                    next[0] = (((value >> 24) & 0x3f) as u8) + 0x80;
                    next[1] = (value >> 16) as u8;
                    next[2] = (value >> 8) as u8;
                    next[3] = value as u8;
                    self.increase_length(4);
                    return true;
                }
                return false;
            }
            if (value & VAR_INT62_MASK2_BYTES) != 0 {
                if remaining_bytes >= 2 {
                    next[0] = (((value >> 8) & 0x3f) as u8) + 0x40;
                    next[1] = value as u8;
                    self.increase_length(2);
                    return true;
                }
                return false;
            }
            if remaining_bytes >= 1 {
                next[0] = (value & 0x3f) as u8;
                self.increase_length(1);
                return true;
            }
            return false;
        }
        false
    }

    pub fn write_string_piece_var_int62(&mut self, string_piece: &[u8]) -> bool {
        if !self.write_var_int62(string_piece.len() as u64) {
            return false;
        }
        if !string_piece.is_empty() {
            if !self.write_bytes(string_piece) {
                return false;
            }
        }
        true
    }

    pub fn write_var_int62_with_forced_length(&mut self, value: u64, write_length: usize) -> bool {
        let remaining_bytes = self.remaining();
        if remaining_bytes < write_length {
            return false;
        }
        let min_length = get_var_int62_len(value);
        if write_length < min_length {
            return false;
        }
        if write_length == min_length {
            return self.write_var_int62(value);
        }
        if write_length == 2 {
            return self.write_uint8(0b01000000) && self.write_uint8(value as u8);
        }
        if write_length == 4 {
            return self.write_uint8(0b10000000)
                && self.write_uint8(0)
                && self.write_uint16(value as u16);
        }
        if write_length == 8 {
            return self.write_uint8(0b11000000)
                && self.write_uint8(0)
                && self.write_uint16(0)
                && self.write_uint32(value as u32);
        }
        false
    }

    pub fn seek(&mut self, length: usize) -> bool {
        if self.begin_write(length).is_none() {
            return false;
        }
        self.length += length;
        true
    }

    pub fn capacity(&self) -> usize {
        self.buffer.len()
    }

    /// capacity - length in size_t arithmetic, as QuicheDataWriter::remaining().
    pub fn remaining(&self) -> usize {
        self.buffer.len().wrapping_sub(self.length)
    }

    /// The whole lent buffer, written or not.
    pub fn buffer(&mut self) -> &mut [u8] {
        self.buffer
    }

    pub fn increase_length(&mut self, delta: usize) {
        self.length += delta;
    }
}

pub fn get_var_int62_len(value: u64) -> usize {
    if (value & VAR_INT62_ERROR_MASK) != 0 {
        return 0;
    }
    if (value & VAR_INT62_MASK8_BYTES) != 0 {
        return 8;
    }
    if (value & VAR_INT62_MASK4_BYTES) != 0 {
        return 4;
    }
    if (value & VAR_INT62_MASK2_BYTES) != 0 {
        return 2;
    }
    1
}
