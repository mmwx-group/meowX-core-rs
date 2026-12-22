// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/spdy_frame_builder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::http2::decoder::{FrameType, FRAME_HEADER_SIZE};

/// The client uses SpdyFrameBuilder's owned buffer. offset is the start of
/// the current frame, and length counts only the bytes written in this frame.
pub struct FrameBuilder {
    pub(super) buffer: Vec<u8>,
    pub(super) length: usize,
    pub(super) offset: usize,
}

impl FrameBuilder {
    pub fn new(size: usize) -> FrameBuilder {
        FrameBuilder {
            buffer: vec![0u8; size],
            length: 0,
            offset: 0,
        }
    }

    pub(super) fn total_length(&self) -> usize {
        self.offset + self.length
    }

    pub(super) fn get_writable_buffer(&mut self, length: usize) -> Option<&mut [u8]> {
        if !self.can_write(length) {
            return None;
        }
        let start = self.offset + self.length;
        Some(&mut self.buffer[start..start + length])
    }

    pub(super) fn seek(&mut self, length: usize) -> bool {
        if !self.can_write(length) {
            return false;
        }
        self.length += length;
        true
    }

    pub(super) fn begin_new_frame(
        &mut self,
        frame_type: FrameType,
        flags: u8,
        stream_id: u32,
    ) -> bool {
        let raw_frame_type = serialize_frame_type(frame_type);
        if self.length > 0 {
            self.offset += self.length;
            self.length = 0;
        }
        // capacity_ - offset_ - kFrameHeaderSize is computed in size_t and
        // narrowed by WriteUInt24's uint32_t parameter.
        let mut success = self.write_uint24(
            self.buffer
                .len()
                .wrapping_sub(self.offset)
                .wrapping_sub(FRAME_HEADER_SIZE) as u32,
        );
        success = self.write_uint8(raw_frame_type) && success;
        success = self.write_uint8(flags) && success;
        success = self.write_uint32(stream_id) && success;
        success
    }

    pub fn begin_new_frame_with_length(
        &mut self,
        frame_type: FrameType,
        flags: u8,
        stream_id: u32,
        length: usize,
    ) -> bool {
        let raw_frame_type = serialize_frame_type(frame_type);
        self.begin_new_frame_internal(raw_frame_type, flags, stream_id, length)
    }

    pub(super) fn begin_new_unchecked_frame(
        &mut self,
        raw_frame_type: u8,
        flags: u8,
        stream_id: u32,
        length: usize,
    ) -> bool {
        self.begin_new_frame_internal(raw_frame_type, flags, stream_id, length)
    }

    pub(super) fn begin_new_frame_internal(
        &mut self,
        raw_frame_type: u8,
        flags: u8,
        stream_id: u32,
        length: usize,
    ) -> bool {
        self.offset += self.length;
        self.length = 0;
        let mut success = self.write_uint24(length as u32);
        success = self.write_uint8(raw_frame_type) && success;
        success = self.write_uint8(flags) && success;
        success = self.write_uint32(stream_id) && success;
        success
    }

    pub fn take(&mut self) -> Vec<u8> {
        let total_length = self.total_length();
        let mut frame = std::mem::take(&mut self.buffer);
        frame.truncate(total_length);
        self.length = 0;
        self.offset = 0;
        frame
    }

    pub fn write_uint8(&mut self, value: u8) -> bool {
        self.write_bytes(&[value])
    }

    pub(super) fn write_uint16(&mut self, value: u16) -> bool {
        let data = value.to_be_bytes();
        self.write_bytes(&data)
    }

    pub(super) fn write_uint24(&mut self, value: u32) -> bool {
        let data = value.to_be_bytes();
        self.write_bytes(&data[1..])
    }

    pub fn write_uint32(&mut self, value: u32) -> bool {
        let data = value.to_be_bytes();
        self.write_bytes(&data)
    }

    pub(super) fn write_uint64(&mut self, value: u64) -> bool {
        let upper = ((value >> 32) as u32).to_be_bytes();
        let lower = (value as u32).to_be_bytes();
        self.write_bytes(&upper) && self.write_bytes(&lower)
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> bool {
        let data_len = data.len();
        if !self.can_write(data_len) {
            return false;
        }
        if let Some(dest) = self.get_writable_buffer(data_len) {
            dest.copy_from_slice(data);
        }
        self.seek(data_len);
        true
    }

    pub(super) fn can_write(&self, length: usize) -> bool {
        // Lengths are unsigned as in C++: a length beyond the mask is rejected
        // before it is used to index the buffer.
        if length > LENGTH_MASK {
            return false;
        }
        if length > self.buffer.len() - self.offset - self.length {
            return false;
        }
        true
    }
}
