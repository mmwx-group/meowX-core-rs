// Copyright 2023 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/naive_padding_framer.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492 internal/net/tools/naive/naive_padding_framer.go).

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum ReadState {
    #[default]
    PayloadLength1,
    PayloadLength2,
    PaddingLength1,
    Payload,
    Padding,
}

pub(super) const MAX_PADDING_SIZE: i32 = 255;
pub(super) const FRAME_HEADER_SIZE: usize = 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PaddingFramer {
    pub(super) max_read_frames: i32,
    pub(super) state: ReadState,
    pub(super) read_payload_length: usize,
    pub(super) read_padding_length: usize,
    pub(super) num_read_frames: i32,
    pub(super) num_written_frames: i32,
}

impl PaddingFramer {
    pub(super) fn new(max_read_frames: i32) -> PaddingFramer {
        PaddingFramer { max_read_frames, ..Default::default() }
    }

    /// Decodes in place and returns the payload size at the front of `buf`.
    /// The write cursor never passes the read cursor. The transition
    /// through kPadding for zero padding is made on the next nonempty input.
    pub(super) fn read(&mut self, buf: &mut [u8]) -> usize {
        let mut write_ptr = 0;
        let mut read_ptr = 0;
        while read_ptr < buf.len() {
            match self.state {
                ReadState::PayloadLength1 => {
                    if self.max_read_frames >= 0 && self.num_read_frames >= self.max_read_frames {
                        let copy_size = buf.len() - read_ptr;
                        buf.copy_within(read_ptr.., write_ptr);
                        write_ptr += copy_size;
                        read_ptr = buf.len();
                        continue;
                    }
                    self.read_payload_length = usize::from(buf[read_ptr]);
                    read_ptr += 1;
                    self.state = ReadState::PayloadLength2;
                }
                ReadState::PayloadLength2 => {
                    self.read_payload_length = self.read_payload_length * 256 + usize::from(buf[read_ptr]);
                    read_ptr += 1;
                    self.state = ReadState::PaddingLength1;
                }
                ReadState::PaddingLength1 => {
                    self.read_padding_length = usize::from(buf[read_ptr]);
                    read_ptr += 1;
                    self.state = ReadState::Payload;
                }
                ReadState::Payload => {
                    let copy_size = self.read_payload_length.min(buf.len() - read_ptr);
                    self.read_payload_length -= copy_size;
                    if self.read_payload_length == 0 {
                        self.state = ReadState::Padding;
                    }
                    buf.copy_within(read_ptr..read_ptr + copy_size, write_ptr);
                    write_ptr += copy_size;
                    read_ptr += copy_size;
                }
                ReadState::Padding => {
                    let copy_size = self.read_padding_length.min(buf.len() - read_ptr);
                    self.read_padding_length -= copy_size;
                    if self.read_padding_length == 0 {
                        if self.num_read_frames < i32::MAX - 1 {
                            self.num_read_frames += 1;
                        }
                        self.state = ReadState::PayloadLength1;
                    }
                    read_ptr += copy_size;
                }
            }
        }
        write_ptr
    }

    /// Returns (padded_buf_len, payload_consumed_len).
    pub(super) fn write(&mut self, payload_buf: &[u8], padding_size: i32, padded: &mut [u8]) -> (usize, usize) {
        assert!((0..=MAX_PADDING_SIZE).contains(&padding_size), "invalid padding size");
        let padding_size = padding_size as usize;

        let payload_consumed_len = payload_buf.len().min(padded.len() - FRAME_HEADER_SIZE - padding_size);
        let padded_buf_len = FRAME_HEADER_SIZE + payload_consumed_len + padding_size;

        padded[0] = (payload_consumed_len / 256) as u8;
        padded[1] = (payload_consumed_len % 256) as u8;
        padded[2] = padding_size as u8;
        padded[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + payload_consumed_len]
            .copy_from_slice(&payload_buf[..payload_consumed_len]);
        padded[FRAME_HEADER_SIZE + payload_consumed_len..padded_buf_len].fill(0);

        if self.num_written_frames < i32::MAX - 1 {
            self.num_written_frames += 1;
        }
        (padded_buf_len, payload_consumed_len)
    }
}
