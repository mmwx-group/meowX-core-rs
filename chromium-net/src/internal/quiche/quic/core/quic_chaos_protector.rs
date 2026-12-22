// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_chaos_protector.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) struct ChaosProtector<'a> {
    pub(super) packet_size: usize,
    pub(super) crypto_data_length: u64,
    pub(super) crypto_buffer_offset: u64,
    pub(super) level: EncryptionLevel,
    pub(super) remaining_padding_bytes: i32,
    pub(super) frames: Vec<QuicFrame<'static>>,
    pub(super) framer: &'a QuicFramer,
    pub(super) random: &'a QuicheRandom,
}

impl<'a> ChaosProtector<'a> {
    pub(super) fn new(
        packet_size: usize,
        level: EncryptionLevel,
        framer: &'a QuicFramer,
        random: &'a QuicheRandom,
    ) -> ChaosProtector<'a> {
        ChaosProtector {
            packet_size,
            crypto_data_length: 0,
            crypto_buffer_offset: 0,
            level,
            remaining_padding_bytes: 0,
            frames: Vec::new(),
            framer,
            random,
        }
    }

    pub(super) fn ingest_frames(&mut self, frames: &[QuicFrame<'static>]) -> bool {
        let (mut has_crypto_frame, mut has_padding_frame) = (false, false);
        let mut max_crypto_data = 0u64;
        for frame in frames {
            if frame.typ == F_CRYPTO {
                if self.level != frame.level {
                    return false;
                }
                if !has_crypto_frame {
                    self.crypto_data_length = frame.data_length as u64;
                    self.crypto_buffer_offset = frame.offset;
                    max_crypto_data = self.crypto_buffer_offset + self.crypto_data_length;
                } else {
                    self.crypto_buffer_offset = min_bytes(self.crypto_buffer_offset, frame.offset);
                    max_crypto_data = max_bytes(max_crypto_data, frame.offset + frame.data_length as u64);
                    self.crypto_data_length = max_crypto_data - self.crypto_buffer_offset;
                }
                has_crypto_frame = true;
                self.frames.push(frame.clone());
                continue;
            }
            if frame.typ == F_PADDING {
                if has_padding_frame {
                    return false;
                }
                has_padding_frame = true;
                self.remaining_padding_bytes = frame.value as i16 as i32;
                if self.remaining_padding_bytes <= 0 {
                    return false;
                }
                continue;
            }
            self.frames.push(frame.clone());
        }
        has_crypto_frame && has_padding_frame
    }

    /// Zero selects the ordinary frame builder.
    pub(super) fn build_data_packet(
        &mut self,
        header: &PacketHeader,
        frames: &[QuicFrame<'static>],
        dst: &mut [u8],
    ) -> usize {
        if !self.ingest_frames(frames) {
            return 0;
        }
        self.split_crypto_frame();
        self.add_ping_frames();
        self.spread_padding();
        self.reorder_frames();
        self.build_packet(header, dst)
    }

    pub(super) fn split_crypto_frame(&mut self) {
        let max_overhead = get_min_crypto_frame_size(
            self.crypto_buffer_offset + self.crypto_data_length,
            self.crypto_data_length as usize,
        );
        const MIN_ADDED_CRYPTO_FRAMES: u64 = 2;
        const MAX_ADDED_CRYPTO_FRAMES: u64 = 10;
        let num_added_crypto_frames = MIN_ADDED_CRYPTO_FRAMES
            + self.random.insecure_rand_uint64() % (MAX_ADDED_CRYPTO_FRAMES + 1 - MIN_ADDED_CRYPTO_FRAMES);
        for _ in 0..num_added_crypto_frames {
            if self.remaining_padding_bytes < max_overhead as i32 {
                break;
            }
            let frame_to_split_index =
                (self.random.insecure_rand_uint64() % self.frames.len() as u64) as usize;
            if self.frames[frame_to_split_index].typ != F_CRYPTO {
                continue;
            }
            let frame_to_split = &mut self.frames[frame_to_split_index];
            if frame_to_split.data_length <= 1 {
                continue;
            }
            let frame_to_split_old_overhead =
                get_min_crypto_frame_size(frame_to_split.offset, frame_to_split.data_length as usize);
            let frame_to_split_new_data_length =
                1 + (self.random.insecure_rand_uint64() % (frame_to_split.data_length - 1) as u64) as u16;
            let new_frame_data_length = frame_to_split.data_length - frame_to_split_new_data_length;
            let new_frame_offset = frame_to_split.offset + frame_to_split_new_data_length as u64;
            frame_to_split.data_length -= new_frame_data_length;
            let frame_to_split_new_overhead =
                get_min_crypto_frame_size(frame_to_split.offset, frame_to_split.data_length as usize);
            self.frames.push(QuicFrame {
                typ: F_CRYPTO,
                level: self.level,
                offset: new_frame_offset,
                data_length: new_frame_data_length,
                ..Default::default()
            });
            let new_frame_overhead = get_min_crypto_frame_size(new_frame_offset, new_frame_data_length as usize);
            self.remaining_padding_bytes -= new_frame_overhead as i32;
            self.remaining_padding_bytes -= frame_to_split_new_overhead as i32;
            self.remaining_padding_bytes += frame_to_split_old_overhead as i32;
        }
    }

    pub(super) fn add_ping_frames(&mut self) {
        if self.remaining_padding_bytes == 0 {
            return;
        }
        const MIN_ADDED_PING_FRAMES: u64 = 2;
        const MAX_ADDED_PING_FRAMES: u64 = 10;
        let num_ping_frames = min_bytes(
            MIN_ADDED_PING_FRAMES
                + self.random.insecure_rand_uint64() % (MAX_ADDED_PING_FRAMES + 1 - MIN_ADDED_PING_FRAMES),
            self.remaining_padding_bytes as u64,
        );
        for _ in 0..num_ping_frames {
            self.frames.push(QuicFrame { typ: F_PING, ..Default::default() });
        }
        self.remaining_padding_bytes -= num_ping_frames as i32;
    }

    pub(super) fn reorder_frames(&mut self) {
        for i in (1..self.frames.len()).rev() {
            let j = (self.random.insecure_rand_uint64() % (i as u64 + 1)) as usize;
            if !is_ietf_ack_frame(self.frames[i].typ) && !is_ietf_ack_frame(self.frames[j].typ) {
                self.frames.swap(i, j);
            }
        }
    }

    pub(super) fn spread_padding(&mut self) {
        let mut i = 0;
        while i < self.frames.len() {
            let padding_bytes =
                (self.random.insecure_rand_uint64() % (self.remaining_padding_bytes as i64 + 1) as u64) as i32;
            if padding_bytes <= 0 || is_ietf_ack_frame(self.frames[i].typ) {
                i += 1;
                continue;
            }
            let padding = QuicFrame { typ: F_PADDING, value: padding_bytes as u64, ..Default::default() };
            self.frames.insert(i, padding);
            i += 2;
            self.remaining_padding_bytes -= padding_bytes;
        }
        if self.remaining_padding_bytes > 0 {
            let value = self.remaining_padding_bytes as u64;
            self.frames.push(QuicFrame { typ: F_PADDING, value, ..Default::default() });
        }
    }

    /// BuildPacket returns nullopt on a zero length. Both results select the
    /// ordinary frame builder, so zero is also the absence sentinel here.
    fn build_packet(&self, header: &PacketHeader, dst: &mut [u8]) -> usize {
        self.framer.build_data_packet(header, &self.frames, &mut dst[..self.packet_size], self.level)
    }
}
