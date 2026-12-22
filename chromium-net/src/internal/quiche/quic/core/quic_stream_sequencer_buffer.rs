// Copyright (c) 2015 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_stream_sequencer_buffer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) const BLOCK_SIZE_BYTES: u64 = 8 * 1024;
pub(super) const MAX_NUM_DATA_INTERVALS_ALLOWED: usize = 2 * MAX_PACKET_GAP as usize;
pub(super) const INITIAL_BLOCK_COUNT: u64 = 8;
pub(super) const BLOCKS_GROWTH_FACTOR: u64 = 4;

pub(super) type BufferBlock = [u8; BLOCK_SIZE_BYTES as usize];

fn new_buffer_block() -> Box<BufferBlock> {
    vec![0u8; BLOCK_SIZE_BYTES as usize].into_boxed_slice().try_into().expect("block size")
}

/// blocks.len() is current_blocks_count_. Allocate the table of pointers
/// separately from each block so a gap does not allocate its entire span.
#[derive(Default)]
pub(super) struct StreamSequencerBuffer {
    pub(super) max_buffer_capacity_bytes: u64,
    pub(super) max_blocks_count: u64,
    pub(super) total_bytes_read: u64,
    pub(super) blocks: Vec<Option<Box<BufferBlock>>>,
    pub(super) num_bytes_buffered: u64,
    pub(super) bytes_received: IntervalSet,
}

pub(super) fn calculate_block_count(max_capacity_bytes: u64) -> u64 {
    max_capacity_bytes.div_ceil(BLOCK_SIZE_BYTES)
}

impl StreamSequencerBuffer {
    pub(super) fn new(max_capacity_bytes: u64) -> StreamSequencerBuffer {
        let mut b = StreamSequencerBuffer {
            max_buffer_capacity_bytes: max_capacity_bytes,
            max_blocks_count: calculate_block_count(max_capacity_bytes),
            ..Default::default()
        };
        b.clear();
        b
    }

    pub(super) fn clear(&mut self) {
        for i in 0..self.blocks.len() {
            if self.blocks[i].is_some() {
                self.retire_block(i as u64);
            }
        }
        self.num_bytes_buffered = 0;
        self.bytes_received.clear();
        self.bytes_received.add(0, self.total_bytes_read);
    }

    fn retire_block(&mut self, index: u64) -> bool {
        self.blocks[index as usize].take().is_some()
    }

    fn maybe_add_more_blocks(&mut self, next_expected_byte: u64) {
        let current_blocks_count = self.blocks.len() as u64;
        if current_blocks_count == self.max_blocks_count {
            return;
        }
        let last_byte = next_expected_byte - 1;
        let mut num_of_blocks_needed = self.max_blocks_count;
        if last_byte < self.max_buffer_capacity_bytes {
            num_of_blocks_needed = max_bytes(self.get_block_index(last_byte) + 1, INITIAL_BLOCK_COUNT);
        }
        if current_blocks_count >= num_of_blocks_needed {
            return;
        }
        let mut new_block_count = BLOCKS_GROWTH_FACTOR * current_blocks_count;
        new_block_count = min_bytes(max_bytes(new_block_count, num_of_blocks_needed), self.max_blocks_count);
        self.blocks.resize_with(new_block_count as usize, || None);
    }

    pub(super) fn on_stream_data(&mut self, starting_offset: u64, data: &[u8]) -> Result<u64, ConnectionError> {
        let size = data.len() as u64;
        if size == 0 {
            return Err(new_connection_close_frame(
                Q_EMPTY_STREAM_FRAME_NO_FIN,
                0,
                "Received empty stream frame without FIN.",
                F_STREAM,
            ));
        }
        let end = starting_offset.wrapping_add(size);
        if end > self.total_bytes_read + self.max_buffer_capacity_bytes || end < starting_offset {
            return Err(new_connection_close_frame(
                Q_INTERNAL_ERROR,
                0,
                "Received data beyond available range.",
                F_STREAM,
            ));
        }
        if self.bytes_received.last().is_none_or(|last| starting_offset >= last.hi)
            || self.bytes_received.is_disjoint(Interval::new(starting_offset, end))
        {
            self.bytes_received.add_optimized_for_append(starting_offset, end);
            if self.bytes_received.len() >= MAX_NUM_DATA_INTERVALS_ALLOWED {
                return Err(too_many_intervals());
            }
            self.maybe_add_more_blocks(end);
            let bytes_copy = self.copy_stream_data(starting_offset, data)?;
            self.num_bytes_buffered += bytes_copy;
            return Ok(bytes_copy);
        }
        let mut newly_received = IntervalSet::from(Interval::new(starting_offset, end));
        newly_received.difference_set(&self.bytes_received);
        if newly_received.is_empty() {
            return Ok(0);
        }
        self.bytes_received.add(starting_offset, end);
        if self.bytes_received.len() >= MAX_NUM_DATA_INTERVALS_ALLOWED {
            return Err(too_many_intervals());
        }
        self.maybe_add_more_blocks(end);
        let mut bytes_buffered = 0;
        for i in newly_received.iter() {
            let copy_offset = i.lo;
            bytes_buffered += self.copy_stream_data(
                copy_offset,
                &data[(copy_offset - starting_offset) as usize..(i.hi - starting_offset) as usize],
            )?;
        }
        self.num_bytes_buffered += bytes_buffered;
        Ok(bytes_buffered)
    }

    fn copy_stream_data(&mut self, mut offset: u64, mut data: &[u8]) -> Result<u64, ConnectionError> {
        let mut bytes_copy = 0;
        while !data.is_empty() {
            let write_block_num = self.get_block_index(offset);
            let write_block_offset = self.get_in_block_offset(offset);
            let current_blocks_count = self.blocks.len() as u64;
            let mut bytes_avail = self.get_block_capacity(write_block_num) - write_block_offset;
            if offset + bytes_avail > self.total_bytes_read + self.max_buffer_capacity_bytes {
                bytes_avail = self.total_bytes_read + self.max_buffer_capacity_bytes - offset;
            }
            if write_block_num >= current_blocks_count {
                return Err(new_connection_close_frame(
                    Q_STREAM_SEQUENCER_INVALID_STATE,
                    0,
                    format!(
                        "QuicStreamSequencerBuffer error: OnStreamData() exceed array bounds.write offset = {offset} write_block_num = {write_block_num} current_blocks_count_ = {current_blocks_count}"
                    ),
                    F_STREAM,
                ));
            }
            let block = self.blocks[write_block_num as usize].get_or_insert_with(new_buffer_block);
            let bytes_to_copy = min_bytes(bytes_avail, data.len() as u64);
            block[write_block_offset as usize..(write_block_offset + bytes_to_copy) as usize]
                .copy_from_slice(&data[..bytes_to_copy as usize]);
            data = &data[bytes_to_copy as usize..];
            offset += bytes_to_copy;
            bytes_copy += bytes_to_copy;
        }
        Ok(bytes_copy)
    }

    pub(super) fn readv(&mut self, dest_iov: &mut [&mut [u8]]) -> Result<usize, ConnectionError> {
        let mut bytes_read = 0;
        for dest in dest_iov {
            if !self.has_bytes_to_read() {
                break;
            }
            let mut dest: &mut [u8] = dest;
            while !dest.is_empty() && self.has_bytes_to_read() {
                let block_idx = self.next_block_to_read();
                let start_offset_in_block = self.read_offset();
                let block_capacity = self.get_block_capacity(block_idx);
                let bytes_available_in_block =
                    min_bytes(self.readable_bytes(), block_capacity - start_offset_in_block);
                let bytes_to_copy = min_bytes(bytes_available_in_block, dest.len() as u64);
                let Some(Some(block)) = self.blocks.get(block_idx as usize) else {
                    return Err(new_connection_close_frame(
                        Q_STREAM_SEQUENCER_INVALID_STATE,
                        0,
                        format!(
                            "QuicStreamSequencerBuffer error: Readv() dest == nullptr: 0 blocks_[{}] == nullptr: 1 Received frames: {} total_bytes_read_ = {}",
                            block_idx,
                            self.received_frames_debug_string(),
                            self.total_bytes_read
                        ),
                        F_STREAM,
                    ));
                };
                dest[..bytes_to_copy as usize].copy_from_slice(
                    &block[start_offset_in_block as usize..(start_offset_in_block + bytes_to_copy) as usize],
                );
                dest = &mut dest[bytes_to_copy as usize..];
                self.num_bytes_buffered -= bytes_to_copy;
                self.total_bytes_read += bytes_to_copy;
                bytes_read += bytes_to_copy as usize;
                if bytes_to_copy == bytes_available_in_block && !self.retire_block_if_empty(block_idx) {
                    return Err(new_connection_close_frame(
                        Q_STREAM_SEQUENCER_INVALID_STATE,
                        0,
                        format!(
                            "QuicStreamSequencerBuffer error: fail to retire block {} as the block is already released, total_bytes_read_ = {} Received frames: {}",
                            block_idx,
                            self.total_bytes_read,
                            self.received_frames_debug_string()
                        ),
                        F_STREAM,
                    ));
                }
            }
        }
        Ok(bytes_read)
    }

    fn block(&self, index: u64) -> &BufferBlock {
        self.blocks[index as usize].as_ref().expect("readable block")
    }

    pub(super) fn get_readable_regions<'a>(&'a self, iov: &mut [&'a [u8]]) -> usize {
        if iov.is_empty() {
            return 0;
        }
        if self.readable_bytes() == 0 {
            iov[0] = &[];
            return 0;
        }
        let start_block_idx = self.next_block_to_read();
        let readable_offset_end = self.first_missing_byte() - 1;
        let end_block_offset = self.get_in_block_offset(readable_offset_end);
        let end_block_idx = self.get_block_index(readable_offset_end);
        let read_offset = self.read_offset();
        if start_block_idx == end_block_idx && read_offset <= end_block_offset {
            let end = read_offset + self.readable_bytes();
            iov[0] = &self.block(start_block_idx)[read_offset as usize..end as usize];
            return 1;
        }
        let mut end = self.get_block_capacity(start_block_idx);
        iov[0] = &self.block(start_block_idx)[read_offset as usize..end as usize];
        let mut iov_used = 1;
        let mut block_idx = (start_block_idx + iov_used as u64) % self.max_blocks_count;
        while block_idx != end_block_idx && iov_used < iov.len() {
            end = self.get_block_capacity(block_idx);
            iov[iov_used] = &self.block(block_idx)[..end as usize];
            iov_used += 1;
            block_idx = (start_block_idx + iov_used as u64) % self.max_blocks_count;
        }
        if iov_used < iov.len() {
            iov[iov_used] = &self.block(end_block_idx)[..end_block_offset as usize + 1];
            iov_used += 1;
        }
        iov_used
    }

    pub(super) fn get_readable_region(&self) -> &[u8] {
        let mut iov: [&[u8]; 1] = [&[]];
        self.get_readable_regions(&mut iov);
        iov[0]
    }

    pub(super) fn peek_region(&self, offset: u64) -> &[u8] {
        if offset < self.total_bytes_read || offset >= self.first_missing_byte() {
            return &[];
        }
        let block_idx = self.get_block_index(offset);
        let block_offset = self.get_in_block_offset(offset);
        let end_block_idx = self.get_block_index(self.first_missing_byte());
        let mut end = self.get_block_capacity(block_idx);
        if block_idx == end_block_idx && block_offset < self.get_in_block_offset(self.first_missing_byte()) {
            end = self.get_in_block_offset(self.first_missing_byte());
        }
        &self.block(block_idx)[block_offset as usize..end as usize]
    }

    pub(super) fn mark_consumed(&mut self, bytes_consumed: u64) -> bool {
        if bytes_consumed > self.readable_bytes() {
            return false;
        }
        let mut bytes_to_consume = bytes_consumed;
        while bytes_to_consume > 0 {
            let block_idx = self.next_block_to_read();
            let offset_in_block = self.read_offset();
            let bytes_available =
                min_bytes(self.readable_bytes(), self.get_block_capacity(block_idx) - offset_in_block);
            let bytes_read = min_bytes(bytes_to_consume, bytes_available);
            self.total_bytes_read += bytes_read;
            self.num_bytes_buffered -= bytes_read;
            bytes_to_consume -= bytes_read;
            if bytes_available == bytes_read {
                self.retire_block_if_empty(block_idx);
            }
        }
        true
    }

    pub(super) fn flush_buffered_frames(&mut self) -> u64 {
        let prev_total_bytes_read = self.total_bytes_read;
        self.total_bytes_read = self.next_expected_byte();
        self.clear();
        self.total_bytes_read - prev_total_bytes_read
    }

    pub(super) fn release_whole_buffer(&mut self) {
        self.clear();
        self.blocks = Vec::new();
    }

    pub(super) fn readable_bytes(&self) -> u64 {
        self.first_missing_byte() - self.total_bytes_read
    }

    pub(super) fn has_bytes_to_read(&self) -> bool {
        self.readable_bytes() > 0
    }
    pub(super) fn bytes_consumed(&self) -> u64 {
        self.total_bytes_read
    }
    pub(super) fn bytes_buffered(&self) -> u64 {
        self.num_bytes_buffered
    }

    fn get_block_index(&self, offset: u64) -> u64 {
        offset % self.max_buffer_capacity_bytes / BLOCK_SIZE_BYTES
    }

    fn get_in_block_offset(&self, offset: u64) -> u64 {
        offset % self.max_buffer_capacity_bytes % BLOCK_SIZE_BYTES
    }

    fn read_offset(&self) -> u64 {
        self.get_in_block_offset(self.total_bytes_read)
    }

    fn next_block_to_read(&self) -> u64 {
        self.get_block_index(self.total_bytes_read)
    }

    fn retire_block_if_empty(&mut self, block_index: u64) -> bool {
        if self.empty() {
            return self.retire_block(block_index);
        }
        if self.get_block_index(self.next_expected_byte() - 1) == block_index {
            return true;
        }
        if self.next_block_to_read() == block_index {
            if self.bytes_received.len() <= 1 {
                return false;
            }
            if self.get_block_index(self.bytes_received[1].lo) == block_index {
                return true;
            }
        }
        self.retire_block(block_index)
    }

    pub(super) fn empty(&self) -> bool {
        self.bytes_received.is_empty()
            || self.bytes_received.len() == 1
                && self.total_bytes_read > 0
                && self.bytes_received[0].hi == self.total_bytes_read
    }

    fn get_block_capacity(&self, block_index: u64) -> u64 {
        if block_index + 1 == self.max_blocks_count {
            let result = self.max_buffer_capacity_bytes % BLOCK_SIZE_BYTES;
            if result != 0 {
                return result;
            }
        }
        BLOCK_SIZE_BYTES
    }

    pub(super) fn received_frames_debug_string(&self) -> String {
        self.bytes_received.to_string()
    }

    pub(super) fn first_missing_byte(&self) -> u64 {
        if self.bytes_received.is_empty() || self.bytes_received[0].lo > 0 {
            return 0;
        }
        self.bytes_received[0].hi
    }

    pub(super) fn next_expected_byte(&self) -> u64 {
        self.bytes_received.last().map_or(0, |last| last.hi)
    }
}

fn too_many_intervals() -> ConnectionError {
    new_connection_close_frame(
        Q_TOO_MANY_STREAM_DATA_INTERVALS,
        0,
        "Too many data intervals received for this stream.",
        F_STREAM,
    )
}
