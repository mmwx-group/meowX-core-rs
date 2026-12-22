// Copyright (c) 2017 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_stream_send_buffer_inlining.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::common::DataWriter;

pub(super) const BUFFERED_DATA_THRESHOLD: usize = 8 * 1024;
pub(super) const SEND_BUFFER_MAX_INLINED_SIZE: usize = 15;

#[derive(Clone, Debug, Default)]
pub(super) struct BufferedSliceInlining {
    pub(super) slice: QuicInlinedStringView,
    pub(super) offset: u64,
}

impl BufferedSliceInlining {
    pub(super) fn new(slice: Vec<u8>, offset: u64) -> BufferedSliceInlining {
        BufferedSliceInlining { slice: QuicInlinedStringView::new(slice), offset }
    }

    pub(super) fn interval(&self) -> Interval {
        Interval::new(self.offset, self.offset + self.slice.size() as u64)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct StreamPendingRetransmission {
    pub(super) offset: u64,
    pub(super) length: u64,
}

#[derive(Default)]
pub(super) struct StreamSendBufferInlining {
    pub(super) stream_bytes_written: u64,
    pub(super) stream_bytes_outstanding: u64,
    pub(super) bytes_acked: IntervalSet,
    pub(super) pending_retransmissions: IntervalSet,
    pub(super) interval_deque: QuicIntervalDeque,
    pub(super) stream_offset: u64,
}

impl StreamSendBufferInlining {
    pub(super) fn on_stream_data_consumed(&mut self, bytes_consumed: u64) {
        self.stream_bytes_written += bytes_consumed;
        self.stream_bytes_outstanding += bytes_consumed;
    }

    /// Returns the newly acked length and whether the acknowledgment is valid.
    pub(super) fn on_stream_data_acked(&mut self, offset: u64, data_length: u64) -> (u64, bool) {
        if data_length == 0 {
            return (0, true);
        }
        let end = offset.wrapping_add(data_length);
        if self.bytes_acked.last().is_none_or(|last| offset >= last.hi)
            || self.bytes_acked.is_disjoint(Interval::new(offset, end))
        {
            if self.stream_bytes_outstanding < data_length {
                return (0, false);
            }
            self.bytes_acked.add_optimized_for_append(offset, end);
            let newly_acked_length = data_length;
            self.stream_bytes_outstanding -= data_length;
            self.pending_retransmissions.difference(offset, end);
            if !self.free_mem_slices(offset, end) {
                return (newly_acked_length, false);
            }
            self.clean_up_buffered_slices();
            return (newly_acked_length, true);
        }
        if self.bytes_acked.contains_range(offset, end) {
            return (0, true);
        }
        let mut newly_acked = IntervalSet::from(Interval::new(offset, end));
        newly_acked.difference_set(&self.bytes_acked);
        let mut newly_acked_length = 0u64;
        for i in newly_acked.iter() {
            newly_acked_length = newly_acked_length.wrapping_add(i.hi.wrapping_sub(i.lo));
        }
        if self.stream_bytes_outstanding < newly_acked_length {
            return (newly_acked_length, false);
        }
        self.stream_bytes_outstanding -= newly_acked_length;
        self.bytes_acked.add(offset, end);
        self.pending_retransmissions.difference(offset, end);
        if newly_acked.is_empty() {
            return (newly_acked_length, true);
        }
        if !self.free_mem_slices(newly_acked[0].lo, newly_acked[newly_acked.len() - 1].hi) {
            return (newly_acked_length, false);
        }
        self.clean_up_buffered_slices();
        (newly_acked_length, true)
    }

    pub(super) fn on_stream_data_lost(&mut self, offset: u64, data_length: u64) {
        if data_length == 0 {
            return;
        }
        let mut bytes_lost = IntervalSet::from(Interval::new(offset, offset.wrapping_add(data_length)));
        bytes_lost.difference_set(&self.bytes_acked);
        if bytes_lost.is_empty() {
            return;
        }
        for lost in bytes_lost.iter() {
            self.pending_retransmissions.add(lost.lo, lost.hi);
        }
    }

    pub(super) fn on_stream_data_retransmitted(&mut self, offset: u64, data_length: u64) {
        if data_length == 0 {
            return;
        }
        self.pending_retransmissions.difference(offset, offset.wrapping_add(data_length));
    }

    pub(super) fn has_pending_retransmission(&self) -> bool {
        !self.pending_retransmissions.is_empty()
    }

    pub(super) fn next_pending_retransmission(&self) -> StreamPendingRetransmission {
        if self.has_pending_retransmission() {
            let pending = self.pending_retransmissions[0];
            return StreamPendingRetransmission { offset: pending.lo, length: pending.length() };
        }
        StreamPendingRetransmission::default()
    }

    pub(super) fn is_stream_data_outstanding(&self, offset: u64, data_length: u64) -> bool {
        data_length > 0 && !self.bytes_acked.contains_range(offset, offset.wrapping_add(data_length))
    }

    pub(super) fn save_stream_data(&mut self, mut data: &[u8]) {
        if will_inline(data) {
            self.save_mem_slice(data.to_vec());
            return;
        }
        while !data.is_empty() {
            let slice_len = data.len().min(STREAM_SEND_BUFFER_SLICE_SIZE);
            let slice = data[..slice_len].to_vec();
            self.save_mem_slice(slice);
            data = &data[slice_len..];
        }
    }

    /// SaveMemSlice takes ownership of a non-inline slice.
    pub(super) fn save_mem_slice(&mut self, slice: Vec<u8>) {
        if slice.is_empty() {
            return;
        }
        // The view keeps its allocation alive until clear_slice, in place of
        // the separate C++ owned_slices_ owner.
        let length = slice.len() as u64;
        self.interval_deque.push_back(BufferedSliceInlining::new(slice, self.stream_offset));
        self.stream_offset += length;
    }

    pub(super) fn save_mem_slice_span(&mut self, span: Vec<Vec<u8>>) -> u64 {
        let mut total = 0;
        for slice in span {
            if slice.is_empty() {
                continue;
            }
            total += slice.len() as u64;
            self.save_mem_slice(slice);
        }
        total
    }

    pub(super) fn write_stream_data(
        &mut self,
        mut offset: u64,
        mut data_length: u64,
        writer: &mut DataWriter<'_>,
    ) -> bool {
        let d = &mut self.interval_deque;
        let mut slice_it = d.data_at(offset);
        while slice_it != d.data_end() {
            let s = d.value(slice_it);
            if data_length == 0 || offset < s.offset {
                break;
            }
            let slice_offset = offset - s.offset;
            let slice = s.slice.view();
            // Refuse a range that runs through an already released slice.
            if slice_offset >= slice.len() as u64 {
                return false;
            }
            let available_bytes_in_slice = slice.len() as u64 - slice_offset;
            let copy_length = min_bytes(data_length, available_bytes_in_slice);
            if !writer.write_bytes(&slice[slice_offset as usize..(slice_offset + copy_length) as usize]) {
                return false;
            }
            offset += copy_length;
            data_length -= copy_length;
            d.advance(&mut slice_it);
        }
        data_length == 0
    }

    fn free_mem_slices(&mut self, start: u64, end: u64) -> bool {
        let d = &mut self.interval_deque;
        let mut it = d.data_begin();
        if it == d.data_end() || d.value(it).slice.empty() {
            return false;
        }
        if !d.value(it).interval().contains(start) {
            // std::lower_bound with CompareOffset includes a slice ending
            // exactly at start. Its iterator increment updates the search hint.
            let mut count = d.size();
            while count > 0 {
                let step = count / 2;
                let mut mid = it;
                mid.index += step;
                let s = d.value(mid);
                if s.offset + (s.slice.size() as u64) < start {
                    it = mid;
                    d.advance(&mut it);
                    count -= step + 1;
                } else {
                    count = step;
                }
            }
        }
        if it == d.data_end() || d.value(it).slice.empty() {
            return false;
        }
        while it != d.data_end() {
            let s = d.value_mut(it);
            if s.offset >= end {
                break;
            }
            if !s.slice.empty() && self.bytes_acked.contains_range(s.offset, s.offset + s.slice.size() as u64) {
                clear_slice(s);
            }
            d.advance(&mut it);
        }
        true
    }

    fn clean_up_buffered_slices(&mut self) {
        while !self.interval_deque.empty() && self.interval_deque.value(self.interval_deque.data_begin()).slice.empty()
        {
            self.interval_deque.pop_front();
        }
    }

    pub(super) fn size(&self) -> usize {
        self.interval_deque.size()
    }
}

pub(super) fn will_inline(data: &[u8]) -> bool {
    data.len() <= SEND_BUFFER_MAX_INLINED_SIZE
}

fn clear_slice(s: &mut BufferedSliceInlining) {
    if s.slice.empty() {
        return;
    }
    s.slice.clear();
}
