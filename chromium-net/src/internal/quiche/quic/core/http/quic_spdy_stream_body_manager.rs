// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/quic_spdy_stream_body_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::ops::Range;

use crate::internal::quiche::common::QuicheCircularDeque;

/// StreamBodyManager tracks views into the sequencer data. Non-body bytes
/// following unread DATA become consumable only when that DATA is consumed.
///
/// A view is a range of stream offsets. The sequencer owns the bytes until
/// they are consumed, so read_body copies them from there.
#[derive(Default)]
pub struct StreamBodyManager {
    fragments: QuicheCircularDeque<BodyFragment>,
    total_body_bytes_received: u64,
}

#[derive(Clone, Default)]
struct BodyFragment {
    body: Range<u64>,
    trailing_non_body_byte_count: u64,
}

fn body_len(body: &Range<u64>) -> usize {
    (body.end - body.start) as usize
}

impl StreamBodyManager {
    pub fn on_non_body(&mut self, length: u64) -> u64 {
        if self.fragments.empty() {
            return length;
        }
        self.fragments.back_mut().trailing_non_body_byte_count += length;
        0
    }

    pub fn on_body(&mut self, body: Range<u64>) {
        self.total_body_bytes_received += body.end - body.start;
        self.fragments.push_back(BodyFragment { body, trailing_non_body_byte_count: 0 });
    }

    pub fn on_body_consumed(&mut self, num_bytes: usize) -> u64 {
        let mut bytes_to_consume = 0;
        let mut remaining_bytes = num_bytes;
        while remaining_bytes > 0 {
            if self.fragments.empty() {
                return 0;
            }
            let fragment = self.fragments.front_mut();
            let len = body_len(&fragment.body);
            if len > remaining_bytes {
                bytes_to_consume += remaining_bytes as u64;
                fragment.body.start += remaining_bytes as u64;
                return bytes_to_consume;
            }
            remaining_bytes -= len;
            bytes_to_consume += len as u64 + fragment.trailing_non_body_byte_count;
            self.fragments.pop_front();
        }
        bytes_to_consume
    }

    pub fn peek_body(&self, iov: &mut [Range<u64>]) -> usize {
        if self.fragments.empty() {
            if !iov.is_empty() {
                iov[0] = 0..0;
            }
            return 0;
        }
        let mut iov_filled = 0;
        while iov_filled < self.fragments.size() && iov_filled < iov.len() {
            iov[iov_filled] = self.fragments.at(iov_filled).body.clone();
            iov_filled += 1;
        }
        iov_filled
    }

    pub fn readable_bytes(&self) -> usize {
        let mut count = 0;
        for i in 0..self.fragments.size() {
            count += body_len(&self.fragments.at(i).body);
        }
        count
    }

    /// ReadBody reports application bytes via total_bytes_read. Its return
    /// value also includes the trailing non-body bytes released on the
    /// sequencer. `copy(offset, dst)` fills dst from the sequencer. It returns
    /// false after the sequencer released its buffer, which ends the read.
    pub fn read_body(
        &mut self,
        copy: impl Fn(u64, &mut [u8]) -> bool,
        iov: &mut [&mut [u8]],
        total_bytes_read: &mut usize,
    ) -> u64 {
        *total_bytes_read = 0;
        let mut bytes_to_consume = 0;
        if iov.is_empty() {
            return 0;
        }
        let mut index = 0;
        let mut dest = 0;
        while !self.fragments.empty() {
            let fragment = self.fragments.front_mut();
            let len = body_len(&fragment.body);
            let dest_remaining = iov[index].len() - dest;
            let bytes_to_copy = len.min(dest_remaining);
            if bytes_to_copy > 0 && !copy(fragment.body.start, &mut iov[index][dest..dest + bytes_to_copy]) {
                break;
            }
            bytes_to_consume += bytes_to_copy as u64;
            *total_bytes_read += bytes_to_copy;
            if bytes_to_copy == len {
                bytes_to_consume += fragment.trailing_non_body_byte_count;
                self.fragments.pop_front();
            } else {
                fragment.body.start += bytes_to_copy as u64;
            }
            if bytes_to_copy == dest_remaining {
                index += 1;
                if index == iov.len() {
                    break;
                }
                dest = 0;
            } else {
                dest += bytes_to_copy;
            }
        }
        bytes_to_consume
    }

    pub fn has_bytes_to_read(&self) -> bool {
        !self.fragments.empty()
    }
    pub fn clear(&mut self) {
        self.fragments.clear();
    }
    pub fn total_body_bytes_received(&self) -> u64 {
        self.total_body_bytes_received
    }
}
