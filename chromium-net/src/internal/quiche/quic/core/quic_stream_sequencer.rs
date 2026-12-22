// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_stream_sequencer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// Stream and the CRYPTO reader dispatch notifications under the session
/// lock. Return consumed byte counts to the caller for AddBytesConsumed.
pub(super) struct StreamSequencer {
    pub(super) stream_id: u32,
    pub(super) buffered_frames: StreamSequencerBuffer,
    pub(super) highest_offset: u64,
    pub(super) close_offset: u64,
    pub(super) reliable_offset: u64,
    pub(super) blocked: bool,
    pub(super) num_frames_received: i32,
    pub(super) num_duplicate_frames_received: i32,
    pub(super) ignore_read_data: bool,
    pub(super) level_triggered: bool,
}

impl StreamSequencer {
    pub(super) fn new() -> StreamSequencer {
        StreamSequencer {
            stream_id: 0,
            buffered_frames: StreamSequencerBuffer::new(STREAM_RECEIVE_WINDOW_LIMIT),
            highest_offset: 0,
            close_offset: u64::MAX,
            reliable_offset: 0,
            blocked: false,
            num_frames_received: 0,
            num_duplicate_frames_received: 0,
            ignore_read_data: false,
            level_triggered: false,
        }
    }

    /// Returns the number of flushed bytes and whether data became available.
    pub(super) fn on_stream_frame(&mut self, f: &QuicFrame) -> Result<(u64, bool), ConnectionError> {
        self.stream_id = f.id;
        self.num_frames_received += 1;
        let data_len = f.data.len() as u64;
        let mut data_available = false;
        if f.fin {
            data_available = self.close_stream_at_offset(f.offset + data_len)?;
            if data_len == 0 {
                return Ok((0, data_available));
            }
        }
        if data_len == 0 {
            return Ok((0, false));
        }
        let (flushed, notify) = self.on_frame_data(f.offset, &f.data, f.typ)?;
        Ok((flushed, data_available || notify))
    }

    pub(super) fn on_crypto_frame(&mut self, f: &QuicFrame) -> Result<bool, ConnectionError> {
        self.stream_id = MAX_QUIC_STREAM_ID;
        self.num_frames_received += 1;
        if f.data.is_empty() {
            return Ok(false);
        }
        let (_, data_available) = self.on_frame_data(f.offset, &f.data, F_CRYPTO)?;
        Ok(data_available)
    }

    pub(super) fn on_reliable_reset(&mut self, reliable_size: u64) {
        self.reliable_offset = reliable_size;
    }

    fn on_frame_data(
        &mut self,
        byte_offset: u64,
        data_buffer: &[u8],
        frame_type: u64,
    ) -> Result<(u64, bool), ConnectionError> {
        self.highest_offset = max_bytes(self.highest_offset, byte_offset + data_buffer.len() as u64);
        let previous_readable_bytes = self.buffered_frames.readable_bytes();
        let bytes_written = match self.buffered_frames.on_stream_data(byte_offset, data_buffer) {
            Ok(bytes_written) => bytes_written,
            Err(mut stream_err) => {
                stream_err.frame_type = frame_type;
                let mut reason =
                    format!("Stream {}: {}: ", self.stream_id, quic_error_code_to_string(stream_err.internal))
                        .into_bytes();
                reason.append(&mut stream_err.reason);
                stream_err.reason = reason;
                return Err(stream_err);
            }
        };
        if bytes_written == 0 {
            self.num_duplicate_frames_received += 1;
            return Ok((0, false));
        }
        if self.blocked {
            return Ok((0, false));
        }
        if self.level_triggered {
            if self.buffered_frames.readable_bytes() > previous_readable_bytes {
                if self.ignore_read_data {
                    return Ok((self.flush_buffered_frames(), false));
                }
                return Ok((0, true));
            }
            return Ok((0, false));
        }
        let stream_unblocked = previous_readable_bytes == 0 && self.buffered_frames.readable_bytes() > 0;
        if stream_unblocked {
            if self.ignore_read_data {
                return Ok((self.flush_buffered_frames(), false));
            }
            return Ok((0, true));
        }
        Ok((0, false))
    }

    pub(super) fn close_stream_at_offset(&mut self, offset: u64) -> Result<bool, ConnectionError> {
        if self.close_offset != u64::MAX && offset != self.close_offset {
            return Err(new_connection_close_frame(
                Q_STREAM_SEQUENCER_INVALID_STATE,
                0,
                format!(
                    "Stream {} received new final offset: {}, which is different from close offset: {}",
                    self.stream_id, offset, self.close_offset
                ),
                F_STREAM,
            ));
        }
        if offset < self.highest_offset {
            return Err(new_connection_close_frame(
                Q_STREAM_SEQUENCER_INVALID_STATE,
                0,
                format!(
                    "Stream {} received fin with offset: {}, which reduces current highest offset: {}",
                    self.stream_id, offset, self.highest_offset
                ),
                F_STREAM,
            ));
        }
        if offset < self.reliable_offset {
            return Err(new_connection_close_frame(
                Q_STREAM_MULTIPLE_OFFSET,
                0,
                format!(
                    "Stream {} received fin with offset: {}, which reduces current reliable offset: {}",
                    self.stream_id, offset, self.reliable_offset
                ),
                F_STREAM,
            ));
        }
        self.close_offset = offset;
        Ok(self.maybe_close_stream())
    }

    pub(super) fn maybe_close_stream(&mut self) -> bool {
        if self.blocked || !self.is_closed() {
            return false;
        }
        let data_available = !self.ignore_read_data;
        self.buffered_frames.clear();
        data_available
    }

    pub(super) fn get_readable_regions<'a>(&'a self, iov: &mut [&'a [u8]]) -> usize {
        self.buffered_frames.get_readable_regions(iov)
    }

    pub(super) fn get_readable_region(&self) -> &[u8] {
        self.buffered_frames.get_readable_region()
    }

    pub(super) fn peek_region(&self, offset: u64) -> &[u8] {
        self.buffered_frames.peek_region(offset)
    }

    pub(super) fn readv(&mut self, iov: &mut [&mut [u8]]) -> Result<usize, ConnectionError> {
        self.buffered_frames.readv(iov).map_err(|mut err| {
            let mut reason = format!("Stream {}: ", self.stream_id).into_bytes();
            reason.append(&mut err.reason);
            err.reason = reason;
            err
        })
    }

    pub(super) fn has_bytes_to_read(&self) -> bool {
        self.buffered_frames.has_bytes_to_read()
    }
    pub(super) fn readable_bytes(&self) -> u64 {
        self.buffered_frames.readable_bytes()
    }
    pub(super) fn is_closed(&self) -> bool {
        self.buffered_frames.bytes_consumed() >= self.close_offset
    }

    pub(super) fn mark_consumed(&mut self, num_bytes_consumed: u64) -> bool {
        self.buffered_frames.mark_consumed(num_bytes_consumed)
    }

    pub(super) fn set_blocked_until_flush(&mut self) {
        self.blocked = true;
    }

    pub(super) fn set_unblocked(&mut self) -> bool {
        self.blocked = false;
        self.is_closed() || self.has_bytes_to_read()
    }

    pub(super) fn stop_reading(&mut self) -> u64 {
        if self.ignore_read_data {
            return 0;
        }
        self.ignore_read_data = true;
        self.flush_buffered_frames()
    }

    pub(super) fn release_buffer(&mut self) {
        self.buffered_frames.release_whole_buffer();
    }

    pub(super) fn release_buffer_if_empty(&mut self) {
        if self.buffered_frames.empty() {
            self.buffered_frames.release_whole_buffer();
        }
    }

    pub(super) fn flush_buffered_frames(&mut self) -> u64 {
        let bytes_flushed = self.buffered_frames.flush_buffered_frames();
        self.maybe_close_stream();
        bytes_flushed
    }

    pub(super) fn num_bytes_buffered(&self) -> u64 {
        self.buffered_frames.bytes_buffered()
    }
    pub(super) fn num_bytes_consumed(&self) -> u64 {
        self.buffered_frames.bytes_consumed()
    }

    pub(super) fn is_all_data_available(&self) -> bool {
        self.num_bytes_consumed() + self.num_bytes_buffered() >= self.close_offset
    }

    pub(super) fn debug_string(&self) -> String {
        format!(
            "QuicStreamSequencer:  bytes buffered: {}\n  bytes consumed: {}\n  first missing byte: {}\n  next expected byte: {}\n  received frames: {}\n  has bytes to read: {}\n  frames received: {}\n  close offset bytes: {}\n  is closed: {}",
            self.num_bytes_buffered(),
            self.num_bytes_consumed(),
            self.buffered_frames.first_missing_byte(),
            self.buffered_frames.next_expected_byte(),
            self.buffered_frames.received_frames_debug_string(),
            self.has_bytes_to_read(),
            self.num_frames_received,
            self.close_offset,
            self.is_closed()
        )
    }
}
