// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/quic_spdy_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

/// The CONNECT client normally has no packet acknowledgement listener.
pub(super) trait StreamAckListener {
    fn on_packet_acked(&self, bytes: i32, ack_delay_time: TimeDelta);
    fn on_packet_retransmitted(&self, bytes: i32);
}

/// QuicSpdyStream enables level triggering for HTTP/3 after the base stream
/// is initialized. Static send streams use QuicStream directly.
pub(super) fn new_spdy_stream(id: u32, session: &Session) -> Rc<Stream> {
    let st = Stream::new(id, session, false);
    st.sequencer.borrow_mut().level_triggered = true;
    st
}

impl Stream {
    /// WriteOrBufferBody is QuicSpdyStream::WriteOrBufferBody. Both writes share
    /// a packet flusher. Keep them separate through ConsumeData, which checks
    /// header room even if it later coalesces the STREAM frames.
    pub fn write_or_buffer_body(&self, header: &[u8], body: &[u8], fin: bool) -> Result<usize, QuicError> {
        let _flusher = self.scoped_packet_flusher();
        if !header.is_empty() {
            self.write_data_frame_header(header, true)?;
        }
        self.write_or_buffer_data_at_level(body, fin)?;
        Ok(body.len())
    }

    /// WriteHeadersFrame is the transport portion of QuicSpdyStream::WriteHeadersImpl.
    /// The HTTP/3 encoder has serialized both the frame header and QPACK block.
    pub fn write_headers_frame(&self, header: &[u8], encoded_headers: &[u8], fin: bool) -> Result<(), QuicError> {
        let offset = self.send_buffer.borrow().stream_offset;
        self.unacked_frame_headers_offsets.borrow_mut().add(offset, offset + header.len() as u64);
        self.write_or_buffer_data_at_level(&[header, encoded_headers].concat(), fin)
    }

    /// HTTP/3 serializes the DATA header before handing it to the transport.
    /// A DATA header is at most nine bytes, so the buffer always copies it
    /// inline.
    pub(super) fn write_data_frame_header(&self, header: &[u8], force_write: bool) -> Result<bool, QuicError> {
        let can_write = self.can_write_new_data_after_data(header.len() as u64);
        if !can_write && !force_write {
            return Ok(false);
        }
        let offset = self.send_buffer.borrow().stream_offset;
        self.unacked_frame_headers_offsets.borrow_mut().add(offset, offset + header.len() as u64);
        if can_write {
            self.write_mem_slices(vec![header.to_vec()], false, false)?;
        } else {
            self.write_or_buffer_data_at_level(header, false)?;
        }
        Ok(true)
    }

    pub(super) fn on_new_data_acked(
        &self,
        offset: u64,
        data_length: u64,
        newly_acked_length: u64,
        _: TimeTicks,
        ack_delay_time: TimeDelta,
        _: bool,
    ) {
        let newly_acked_header_length = self.get_num_frame_headers_in_interval(offset, data_length);
        self.unacked_frame_headers_offsets.borrow_mut().difference(offset, offset + data_length);
        let ack_listener = self.ack_listener.borrow().clone();
        if let Some(ack_listener) = ack_listener {
            ack_listener
                .on_packet_acked(newly_acked_length.wrapping_sub(newly_acked_header_length) as i32, ack_delay_time);
        }
    }

    pub(super) fn on_spdy_stream_frame_retransmitted(&self, offset: u64, data_length: u64) {
        let retransmitted_header_length = self.get_num_frame_headers_in_interval(offset, data_length);
        let ack_listener = self.ack_listener.borrow().clone();
        if let Some(ack_listener) = ack_listener {
            ack_listener.on_packet_retransmitted(data_length.wrapping_sub(retransmitted_header_length) as i32);
        }
    }

    pub(super) fn get_num_frame_headers_in_interval(&self, offset: u64, data_length: u64) -> u64 {
        let mut newly_acked = IntervalSet::new();
        newly_acked.add(offset, offset + data_length);
        newly_acked.intersection(&self.unacked_frame_headers_offsets.borrow());
        newly_acked.iter().map(Interval::length).sum()
    }
}
