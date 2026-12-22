// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;

use super::*;

/// The error that also closes the connection.
fn fail_stream_write(s: &Session, code: QuicErrorCode, details: String, frame_type: u64) -> QuicError {
    let err: QuicError = new_connection_close_frame(code, 0, details, frame_type).into();
    s.fail(err.clone(), false);
    err
}

impl Stream {
    /// WriteOrBufferData copies the whole fragment and its optional FIN as
    /// one operation. As in QuicStream, this path does not enforce the buffered
    /// data threshold. The HTTP layer uses it for control streams and headers.
    /// HTTP/3 writes bodies through WriteOrBufferBody.
    pub fn write_or_buffer_data(&self, data: &[u8], fin: bool) -> Result<(), QuicError> {
        self.write_or_buffer_data_at_level(data, fin)
    }

    /// The checks that WriteOrBufferData and WriteMemSlices have in common.
    fn check_writable(&self) -> Result<(), QuicError> {
        let s = &self.session;
        if self.fin_buffered.get() {
            return Err(QuicError::Closed);
        }
        if self.write_side_closed.get() {
            if self.typ.get() == StreamType::ReadUnidirectional {
                return Err(fail_stream_write(
                    s,
                    Q_TRY_TO_WRITE_DATA_ON_READ_UNIDIRECTIONAL_STREAM,
                    "Try to send data on read unidirectional stream".into(),
                    0,
                ));
            }
            return Err(QuicError::Closed);
        }
        s.check_error()
    }

    /// All outbound calls use GetEncryptionLevelToSendApplicationData. The
    /// packet loop resolves that level in applicationPacket when it invokes
    /// WriteBufferedData, including writes resumed after 0-RTT rejection.
    pub(super) fn write_or_buffer_data_at_level(&self, data: &[u8], fin: bool) -> Result<(), QuicError> {
        let s = &self.session;
        if let Err(err) = self.write_error() {
            if self.proxy_write_stopped() {
                return Ok(());
            }
            return Err(err);
        }
        if data.is_empty() && !fin {
            return Ok(());
        }
        self.check_writable()?;

        self.fin_buffered.set(fin);
        let had_buffered_data = self.has_buffered_data();
        if !data.is_empty() {
            let offset = self.send_buffer.borrow().stream_offset;
            if MAX_STREAM_LENGTH - offset < data.len() as u64 {
                let details = format!("Write too many data via stream {}", self.id);
                return Err(fail_stream_write(s, Q_STREAM_LENGTH_OVERFLOW, details, F_STREAM));
            }
            self.send_buffer.borrow_mut().save_stream_data(data);
        }

        if (!had_buffered_data || self.direct_write.get()) && (self.has_buffered_data() || self.fin_buffered.get()) {
            // Write the decoder instructions before returning to the outer
            // ConsumeData, ConsumeRetransmittableControlFrame or ACK alarm.
            if !had_buffered_data && self.is_static.get() && self.static_type.get() == 3 {
                if let Some(p) = s.packet_for_bundled_data() {
                    let end = self.send_buffer.borrow().stream_offset;
                    if self.write_buffered_data(p, &StreamWrite::new(self.strong(), end, fin)) {
                        return Ok(());
                    }
                }
            }
            s.flusher.push(&self.strong());
        }
        Ok(())
    }

    /// OnCanWrite is called for retransmission or after PopFront. The
    /// return value only tells the packet loop when to yield to the socket.
    pub(super) fn on_can_write(&self, p: &CurrentPacket) -> bool {
        if self.has_pending_retransmission() {
            return self.write_pending_retransmission(p);
        }
        if self.write_side_closed.get() {
            return true;
        }
        if self.has_buffered_data() || self.fin_buffered.get() && !self.fin_sent.get() {
            let active = self.session.flusher.active.borrow().clone();
            return match active {
                Some(active) => self.write_buffered_data(p, &active),
                None => true,
            };
        }
        true
    }

    fn maybe_send_blocked(&self) {
        let s = &self.session;
        self.flow_controller.maybe_send_blocked();
        s.flow_controller.maybe_send_blocked();
        if !self.write_side_closed.get() && s.flow_controller.is_blocked() && !self.flow_controller.is_blocked() {
            self.direct_write.set(false);
            s.mark_connection_level_write_blocked(self.id);
        }
        if s.control_frame_manager.willing_to_write() {
            s.signal();
        }
    }

    pub(super) fn write_mem_slices(
        &self,
        span: Vec<Vec<u8>>,
        fin: bool,
        buffer_unconditionally: bool,
    ) -> Result<(u64, bool), QuicError> {
        let s = &self.session;
        if let Err(err) = self.write_error() {
            if self.proxy_write_stopped() {
                return Ok((0, false));
            }
            return Err(err);
        }
        if span.is_empty() && !fin {
            return Ok((0, false));
        }
        self.check_writable()?;
        let had_buffered_data = self.has_buffered_data();
        let (mut consumed, mut fin_consumed) = (0, false);
        if self.can_write_new_data() || span.is_empty() || buffer_unconditionally {
            fin_consumed = fin;
            if !span.is_empty() {
                let (offset, stream_offset) = {
                    let mut send_buffer = self.send_buffer.borrow_mut();
                    let offset = send_buffer.stream_offset;
                    consumed = send_buffer.save_mem_slice_span(span);
                    (offset, send_buffer.stream_offset)
                };
                if offset > stream_offset || MAX_STREAM_LENGTH < stream_offset {
                    let details = format!("Write too many data via stream {}", self.id);
                    return Err(fail_stream_write(s, Q_STREAM_LENGTH_OVERFLOW, details, 0));
                }
            }
            self.fin_buffered.set(fin_consumed);
            if (!had_buffered_data || self.direct_write.get())
                && (self.has_buffered_data() || self.fin_buffered.get())
            {
                s.flusher.push(&self.strong());
            }
        }
        Ok((consumed, fin_consumed))
    }

    fn add_bytes_sent(&self, n: u64) {
        self.flow_controller.add_bytes_sent(n);
        self.session.flow_controller.add_bytes_sent(n);
    }

    /// RetransmitStreamData subtracts already acknowledged bytes and handles
    /// an outstanding FIN even when the entire payload has been acknowledged.
    pub(super) fn retransmit_stream_data(
        &self,
        flusher: &ScopedPacketFlusher,
        frame: &FrameRecord,
        typ: TransmissionType,
    ) -> bool {
        let s = &self.session;
        let mut retransmission = IntervalSet::new();
        retransmission.add(frame.offset, frame.offset + frame.length);
        retransmission.difference_set(&self.send_buffer.borrow().bytes_acked);
        let mut retransmit_fin = frame.fin && self.fin_outstanding.get();
        if retransmission.is_empty() && !retransmit_fin {
            return true;
        }
        let Some(p) = flusher.application_packet(typ) else {
            return false;
        };
        let fast = Cell::new(false);
        for interval in retransmission.iter() {
            let retransmission_offset = interval.lo;
            let retransmission_length = interval.length();
            let stream_bytes_written = self.send_buffer.borrow().stream_bytes_written;
            let can_bundle_fin =
                retransmit_fin && retransmission_offset + retransmission_length == stream_bytes_written;
            let (bytes_consumed, fin_consumed) = s.writev_data(
                p,
                self,
                retransmission_length,
                retransmission_offset,
                can_bundle_fin,
                typ,
                &fast,
            );
            self.on_stream_frame_retransmitted(retransmission_offset, bytes_consumed, fin_consumed);
            if can_bundle_fin {
                retransmit_fin = !fin_consumed;
            }
            if bytes_consumed < retransmission_length || (can_bundle_fin && !fin_consumed) {
                return false;
            }
        }
        if retransmit_fin {
            let stream_bytes_written = self.send_buffer.borrow().stream_bytes_written;
            let (_, fin_consumed) = s.writev_data(p, self, 0, stream_bytes_written, true, typ, &fast);
            if !fin_consumed {
                return false;
            }
        }
        true
    }

    pub(super) fn write_stream_data(&self, offset: u64, data_length: u64, writer: &mut QuicDataWriter) -> bool {
        self.send_buffer.borrow_mut().write_stream_data(offset, data_length, writer)
    }

    pub(super) fn write_buffered_data(&self, p: &CurrentPacket, w: &StreamWrite) -> bool {
        let s = &self.session;
        if s.should_yield(self) {
            self.direct_write.set(false);
            s.mark_connection_level_write_blocked(self.id);
            return true;
        }
        // A queued WriteOrBufferData observes its own end, before any later writes.
        let stream_bytes_written = self.send_buffer.borrow().stream_bytes_written;
        let mut write_length = w.end.wrapping_sub(stream_bytes_written);
        let fin_with_zero_data = w.fin && write_length == 0;
        let mut fin = w.fin;
        let send_window = self.calculate_send_window_size();
        if send_window == 0 && !fin_with_zero_data {
            self.direct_write.set(false);
            self.maybe_send_blocked();
            return true;
        }
        if write_length > send_window {
            fin = false;
            write_length = send_window;
        }
        let (consumed, fin_consumed) = s.writev_data(
            p,
            self,
            write_length,
            stream_bytes_written,
            fin,
            TransmissionType::NotRetransmission,
            &w.fast,
        );
        self.send_buffer.borrow_mut().on_stream_data_consumed(consumed);
        self.add_bytes_sent(consumed);
        if self.write_side_closed.get() {
            return true;
        }
        if consumed == write_length {
            if !fin_with_zero_data {
                self.maybe_send_blocked();
            }
            if fin && fin_consumed {
                self.fin_sent.set(true);
                self.fin_outstanding.set(true);
                if self.fin_received.get() {
                    s.stream_draining(self);
                }
                self.close_write_side();
            } else if fin && !fin_consumed {
                self.direct_write.set(false);
                s.mark_connection_level_write_blocked(self.id);
            }
        } else {
            // QUICHE ConsumeData keeps building packets until it is blocked.
            // Resume that call after the current datagram. A pacing or writer
            // block instead moves it to the blocked list in pauseStreamWrites.
            s.flusher.continuing.set(true);
        }
        if consumed < write_length {
            return false;
        }
        if self.send_buffer.borrow().stream_bytes_written < w.end {
            self.direct_write.set(false);
        }
        true
    }

    pub fn buffered_data_bytes(&self) -> u64 {
        let send_buffer = self.send_buffer.borrow();
        send_buffer.stream_offset - send_buffer.stream_bytes_written
    }

    pub(super) fn can_write_new_data(&self) -> bool {
        self.buffered_data_bytes() < BUFFERED_DATA_THRESHOLD as u64
    }

    pub(super) fn can_write_new_data_after_data(&self, length: u64) -> bool {
        self.buffered_data_bytes() + length < BUFFERED_DATA_THRESHOLD as u64
    }

    pub(super) fn has_buffered_data(&self) -> bool {
        self.buffered_data_bytes() > 0
    }

    pub(super) fn has_pending_retransmission(&self) -> bool {
        self.send_buffer.borrow().has_pending_retransmission() || self.fin_lost.get()
    }

    fn write_pending_retransmission(&self, p: &CurrentPacket) -> bool {
        let s = &self.session;
        let typ = TransmissionType::LossRetransmission;
        while self.has_pending_retransmission() {
            let (pending, stream_bytes_written) = {
                let send_buffer = self.send_buffer.borrow();
                let pending =
                    send_buffer.has_pending_retransmission().then(|| send_buffer.next_pending_retransmission());
                (pending, send_buffer.stream_bytes_written)
            };
            match pending {
                None => {
                    let (_, fin_consumed) =
                        s.writev_data(p, self, 0, stream_bytes_written, true, typ, &s.flusher.loss_fast);
                    self.fin_lost.set(!fin_consumed);
                    if self.fin_lost.get() {
                        return false;
                    }
                }
                Some(pending) => {
                    let can_bundle_fin =
                        self.fin_lost.get() && pending.offset + pending.length == stream_bytes_written;
                    let (consumed, fin_consumed) = s.writev_data(
                        p,
                        self,
                        pending.length,
                        pending.offset,
                        can_bundle_fin,
                        typ,
                        &s.flusher.loss_fast,
                    );
                    self.on_stream_frame_retransmitted(pending.offset, consumed, fin_consumed);
                    if consumed < pending.length || (can_bundle_fin && !fin_consumed) {
                        s.flusher.continuing.set(consumed != 0);
                        return false;
                    }
                }
            }
            if s.flusher.loss_fast.replace(false) {
                return false;
            }
        }
        true
    }

    pub(super) fn calculate_send_window_size(&self) -> u64 {
        min_bytes(self.flow_controller.send_window_size(), self.session.flow_controller.send_window_size())
    }
}
