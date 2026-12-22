// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/{quic_spdy_session,quic_spdy_client_session_base}.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::TimeTicks;

impl Session {
    pub(super) fn should_keep_connection_alive(&self) -> bool {
        self.get_num_active_streams() + self.pending_stream_map.borrow().size() as i64 > 0
            || self.num_outgoing_draining_streams.get() > 0
    }

    pub(super) fn uses_pending_stream_for_frame(&self, typ: u64, stream_id: u32) -> bool {
        self.application.borrow().is_some()
            && (typ == F_STREAM || typ == F_RST_STREAM)
            && get_stream_type(stream_id, self.is_incoming_stream(stream_id)) == StreamType::ReadUnidirectional
    }

    pub(super) fn process_read_unidirectional_pending_stream(
        &self,
        pending: &PendingStream,
    ) -> Result<Option<Rc<Stream>>, QuicError> {
        let (stream_type, stream_type_length, buffered, close_offset) = {
            let sequencer = pending.sequencer.borrow();
            let iov = sequencer.get_readable_region();
            if iov.is_empty() {
                return Ok(None);
            }
            let mut reader = QuicDataReader::new(iov);
            let stream_type_length = reader.peek_var_int62_length();
            let mut stream_type = 0;
            let stream_type = reader.read_var_int62(&mut stream_type).then_some(stream_type);
            (stream_type, stream_type_length, sequencer.num_bytes_buffered(), sequencer.close_offset)
        };
        let Some(stream_type) = stream_type else {
            if buffered as u64 == close_offset {
                pending.pending_mark_consumed(close_offset);
            }
            return Ok(None);
        };
        pending.pending_mark_consumed(stream_type_length as u64);

        // The HTTP/3 session owns the control stream and two QPACK decoders.
        // As in OnAlpsData, it may reenter the transport.
        let on_data_available = match self.application() {
            Some(app) => app.process_read_unidirectional_pending_stream(stream_type, pending),
            None => Ok(None),
        };
        self.check_error()?;
        if let Some(on_data_available) = on_data_available? {
            let stream = Stream::from_pending(pending, true);
            *stream.on_data_available.borrow_mut() = Some(on_data_available);
            stream.static_type.set(stream_type);
            {
                let mut sequencer = stream.sequencer.borrow_mut();
                sequencer.level_triggered = stream_type == 0;
                sequencer.set_blocked_until_flush();
            }
            self.activate_stream(&stream);
            return Ok(Some(stream));
        }

        self.maybe_send_stop_sending_frame(pending.id, reset_error_from_internal(R_STREAM_STREAM_CREATION_ERROR));
        pending.stop_reading();
        self.check_error()?;
        Ok(None)
    }

    /// The HTTP/3 visitor may synchronously write QPACK instructions.
    pub(super) fn maybe_bundle_opportunistically(&self) {
        if let Some(app) = self.application() {
            app.maybe_bundle_opportunistically();
        }
    }

    /// An opportunistic stream or control write shares the outer packet.
    /// The QPACK sender emptied its buffer before calling WriteOrBufferData.
    /// Its nested visit can bundle an ACK without reentering HTTP/3.
    pub(super) fn packet_for_bundled_data(&self) -> Option<&CurrentPacket> {
        if !self.creator.flusher_attached.get()
            || !self.crypto_stream.encryption_established.get()
            || self.is_writer_blocked()
        {
            return None;
        }
        let level = self.framer.get_encryption_level_to_send_application_data();
        let current = &self.creator.packet;
        if !current.is_empty() && current.borrow().encryption_level != level {
            return None;
        }
        let now = TimeTicks::now();
        // ConsumeData and ConsumeRetransmittableControlFrame check write
        // permission after bundling. An ACK can start a packet during pacing.
        let p = self.scoped_packet_flusher(now).packet_at_level(level);
        if let Some(p) = p {
            self.maybe_bundle_ack(p, now);
        }
        p
    }

    /// Use the same packet scope for a peer reset, a local reset and a
    /// receive-window update. QPACK clears its buffer before reentering us.
    pub(super) fn bundle_control_frame(&self) {
        let prior_writes = self.flusher.direct.borrow().len();
        self.flusher.depth.add(1);
        self.maybe_bundle_opportunistically();
        self.flusher.depth.sub(1);
        if self.framer.is_processing_packet.get() {
            self.take_write_completion();
        }
        if self.has_error() || !self.crypto_stream.encryption_established.get() {
            return;
        }
        // While the writer owns the packet buffer, OnCanWrite will resume
        // these instructions before the control frame that triggered them.
        let writes = self.flusher.direct.borrow().len();
        if writes > prior_writes {
            self.flusher.before_control.set(writes);
        }
        if prior_writes == 0 && self.flusher.active.borrow().is_none() {
            if let Some(p) = self.packet_for_bundled_data() {
                self.flusher.flush_direct_writes(p);
            }
        }
    }

    pub(super) fn on_spdy_new_encryption_key_available(
        &self,
        level: EncryptionLevel,
        encrypter: PacketCrypter,
    ) -> Result<(), QuicError> {
        self.on_session_new_encryption_key_available(level, encrypter);
        if self.crypto_stream.encryption_established.get() {
            if let Some(app) = self.application() {
                let result = app.send_initial_data();
                self.check_error()?;
                return result;
            }
        }
        Ok(())
    }

    pub(super) fn on_datagram_received(&self, datagram: &[u8]) -> Result<(), QuicError> {
        let Some(app) = self.application() else {
            return Ok(());
        };
        let result = app.on_datagram_received(datagram);
        self.check_error()?;
        result
    }
}
