// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_crypto_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::ops::Deref;
use std::rc::Rc;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

/// Deref reaches the parser, whose methods the TLS callbacks share.
pub(super) struct QuicCryptoStream {
    pub(super) substreams: [CryptoSubstream; SPACE_COUNT],
    pub(super) parser: Rc<TLSClientHandshaker>,
    /// The connection has closed: stream.parser == nil.
    pub(super) released: Cell<bool>,
}

impl Deref for QuicCryptoStream {
    type Target = TLSClientHandshaker;
    fn deref(&self) -> &TLSClientHandshaker {
        &self.parser
    }
}

pub(super) struct CryptoSubstream {
    pub(super) sequencer: RefCell<StreamSequencer>,
    pub(super) send_buffer: RefCell<StreamSendBufferInlining>,
    pub(super) middle: Cell<Interval>,
}

impl Default for CryptoSubstream {
    fn default() -> CryptoSubstream {
        CryptoSubstream {
            sequencer: RefCell::new(StreamSequencer::new()),
            send_buffer: RefCell::default(),
            middle: Cell::default(),
        }
    }
}

impl CryptoSubstream {
    fn discard(&self) {
        self.sequencer.replace(StreamSequencer::new());
        self.send_buffer.take();
        self.middle.take();
    }
}

impl QuicCryptoStream {
    pub(super) fn new(parser: Rc<TLSClientHandshaker>) -> QuicCryptoStream {
        QuicCryptoStream { substreams: Default::default(), parser, released: Cell::new(false) }
    }

    /// The zero value that replaces the stream when the connection closes.
    pub(super) fn release(&self) {
        self.released.set(true);
        for substream in &self.substreams {
            substream.discard();
        }
    }

    fn substream(&self, level: EncryptionLevel) -> &CryptoSubstream {
        &self.substreams[get_packet_number_space(level).idx()]
    }

    pub(super) fn on_crypto_frame(&self, f: &QuicFrame<'_>) -> Result<(), QuicError> {
        let level = self.parser.live_session().last_received_packet_info.get().decrypted_level;
        if !self.parser.is_crypto_frame_expected_for_encryption_level(level) {
            let details = format!("CRYPTO_FRAME is unexpectedly received at level {level}");
            return Err(new_connection_close_frame(Q_PROTOCOL_VIOLATION, 0, details, F_CRYPTO).into());
        }
        let sequencer = &self.substream(level).sequencer;
        let available = sequencer.borrow_mut().on_crypto_frame(f)?;
        if available {
            self.on_data_available_in_sequencer(sequencer, level)?;
        }
        let num_bytes_buffered = sequencer.borrow().num_bytes_buffered();
        if num_bytes_buffered > self.parser.buffer_size_limit_for_level(level) {
            return Err(new_connection_close_frame(
                Q_FLOW_CONTROL_RECEIVED_TOO_MUCH_DATA,
                0,
                "Too much crypto data received",
                F_CRYPTO,
            )
            .into());
        }
        Ok(())
    }

    fn on_data_available_in_sequencer(
        &self,
        sequencer: &RefCell<StreamSequencer>,
        level: EncryptionLevel,
    ) -> Result<(), QuicError> {
        loop {
            let data = sequencer.borrow().get_readable_region().to_vec();
            if data.is_empty() {
                return Ok(());
            }
            self.parser.handle_data(boring_level(level), &data)?;
            sequencer.borrow_mut().mark_consumed(data.len() as u64);
            // TlsHandshaker::InputBytesRemaining always returns zero.
            if self.parser.one_rtt_keys_available() {
                sequencer.borrow_mut().release_buffer_if_empty();
            }
        }
    }

    pub(super) fn write_crypto_data(&self, level: EncryptionLevel, data: &[u8]) -> Result<(), QuicError> {
        if data.is_empty() {
            return Ok(());
        }
        let s = self.parser.live_session();
        let had_buffered_data = self.has_buffered_crypto_frames();
        let send_buffer = &self.substream(level).send_buffer;
        let offset = send_buffer.borrow().stream_offset;
        send_buffer.borrow_mut().save_stream_data(data);
        if MAX_STREAM_LENGTH - offset < data.len() as u64 {
            return Err(new_connection_close_frame(
                Q_INTERNAL_ERROR,
                0,
                "Writing too much crypto handshake data",
                s.framer.current_frame_type.get(),
            )
            .into());
        }
        if had_buffered_data {
            return Ok(());
        }
        // Write immediately inside a packet callback. A call made without a
        // packet scope (e.g. the first ClientHello) resumes on OnCanWrite.
        let mut flusher = None;
        if s.creator.flusher_attached.get() && !s.is_writer_blocked() {
            flusher = Some(s.scoped_packet_flusher(TimeTicks::now()));
        }
        let (bytes_consumed, _) = s.send_session_crypto_data(
            flusher.as_ref(),
            level,
            data.len() as u64,
            offset,
            TransmissionType::NotRetransmission,
        );
        if let Some(flusher) = &flusher {
            if let Some(err) = &*flusher.err.borrow() {
                return Err(err.clone());
            }
        }
        send_buffer.borrow_mut().on_stream_data_consumed(bytes_consumed);
        s.check_error()
    }

    pub(super) fn neuter_stream_data_of_encryption_level(&self, level: EncryptionLevel) {
        let substream = self.substream(level);
        let mut send_buffer = substream.send_buffer.borrow_mut();
        // OnStreamDataAcked mutates bytesAcked. Traverse the complement of
        // the original intervals, including ranges queued for retransmission.
        let mut to_ack = send_buffer.bytes_acked.clone();
        to_ack.complement(0, send_buffer.stream_offset);
        for span in to_ack.iter() {
            send_buffer.on_stream_data_acked(span.lo, span.length());
        }
        substream.middle.take();
    }

    pub(super) fn on_crypto_frame_acked(&self, level: EncryptionLevel, frame: &FrameRecord, _: TimeDelta) -> bool {
        if self.released.get() {
            return false;
        }
        let (newly_acked_length, ok) =
            self.substream(level).send_buffer.borrow_mut().on_stream_data_acked(frame.offset, frame.length);
        if !ok {
            let s = self.parser.live_session();
            let err = new_connection_close_frame(
                Q_INTERNAL_ERROR,
                0,
                "Trying to ack unsent crypto data.",
                s.framer.current_frame_type.get(),
            );
            s.fail(err.into(), false);
            return false;
        }
        newly_acked_length > 0
    }

    pub(super) fn has_pending_crypto_retransmission(&self) -> bool {
        self.substreams.iter().any(|substream| substream.send_buffer.borrow().has_pending_retransmission())
    }

    pub(super) fn write_pending_crypto_retransmission(&self, flusher: &ScopedPacketFlusher) {
        for space in PacketNumberSpace::ALL {
            let send_buffer = &self.substreams[space.idx()].send_buffer;
            while send_buffer.borrow().has_pending_retransmission() {
                let pending = send_buffer.borrow().next_pending_retransmission();
                let bytes_consumed = self.retransmit_crypto_data(
                    flusher,
                    space,
                    pending.offset,
                    pending.length,
                    TransmissionType::HandshakeRetransmission,
                );
                if bytes_consumed < pending.length {
                    flusher.conn.flusher.continuing.set(true);
                    return;
                }
            }
        }
    }

    pub(super) fn write_buffered_crypto_frames(&self, flusher: &ScopedPacketFlusher) {
        for space in PacketNumberSpace::ALL {
            let send_buffer = &self.substreams[space.idx()].send_buffer;
            let (offset, data_length) = {
                let send_buffer = send_buffer.borrow();
                (send_buffer.stream_bytes_written, send_buffer.stream_offset - send_buffer.stream_bytes_written)
            };
            if data_length == 0 {
                continue;
            }
            let level = self.parser.get_encryption_level_to_send_crypto_data_of_space(space);
            let (bytes_consumed, _) = self.parser.live_session().send_session_crypto_data(
                Some(flusher),
                level,
                data_length,
                offset,
                TransmissionType::NotRetransmission,
            );
            send_buffer.borrow_mut().on_stream_data_consumed(bytes_consumed);
            if bytes_consumed < data_length {
                flusher.conn.flusher.continuing.set(true);
                break;
            }
        }
    }

    pub(super) fn has_buffered_crypto_frames(&self) -> bool {
        self.substreams.iter().any(|substream| {
            let send_buffer = substream.send_buffer.borrow();
            send_buffer.stream_offset > send_buffer.stream_bytes_written
        })
    }

    pub(super) fn write_crypto_frame(
        &self,
        level: EncryptionLevel,
        offset: u64,
        data_length: u64,
        writer: &mut QuicDataWriter,
    ) -> bool {
        self.substream(level).send_buffer.borrow_mut().write_stream_data(offset, data_length, writer)
    }

    pub(super) fn on_crypto_frame_lost(&self, level: EncryptionLevel, crypto_frame: &FrameRecord) {
        self.substream(level).send_buffer.borrow_mut().on_stream_data_lost(crypto_frame.offset, crypto_frame.length);
    }

    fn retransmit_crypto_data(
        &self,
        flusher: &ScopedPacketFlusher,
        space: PacketNumberSpace,
        offset: u64,
        length: u64,
        typ: TransmissionType,
    ) -> u64 {
        let level = self.parser.get_encryption_level_to_send_crypto_data_of_space(space);
        let (bytes_consumed, tail_length) =
            self.parser.live_session().send_session_crypto_data(Some(flusher), level, length, offset, typ);
        let mut send_buffer = self.substreams[space.idx()].send_buffer.borrow_mut();
        // MultiPacketChaosProtect can flush the first and last frames before
        // the middle. Retire just the two ranges carried in this datagram.
        send_buffer.on_stream_data_retransmitted(offset, bytes_consumed - tail_length);
        if tail_length != 0 {
            send_buffer.on_stream_data_retransmitted(offset + length - tail_length, tail_length);
        }
        bytes_consumed
    }

    pub(super) fn retransmit_data(
        &self,
        flusher: &ScopedPacketFlusher,
        level: EncryptionLevel,
        crypto_frame: &FrameRecord,
        typ: TransmissionType,
    ) -> bool {
        let mut retransmission = IntervalSet::new();
        retransmission.add(crypto_frame.offset, crypto_frame.offset + crypto_frame.length);
        retransmission.difference_set(&self.substream(level).send_buffer.borrow().bytes_acked);
        if retransmission.is_empty() {
            return true;
        }
        for interval in retransmission.iter() {
            let retransmission_offset = interval.lo;
            let retransmission_length = interval.length();
            let bytes_consumed = self.retransmit_crypto_data(
                flusher,
                get_packet_number_space(level),
                retransmission_offset,
                retransmission_length,
                typ,
            );
            if bytes_consumed < retransmission_length {
                return false;
            }
        }
        true
    }

    pub(super) fn is_frame_outstanding(&self, level: EncryptionLevel, offset: u64, length: u64) -> bool {
        self.substream(level).send_buffer.borrow().is_stream_data_outstanding(offset, length)
    }
}
