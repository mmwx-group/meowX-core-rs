// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::borrow::Cow;
use std::rc::Rc;

use super::*;
use crate::internal::quiche::common;

pub(super) fn is_ietf_frame_type_expected_for_encryption_level(frame_type: u64, level: EncryptionLevel) -> bool {
    match level {
        EncryptionLevel::Initial | EncryptionLevel::Handshake => {
            matches!(frame_type, F_CRYPTO | F_ACK | F_ACK_ECN | F_PING | F_PADDING | F_CONNECTION_CLOSE)
        }
        EncryptionLevel::EarlyData => {
            !(is_ietf_ack_frame(frame_type)
                || matches!(frame_type, F_HANDSHAKE_DONE | F_NEW_TOKEN | F_PATH_RESPONSE | F_RETIRE_CONNECTION_ID))
        }
        EncryptionLevel::Application => true,
        EncryptionLevel::LevelCount => false,
    }
}

pub(super) const IETF_STREAM_FRAME_FIN_BIT: u64 = 1;
pub(super) const IETF_STREAM_FRAME_LEN_BIT: u64 = 2;
pub(super) const IETF_STREAM_FRAME_OFF_BIT: u64 = 4;

impl QuicFramer {
    pub(super) fn process_ietf_frame_data(
        &self,
        reader: &mut QuicDataReader,
        header: &PacketHeader,
        decrypted_level: EncryptionLevel,
        visitor: &dyn QuicFramerVisitor,
    ) -> VisitorResult {
        // QUICHE closes from inside the visitor. Go returns its error first,
        // so preserve current_received_frame_type() before it is reset. This
        // includes TLS errors during CRYPTO and the original STREAM flag bits.
        match self.process_ietf_frames(reader, header, decrypted_level, visitor) {
            Err(QuicError::Connection(e))
                if !e.remote && !e.application && e.frame_type != self.current_frame_type.get() =>
            {
                let mut local = (*e).clone();
                local.frame_type = self.current_frame_type.get();
                Err(QuicError::Connection(Rc::new(local)))
            }
            result => result,
        }
    }

    fn process_ietf_frames(
        &self,
        reader: &mut QuicDataReader,
        header: &PacketHeader,
        decrypted_level: EncryptionLevel,
        visitor: &dyn QuicFramerVisitor,
    ) -> VisitorResult {
        if reader.is_done_reading() {
            self.set_detailed_error("Packet has no frames.");
            return self.raise_error(Q_MISSING_PAYLOAD);
        }
        while !reader.is_done_reading() {
            let mut frame_type = 0u64;
            let mut encoded_bytes = reader.bytes_remaining();
            if !reader.read_var_int62(&mut frame_type) {
                self.set_detailed_error("Unable to read frame type.");
                return self.raise_error(Q_INVALID_FRAME_DATA);
            }
            if !is_ietf_frame_type_expected_for_encryption_level(frame_type, decrypted_level) {
                self.set_detailed_error(format!(
                    "IETF frame type {} is unexpected at encryption level {}",
                    ietf_frame_type_string(frame_type),
                    decrypted_level
                ));
                return self.raise_error(Q_PROTOCOL_VIOLATION);
            }
            self.previous_frame_type.set(self.current_frame_type.get());
            self.current_frame_type.set(frame_type);
            encoded_bytes -= reader.bytes_remaining();
            if encoded_bytes != common::get_var_int62_len(frame_type) {
                self.set_detailed_error("Frame type not minimally encoded.");
                return self.raise_error(Q_PROTOCOL_VIOLATION);
            }

            let mut frame = QuicFrame { typ: frame_type, ..Default::default() };
            if is_ietf_stream_frame(frame_type) {
                if !self.process_ietf_stream_frame(reader, frame_type, &mut frame) {
                    return self.raise_error(Q_INVALID_STREAM_DATA);
                }
                visitor.on_stream_frame(&frame)?;
                continue;
            }
            match frame_type {
                F_PADDING => {
                    self.process_padding_frame(reader, &mut frame);
                    visitor.on_padding_frame(&frame)?;
                }
                F_RST_STREAM => {
                    if !self.process_ietf_reset_stream_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_RST_STREAM_DATA);
                    }
                    visitor.on_rst_stream_frame(&frame)?;
                }
                F_APPLICATION_CLOSE | F_CONNECTION_CLOSE => {
                    if !self.process_ietf_connection_close_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_CONNECTION_CLOSE_DATA);
                    }
                    visitor.on_connection_close_frame(&frame)?;
                }
                F_MAX_DATA => {
                    if !self.process_max_data_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_MAX_DATA_FRAME_DATA);
                    }
                    visitor.on_window_update_frame(&frame)?;
                }
                F_MAX_STREAM_DATA => {
                    if !self.process_max_stream_data_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_MAX_STREAM_DATA_FRAME_DATA);
                    }
                    visitor.on_window_update_frame(&frame)?;
                }
                F_MAX_STREAMS_BIDIRECTIONAL | F_MAX_STREAMS_UNIDIRECTIONAL => {
                    if !self.process_max_streams_frame(reader, &mut frame, frame_type) {
                        return self.raise_error(Q_MAX_STREAMS_DATA);
                    }
                    visitor.on_max_streams_frame(&frame)?;
                }
                F_PING => visitor.on_ping_frame(&frame)?,
                F_DATA_BLOCKED => {
                    if !self.process_data_blocked_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_BLOCKED_DATA);
                    }
                    visitor.on_blocked_frame(&frame)?;
                }
                F_STREAM_DATA_BLOCKED => {
                    if !self.process_stream_data_blocked_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_STREAM_BLOCKED_DATA);
                    }
                    visitor.on_blocked_frame(&frame)?;
                }
                F_STREAMS_BLOCKED_UNIDIRECTIONAL | F_STREAMS_BLOCKED_BIDIRECTIONAL => {
                    if !self.process_streams_blocked_frame(reader, &mut frame, frame_type) {
                        return self.raise_error(Q_STREAMS_BLOCKED_DATA);
                    }
                    visitor.on_streams_blocked_frame(&frame)?;
                }
                F_NEW_CONNECTION_ID => {
                    if !self.process_new_connection_id_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_NEW_CONNECTION_ID_DATA);
                    }
                    visitor.on_new_connection_id_frame(&frame)?;
                }
                F_RETIRE_CONNECTION_ID => {
                    if !self.process_retire_connection_id_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_RETIRE_CONNECTION_ID_DATA);
                    }
                    visitor.on_retire_connection_id_frame(&frame)?;
                }
                F_NEW_TOKEN => {
                    if !self.process_new_token_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_NEW_TOKEN);
                    }
                    visitor.on_new_token_frame(&frame)?;
                }
                F_STOP_SENDING => {
                    if !self.process_stop_sending_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_STOP_SENDING_FRAME_DATA);
                    }
                    visitor.on_stop_sending_frame(&frame)?;
                }
                F_ACK_RECEIVE_TIMESTAMPS | F_ACK_RECEIVE_TIMESTAMPS_ECN => {
                    // The Naive client never advertises ACK receive timestamps.
                    self.set_detailed_error("Unsupported frame type.");
                    return self.raise_error(Q_INVALID_FRAME_DATA);
                }
                F_ACK_ECN | F_ACK => {
                    if let Err(err) = self.process_ietf_ack_frame(reader, frame_type, visitor) {
                        let parse_err = self.raise_error(Q_INVALID_ACK_DATA);
                        // An ACK callback may have closed the connection before RaiseError.
                        return match err {
                            Some(err) => Err(err),
                            None => parse_err,
                        };
                    }
                }
                F_PATH_CHALLENGE => {
                    if !self.process_path_challenge_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_PATH_CHALLENGE_DATA);
                    }
                    visitor.on_path_challenge_frame(&frame)?;
                }
                F_PATH_RESPONSE => {
                    if !self.process_path_response_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_PATH_RESPONSE_DATA);
                    }
                    visitor.on_path_response_frame(&frame)?;
                }
                F_EXTENSION_DATAGRAM_NO_LENGTH_V99 | F_EXTENSION_DATAGRAM_V99 => {
                    let no_length = frame_type == F_EXTENSION_DATAGRAM_NO_LENGTH_V99;
                    if !self.process_datagram_frame(reader, no_length, &mut frame) {
                        return self.raise_error(Q_INVALID_DATAGRAM_DATA);
                    }
                    visitor.on_datagram_frame(&frame)?;
                }
                F_CRYPTO => {
                    if !self.process_crypto_frame(reader, header.get_encryption_level(), &mut frame) {
                        return self.raise_error(Q_INVALID_FRAME_DATA);
                    }
                    visitor.on_crypto_frame(&frame)?;
                }
                F_HANDSHAKE_DONE => visitor.on_handshake_done_frame(&frame)?,
                F_ACK_FREQUENCY => {
                    if !self.process_ack_frequency_frame(reader, &mut frame) {
                        return self.raise_error(Q_INVALID_FRAME_DATA);
                    }
                    visitor.on_ack_frequency_frame(&frame)?;
                }
                F_IMMEDIATE_ACK => visitor.on_immediate_ack_frame(&frame)?,
                F_RESET_STREAM_AT => {
                    self.set_detailed_error("RESET_STREAM_AT not enabled.");
                    return self.raise_error(Q_INVALID_FRAME_DATA);
                }
                _ => {
                    self.set_detailed_error("Illegal frame type.");
                    return self.raise_error(Q_INVALID_FRAME_DATA);
                }
            }
        }
        Ok(())
    }

    /// Records the detail and returns false.
    fn fail_frame(&self, detail: impl Into<Cow<'static, str>>) -> bool {
        self.set_detailed_error(detail);
        false
    }

    fn process_ietf_stream_frame<'a>(
        &self,
        r: &mut QuicDataReader<'a>,
        frame_type: u64,
        frame: &mut QuicFrame<'a>,
    ) -> bool {
        if !self.read_uint32_from_var_int62(r, F_STREAM, &mut frame.id) {
            return false;
        }
        frame.typ = F_STREAM;
        if frame_type & IETF_STREAM_FRAME_OFF_BIT != 0 {
            if !r.read_var_int62(&mut frame.offset) {
                return self.fail_frame("Unable to read stream data offset.");
            }
        } else {
            frame.offset = 0;
        }

        if frame_type & IETF_STREAM_FRAME_LEN_BIT != 0 {
            let mut length = 0u64;
            if !r.read_var_int62(&mut length) {
                return self.fail_frame("Unable to read stream data length.");
            }
            if length > 65535 {
                return self.fail_frame("Stream data length is too large.");
            }
            frame.data_length = length as u16;
        } else {
            frame.data_length = r.bytes_remaining() as u16;
        }
        frame.fin = frame_type & IETF_STREAM_FRAME_FIN_BIT != 0;
        let mut data: &[u8] = &[];
        if !r.read_string_piece(&mut data, frame.data_length as u64) {
            return self.fail_frame("Unable to read frame data.");
        }
        frame.data = Cow::Borrowed(data);
        true
    }

    fn process_crypto_frame<'a>(
        &self,
        r: &mut QuicDataReader<'a>,
        level: EncryptionLevel,
        frame: &mut QuicFrame<'a>,
    ) -> bool {
        frame.level = level;
        if !r.read_var_int62(&mut frame.offset) {
            return self.fail_frame("Unable to read crypto data offset.");
        }
        let mut length = 0u64;
        if !r.read_var_int62(&mut length) || length > 65535 {
            return self.fail_frame("Invalid data length.");
        }
        frame.data_length = length as u16;
        let mut data: &[u8] = &[];
        if !r.read_string_piece(&mut data, frame.data_length as u64) {
            return self.fail_frame("Unable to read frame data.");
        }
        frame.data = Cow::Borrowed(data);
        true
    }

    fn process_ack_frequency_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        let mut a = AckFrequencyFrame::default();
        if !r.read_var_int62(&mut a.sequence_number) {
            return self.fail_frame("Unable to read sequence number.");
        }
        if !r.read_var_int62(&mut a.ack_eliciting_threshold) {
            return self.fail_frame("Unable to read packet tolerance.");
        }
        let mut max_ack_delay_us = 0u64;
        if !r.read_var_int62(&mut max_ack_delay_us) {
            return self.fail_frame("Unable to read max_ack_delay_us.");
        }
        const MAX_ACK_DELAY_US_BOUND: u64 = 1 << 24;
        if max_ack_delay_us > MAX_ACK_DELAY_US_BOUND {
            return self.fail_frame("Invalid max_ack_delay_us.");
        }
        a.requested_max_ack_delay = microseconds(max_ack_delay_us as i64);
        if !r.read_var_int62(&mut a.reordering_threshold) {
            return self.fail_frame("Unable to read reordering_threshold.");
        }
        frame.frequency = Some(Box::new(a));
        true
    }

    /// Err(None) is a malformed frame, Err(Some) the visitor's own error.
    fn process_ietf_ack_frame(
        &self,
        r: &mut QuicDataReader,
        frame_type: u64,
        visitor: &dyn QuicFramerVisitor,
    ) -> Result<(), Option<QuicError>> {
        let invalid = |detail: Cow<'static, str>| -> Result<(), Option<QuicError>> {
            self.set_detailed_error(detail);
            Err(None)
        };
        let mut largest_acked = 0u64;
        if !r.read_var_int62(&mut largest_acked) {
            return invalid("Unable to read largest acked.".into());
        }
        if largest_acked < FIRST_SENDING_PACKET_NUMBER {
            return invalid("Largest acked is 0.".into());
        }
        let mut ack_delay_time_us = 0u64;
        if !r.read_var_int62(&mut ack_delay_time_us) {
            return invalid("Unable to read ack delay time.".into());
        }
        // Go durations are in nanoseconds. Saturate before conversion as well
        // as at the upstream QUIC varint bound.
        let exponent = self.peer_ack_delay_exponent.get();
        let ack_delay_time = if ack_delay_time_us >= MAX_VAR_INT >> exponent
            || ack_delay_time_us > (INFINITE_DURATION.in_microseconds() as u64) >> exponent
        {
            INFINITE_DURATION
        } else {
            microseconds((ack_delay_time_us << exponent) as i64)
        };
        if let Err(err) = visitor.on_ack_frame_start(largest_acked, ack_delay_time) {
            self.set_detailed_error("Visitor suppresses further processing of ACK frame.");
            return Err(Some(err));
        }

        let mut ack_block_count = 0u64;
        if !r.read_var_int62(&mut ack_block_count) {
            return invalid("Unable to read ack block count.".into());
        }
        let mut ack_block_value = 0u64;
        if !r.read_var_int62(&mut ack_block_value) {
            return invalid("Unable to read first ack block length.".into());
        }
        let mut block_high = largest_acked + 1;
        let mut block_low = largest_acked.wrapping_sub(ack_block_value);
        if ack_block_value + FIRST_SENDING_PACKET_NUMBER > largest_acked {
            return invalid(
                format!(
                    "Underflow with first ack block length {} largest acked is {}.",
                    ack_block_value + 1,
                    largest_acked
                )
                .into(),
            );
        }
        if !visitor.on_ack_range(block_low, block_high) {
            return invalid("Visitor suppresses further processing of ACK frame.".into());
        }
        while ack_block_count != 0 {
            let mut gap_block_value = 0u64;
            if !r.read_var_int62(&mut gap_block_value) {
                return invalid("Unable to read gap block value.".into());
            }
            if gap_block_value + 2 > block_low {
                return invalid(
                    format!(
                        "Underflow with gap block length {} previous ack block start is {}.",
                        gap_block_value + 1,
                        block_low
                    )
                    .into(),
                );
            }
            block_high = block_low - 1 - gap_block_value;
            if !r.read_var_int62(&mut ack_block_value) {
                return invalid("Unable to read ack block value.".into());
            }
            if ack_block_value + FIRST_SENDING_PACKET_NUMBER > block_high - 1 {
                return invalid(
                    format!(
                        "Underflow with ack block length {} latest ack block end is {}.",
                        ack_block_value + 1,
                        block_high - 1
                    )
                    .into(),
                );
            }
            block_low = block_high - 1 - ack_block_value;
            if !visitor.on_ack_range(block_low, block_high) {
                return invalid("Visitor suppresses further processing of ACK frame.".into());
            }
            ack_block_count -= 1;
        }

        let mut ecn_counters = None;
        if ack_has_ecn(frame_type) {
            let mut counts = EcnCounts::default();
            if !r.read_var_int62(&mut counts.ect0) {
                return invalid("Unable to read ack ect_0_count.".into());
            }
            if !r.read_var_int62(&mut counts.ect1) {
                return invalid("Unable to read ack ect_1_count.".into());
            }
            if !r.read_var_int62(&mut counts.ce) {
                return invalid("Unable to read ack ecn_ce_count.".into());
            }
            ecn_counters = Some(counts);
        }
        if let Err(err) = visitor.on_ack_frame_end(block_low, ecn_counters) {
            self.set_detailed_error("Error occurs when visitor finishes processing the ACK frame.");
            return Err(Some(err));
        }
        Ok(())
    }

    fn process_padding_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) {
        frame.value = 1;
        while !r.is_done_reading() && r.peek_byte() == 0 {
            r.advance_pos(1);
            frame.value += 1;
        }
    }

    pub(super) fn process_datagram_frame<'a>(
        &self,
        r: &mut QuicDataReader<'a>,
        no_datagram_length: bool,
        f: &mut QuicFrame<'a>,
    ) -> bool {
        if no_datagram_length {
            let remaining = r.read_remaining_payload();
            f.data_length = remaining.len() as u16;
            f.data = Cow::Borrowed(&remaining[..f.data_length as usize]);
            return true;
        }
        let mut n = 0u64;
        if !r.read_var_int62(&mut n) {
            return self.fail_frame("Unable to read datagram length");
        }
        let mut data: &[u8] = &[];
        if !r.read_string_piece(&mut data, n) {
            return self.fail_frame("Unable to read datagram data");
        }
        f.data_length = n as u16;
        f.data = Cow::Borrowed(&data[..f.data_length as usize]);
        true
    }

    fn process_new_token_frame(&self, r: &mut QuicDataReader, f: &mut QuicFrame) -> bool {
        let mut n = 0u64;
        if !r.read_var_int62(&mut n) {
            return self.fail_frame("Unable to read new token length.");
        }
        if n > MAX_NEW_TOKEN_TOKEN_LENGTH {
            return self.fail_frame("Token length larger than maximum.");
        }
        let mut data: &[u8] = &[];
        if !r.read_string_piece(&mut data, n) {
            return self.fail_frame("Unable to read new token data.");
        }
        f.data = Cow::Owned(data.to_vec());
        true
    }

    fn process_ietf_connection_close_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        let mut e =
            ConnectionError { application: frame.typ == F_APPLICATION_CLOSE, remote: true, ..Default::default() };
        if !r.read_var_int62(&mut e.code) {
            return self.fail_frame("Unable to read connection close error code.");
        }
        if !e.application && !r.read_var_int62(&mut e.frame_type) {
            return self.fail_frame("Unable to read connection close frame type.");
        }
        let mut phrase_length = 0u64;
        if !r.read_var_int62(&mut phrase_length) {
            return self.fail_frame("Unable to read connection close error details.");
        }
        let mut phrase: &[u8] = &[];
        if !r.read_string_piece(&mut phrase, phrase_length) {
            return self.fail_frame("Unable to read connection close error details.");
        }
        e.reason = phrase.to_vec();
        maybe_extract_quic_error_code(&mut e);
        frame.close = Some(Rc::new(e));
        true
    }

    fn process_path_challenge_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        let mut data = vec![0u8; PATH_FRAME_BUFFER_SIZE];
        if !r.read_bytes(&mut data) {
            return self.fail_frame("Can not read path challenge data.");
        }
        frame.data = Cow::Owned(data);
        true
    }

    fn process_path_response_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        let mut data = vec![0u8; PATH_FRAME_BUFFER_SIZE];
        if !r.read_bytes(&mut data) {
            return self.fail_frame("Can not read path response data.");
        }
        frame.data = Cow::Owned(data);
        true
    }

    fn process_ietf_reset_stream_frame(&self, r: &mut QuicDataReader, f: &mut QuicFrame) -> bool {
        if !self.read_uint32_from_var_int62(r, F_RST_STREAM, &mut f.id) {
            return false;
        }
        if !r.read_var_int62(&mut f.value) {
            return self.fail_frame("Unable to read rst stream error code.");
        }
        f.reset_code = ietf_reset_stream_error_code_to_rst_stream_error_code(f.value);
        if !r.read_var_int62(&mut f.offset) {
            return self.fail_frame("Unable to read rst stream sent byte offset.");
        }
        true
    }

    fn process_stop_sending_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        if !self.read_uint32_from_var_int62(r, F_STOP_SENDING, &mut frame.id) {
            return false;
        }
        if !r.read_var_int62(&mut frame.value) {
            return self.fail_frame("Unable to read stop sending application error code.");
        }
        frame.reset_code = ietf_reset_stream_error_code_to_rst_stream_error_code(frame.value);
        true
    }

    fn process_max_data_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        frame.id = INVALID_STREAM_ID;
        if !r.read_var_int62(&mut frame.offset) {
            return self.fail_frame("Can not read MAX_DATA byte-offset");
        }
        true
    }

    fn process_max_stream_data_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        if !self.read_uint32_from_var_int62(r, F_MAX_STREAM_DATA, &mut frame.id) {
            return false;
        }
        if !r.read_var_int62(&mut frame.offset) {
            return self.fail_frame("Can not read MAX_STREAM_DATA byte-count");
        }
        true
    }

    fn process_max_streams_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame, frame_type: u64) -> bool {
        if !self.read_uint32_from_var_int62(r, frame_type, &mut frame.stream_count) {
            return false;
        }
        frame.typ = frame_type;
        true
    }

    fn process_data_blocked_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        frame.id = INVALID_STREAM_ID;
        if !r.read_var_int62(&mut frame.offset) {
            return self.fail_frame("Can not read blocked offset.");
        }
        true
    }

    fn process_stream_data_blocked_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        if !self.read_uint32_from_var_int62(r, F_STREAM_DATA_BLOCKED, &mut frame.id) {
            return false;
        }
        if !r.read_var_int62(&mut frame.offset) {
            return self.fail_frame("Can not read stream blocked offset.");
        }
        true
    }

    fn process_streams_blocked_frame(
        &self,
        r: &mut QuicDataReader,
        frame: &mut QuicFrame,
        frame_type: u64,
    ) -> bool {
        if !self.read_uint32_from_var_int62(r, frame_type, &mut frame.stream_count) {
            return false;
        }
        if frame.stream_count > MAX_STREAM_COUNT {
            return self.fail_frame("STREAMS_BLOCKED stream count exceeds implementation limit.");
        }
        frame.typ = frame_type;
        true
    }

    fn process_new_connection_id_frame(&self, r: &mut QuicDataReader, f: &mut QuicFrame) -> bool {
        let mut c = NewConnectionIDFrame::default();
        if !r.read_var_int62(&mut c.sequence_number) {
            return self.fail_frame("Unable to read new connection ID frame sequence number.");
        }
        if !r.read_var_int62(&mut c.retire_prior_to) {
            return self.fail_frame("Unable to read new connection ID frame retire_prior_to.");
        }
        if c.retire_prior_to > c.sequence_number {
            return self.fail_frame("Retire_prior_to > sequence_number.");
        }
        if !r.read_length_prefixed_connection_id(&mut c.connection_id) {
            return self.fail_frame("Unable to read new connection ID frame connection id.");
        }
        if c.connection_id.is_empty() {
            return self.fail_frame("Connection IDs in NEW_CONNECTION_ID cannot be empty.");
        }
        if !is_connection_id_valid_for_version(&c.connection_id, self.version) {
            return self.fail_frame("Invalid new connection ID length for version.");
        }
        if !r.read_bytes(&mut c.stateless_reset_token) {
            return self.fail_frame("Can not read new connection ID frame reset token.");
        }
        f.new_id = Some(Box::new(c));
        true
    }

    fn process_retire_connection_id_frame(&self, r: &mut QuicDataReader, frame: &mut QuicFrame) -> bool {
        if !r.read_var_int62(&mut frame.value) {
            return self.fail_frame("Unable to read retire connection ID frame sequence number.");
        }
        true
    }

    fn read_uint32_from_var_int62(&self, r: &mut QuicDataReader, typ: u64, v: &mut u32) -> bool {
        let mut x = 0u64;
        if !r.read_var_int62(&mut x) {
            return self
                .fail_frame(format!("Unable to read {} frame stream id/count.", ietf_frame_type_string(typ)));
        }
        if x > MAX_QUIC_STREAM_ID as u64 {
            return self.fail_frame(format!("Stream id/count of {}frame is too large.", ietf_frame_type_string(typ)));
        }
        *v = x as u32;
        true
    }
}
