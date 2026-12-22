// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::common::get_var_int62_len;

pub(super) const QUIC_FRAME_TYPE_SIZE: usize = 1;
pub(super) const PATH_FRAME_BUFFER_SIZE: usize = 8;

pub(super) fn ack_ecn_count_size(frame: &AckFrame) -> usize {
    match &frame.ecn_counters {
        None => 0,
        Some(counts) => {
            get_var_int62_len(counts.ect0) + get_var_int62_len(counts.ect1) + get_var_int62_len(counts.ce)
        }
    }
}

pub(super) fn ack_has_ecn(typ: u64) -> bool {
    matches!(typ, F_ACK_ECN | F_ACK_RECEIVE_TIMESTAMPS_ECN)
}

/// Receive timestamps are not negotiated by the client.
pub(super) fn select_ack_frame_type(has_ecn: bool) -> u64 {
    if has_ecn {
        return F_ACK_ECN;
    }
    F_ACK
}

pub(super) fn get_min_stream_frame_size(
    stream_id: u32,
    offset: u64,
    last_frame_in_packet: bool,
    data_length: usize,
) -> usize {
    let mut size = QUIC_FRAME_TYPE_SIZE + get_var_int62_len(stream_id as u64);
    if !last_frame_in_packet {
        size += get_var_int62_len(data_length as u64);
    }
    if offset != 0 {
        size += get_var_int62_len(offset);
    }
    size
}

pub(super) fn get_min_crypto_frame_size(offset: u64, data_length: usize) -> usize {
    QUIC_FRAME_TYPE_SIZE + get_var_int62_len(offset) + get_var_int62_len(data_length as u64)
}

pub(super) fn get_datagram_frame_size(last_frame_in_packet: bool, length: usize) -> usize {
    let mut size = QUIC_FRAME_TYPE_SIZE;
    if !last_frame_in_packet {
        size += get_var_int62_len(length as u64);
    }
    size + length
}

pub(super) fn get_rst_stream_frame_size(frame: &QuicFrame) -> usize {
    get_var_int62_len(frame.id as u64)
        + get_var_int62_len(frame.offset)
        + QUIC_FRAME_TYPE_SIZE
        + get_var_int62_len(frame.value)
}

pub(super) fn get_connection_close_frame_size(frame: &ConnectionError) -> usize {
    let truncated_error_string_size =
        truncated_error_string_size(&generate_error_string(&frame.reason, frame.internal));
    let frame_size = truncated_error_string_size
        + get_var_int62_len(truncated_error_string_size as u64)
        + QUIC_FRAME_TYPE_SIZE
        + get_var_int62_len(frame.code);
    if frame.application {
        return frame_size;
    }
    frame_size + get_var_int62_len(frame.frame_type)
}

pub(super) fn get_window_update_frame_size(frame: &QuicFrame) -> usize {
    if frame.id == INVALID_STREAM_ID {
        return QUIC_FRAME_TYPE_SIZE + get_var_int62_len(frame.offset);
    }
    QUIC_FRAME_TYPE_SIZE + get_var_int62_len(frame.offset) + get_var_int62_len(frame.id as u64)
}

pub(super) fn get_max_streams_frame_size(frame: &QuicFrame) -> usize {
    QUIC_FRAME_TYPE_SIZE + get_var_int62_len(frame.stream_count as u64)
}

pub(super) fn get_streams_blocked_frame_size(frame: &QuicFrame) -> usize {
    QUIC_FRAME_TYPE_SIZE + get_var_int62_len(frame.stream_count as u64)
}

pub(super) fn get_blocked_frame_size(frame: &QuicFrame) -> usize {
    if frame.id == INVALID_STREAM_ID {
        return QUIC_FRAME_TYPE_SIZE + get_var_int62_len(frame.offset);
    }
    QUIC_FRAME_TYPE_SIZE + get_var_int62_len(frame.offset) + get_var_int62_len(frame.id as u64)
}

pub(super) fn get_stop_sending_frame_size(frame: &QuicFrame) -> usize {
    QUIC_FRAME_TYPE_SIZE + get_var_int62_len(frame.id as u64) + get_var_int62_len(frame.value)
}

pub(super) fn get_ack_frequency_frame_size(frame: &AckFrequencyFrame) -> usize {
    get_var_int62_len(F_ACK_FREQUENCY)
        + get_var_int62_len(frame.sequence_number)
        + get_var_int62_len(frame.ack_eliciting_threshold)
        + get_var_int62_len(frame.requested_max_ack_delay.in_microseconds() as u64)
        + get_var_int62_len(frame.reordering_threshold)
}

pub(super) fn get_path_challenge_frame_size() -> usize {
    QUIC_FRAME_TYPE_SIZE + PATH_FRAME_BUFFER_SIZE
}

pub(super) fn get_path_response_frame_size() -> usize {
    QUIC_FRAME_TYPE_SIZE + PATH_FRAME_BUFFER_SIZE
}

pub(super) fn get_retransmittable_control_frame_size(frame: &QuicFrame) -> usize {
    match frame.typ {
        F_PING => QUIC_FRAME_TYPE_SIZE,
        F_RST_STREAM => get_rst_stream_frame_size(frame),
        F_CONNECTION_CLOSE | F_APPLICATION_CLOSE => {
            get_connection_close_frame_size(frame.close.as_ref().expect("close frame"))
        }
        F_MAX_DATA | F_MAX_STREAM_DATA => get_window_update_frame_size(frame),
        F_DATA_BLOCKED | F_STREAM_DATA_BLOCKED => get_blocked_frame_size(frame),
        F_NEW_CONNECTION_ID => {
            get_new_connection_id_frame_size(frame.new_id.as_ref().expect("new connection ID frame"))
        }
        F_RETIRE_CONNECTION_ID => get_retire_connection_id_frame_size(frame),
        F_NEW_TOKEN => get_new_token_frame_size(frame),
        F_MAX_STREAMS_BIDIRECTIONAL | F_MAX_STREAMS_UNIDIRECTIONAL => get_max_streams_frame_size(frame),
        F_STREAMS_BLOCKED_BIDIRECTIONAL | F_STREAMS_BLOCKED_UNIDIRECTIONAL => get_streams_blocked_frame_size(frame),
        F_PATH_RESPONSE => get_path_response_frame_size(),
        F_PATH_CHALLENGE => get_path_challenge_frame_size(),
        F_STOP_SENDING => get_stop_sending_frame_size(frame),
        F_HANDSHAKE_DONE => QUIC_FRAME_TYPE_SIZE,
        F_ACK_FREQUENCY => get_ack_frequency_frame_size(frame.frequency.as_ref().expect("ACK frequency frame")),
        F_IMMEDIATE_ACK => get_var_int62_len(F_IMMEDIATE_ACK),
        _ => 0,
    }
}

pub(super) fn get_new_connection_id_frame_size(frame: &NewConnectionIDFrame) -> usize {
    QUIC_FRAME_TYPE_SIZE
        + get_var_int62_len(frame.sequence_number)
        + get_var_int62_len(frame.retire_prior_to)
        + CONNECTION_ID_LENGTH_SIZE
        + frame.connection_id.len()
        + frame.stateless_reset_token.len()
}

pub(super) fn get_retire_connection_id_frame_size(frame: &QuicFrame) -> usize {
    QUIC_FRAME_TYPE_SIZE + get_var_int62_len(frame.value)
}

pub(super) fn get_new_token_frame_size(frame: &QuicFrame) -> usize {
    QUIC_FRAME_TYPE_SIZE + get_var_int62_len(frame.data.len() as u64) + frame.data.len()
}

pub(super) fn get_ietf_stream_frame_type_byte(frame: &QuicFrame, last_frame_in_packet: bool) -> u64 {
    let mut type_byte = F_STREAM;
    if !last_frame_in_packet {
        type_byte |= IETF_STREAM_FRAME_LEN_BIT;
    }
    if frame.offset != 0 {
        type_byte |= IETF_STREAM_FRAME_OFF_BIT;
    }
    if frame.fin {
        type_byte |= IETF_STREAM_FRAME_FIN_BIT;
    }
    type_byte
}

impl QuicFramer {
    fn local_ack_delay(&self, frame: &AckFrame) -> u64 {
        (frame.ack_delay_time.in_microseconds() as u64) >> self.local_ack_delay_exponent.get()
    }

    pub(super) fn get_min_ack_frame_size(&self, frame: &AckFrame) -> usize {
        let mut min_size = get_var_int62_len(select_ack_frame_type(frame.ecn_counters.is_some()));
        min_size += get_var_int62_len(largest_acked(frame));
        min_size += get_var_int62_len(self.local_ack_delay(frame));
        min_size += get_var_int62_len(0);
        let mut first_block_value = 0u64;
        if !frame.packets.empty() {
            first_block_value = frame.packets.last_interval_length() - 1;
        }
        min_size += get_var_int62_len(first_block_value);
        min_size += ack_ecn_count_size(frame);
        min_size
    }

    pub(super) fn get_serialized_frame_length(
        &self,
        frame: &QuicFrame,
        free_bytes: usize,
        first_frame: bool,
        last_frame: bool,
    ) -> usize {
        let is_ack = frame.typ == F_ACK || frame.typ == F_ACK_ECN;
        if is_ack && frame.ack.is_none() {
            let _ = self.raise_error(Q_INTERNAL_ERROR);
            return 0;
        }
        if frame.typ == F_PADDING {
            if frame.value == u64::MAX {
                return free_bytes;
            }
            return (free_bytes as u64).min(frame.value) as usize;
        }
        let frame_len = self.compute_frame_length(frame, last_frame);
        if frame_len <= free_bytes {
            return frame_len;
        }
        if !first_frame {
            return 0;
        }
        let can_truncate =
            is_ack && frame.ack.as_ref().is_some_and(|ack| free_bytes >= self.get_min_ack_frame_size(ack));
        if can_truncate {
            return free_bytes;
        }
        0
    }

    /// Zero means failure.
    pub(super) fn append_ietf_frames(&self, frames: &[QuicFrame], writer: &mut QuicDataWriter) -> usize {
        for (i, frame) in frames.iter().enumerate() {
            let last_frame_in_packet = i == frames.len() - 1;
            if !self.append_ietf_frame_type(writer, frame, last_frame_in_packet) {
                return 0;
            }
            let ok = match frame.typ {
                F_PADDING => self.append_padding_frame(writer, frame),
                F_STREAM => self.append_ietf_stream_frame(writer, frame, last_frame_in_packet),
                F_ACK | F_ACK_ECN => {
                    self.append_ietf_ack_frame_and_type_byte(writer, frame.ack.as_ref().expect("ACK frame"))
                }
                F_PING => true,
                F_RST_STREAM => self.append_ietf_reset_stream_frame(writer, frame),
                F_CONNECTION_CLOSE | F_APPLICATION_CLOSE => {
                    self.append_ietf_connection_close_frame(writer, frame.close.as_ref().expect("close frame"))
                }
                F_MAX_DATA | F_MAX_STREAM_DATA => {
                    if frame.id == INVALID_STREAM_ID {
                        self.append_max_data_frame(writer, frame)
                    } else {
                        self.append_max_stream_data_frame(writer, frame)
                    }
                }
                F_DATA_BLOCKED | F_STREAM_DATA_BLOCKED => self.append_blocked_frame(writer, frame),
                F_MAX_STREAMS_BIDIRECTIONAL | F_MAX_STREAMS_UNIDIRECTIONAL => {
                    self.append_max_streams_frame(writer, frame)
                }
                F_STREAMS_BLOCKED_BIDIRECTIONAL | F_STREAMS_BLOCKED_UNIDIRECTIONAL => {
                    self.append_streams_blocked_frame(writer, frame)
                }
                F_NEW_CONNECTION_ID => self.append_new_connection_id_frame(
                    writer,
                    frame.new_id.as_ref().expect("new connection ID frame"),
                ),
                F_RETIRE_CONNECTION_ID => self.append_retire_connection_id_frame(writer, frame),
                F_NEW_TOKEN => self.append_new_token_frame(writer, frame),
                F_STOP_SENDING => self.append_stop_sending_frame(writer, frame),
                F_PATH_CHALLENGE => self.append_path_challenge_frame(writer, frame),
                F_PATH_RESPONSE => self.append_path_response_frame(writer, frame),
                F_EXTENSION_DATAGRAM_V99 | F_EXTENSION_DATAGRAM_NO_LENGTH_V99 => {
                    self.append_datagram_frame_and_type_byte(writer, frame, last_frame_in_packet)
                }
                F_CRYPTO => self.append_crypto_frame(writer, frame),
                F_HANDSHAKE_DONE => true,
                F_ACK_FREQUENCY => self
                    .append_ack_frequency_frame(writer, frame.frequency.as_ref().expect("ACK frequency frame")),
                F_IMMEDIATE_ACK => true,
                _ => {
                    self.set_detailed_error("Tried to append unknown frame type.");
                    let _ = self.raise_error(Q_INVALID_FRAME_DATA);
                    false
                }
            };
            if !ok {
                return 0;
            }
        }
        writer.length()
    }

    pub(super) fn get_ietf_ack_frame_size(&self, frame: &AckFrame) -> usize {
        let mut ack_frame_size = get_var_int62_len(select_ack_frame_type(frame.ecn_counters.is_some()));
        let largest_acked = largest_acked(frame);
        ack_frame_size += get_var_int62_len(largest_acked);
        ack_frame_size += get_var_int62_len(self.local_ack_delay(frame));

        if frame.packets.empty() || frame.packets.max() != largest_acked {
            return ack_frame_size;
        }
        ack_frame_size += get_var_int62_len(frame.packets.num_intervals() as u64 - 1);
        let mut intervals = frame.packets.0.iter().rev();
        let last = intervals.next().expect("not empty");
        ack_frame_size += get_var_int62_len(last.length() - 1);
        let mut previous_smallest = last.lo;
        for interval in intervals {
            let gap = previous_smallest - interval.hi - 1;
            let ack_range = interval.length() - 1;
            ack_frame_size += get_var_int62_len(gap) + get_var_int62_len(ack_range);
            previous_smallest = interval.lo;
        }
        ack_frame_size + ack_ecn_count_size(frame)
    }

    pub(super) fn compute_frame_length(&self, frame: &QuicFrame, last_frame_in_packet: bool) -> usize {
        let data_length = frame.data_length as usize;
        match frame.typ {
            F_STREAM => {
                get_min_stream_frame_size(frame.id, frame.offset, last_frame_in_packet, data_length) + data_length
            }
            F_CRYPTO => get_min_crypto_frame_size(frame.offset, data_length) + data_length,
            F_ACK | F_ACK_ECN => self.get_ietf_ack_frame_size(frame.ack.as_ref().expect("ACK frame")),
            F_EXTENSION_DATAGRAM_V99 | F_EXTENSION_DATAGRAM_NO_LENGTH_V99 => {
                get_datagram_frame_size(last_frame_in_packet, frame.data.len())
            }
            // GetSerializedFrameLength handles padding before dispatch.
            F_PADDING => 0,
            _ => get_retransmittable_control_frame_size(frame),
        }
    }

    pub(super) fn append_ietf_frame_type(
        &self,
        w: &mut QuicDataWriter,
        frame: &QuicFrame,
        last_frame_in_packet: bool,
    ) -> bool {
        // The frame already carries its IETF type for directional control
        // frames. ACK and DATAGRAM write their own type together with the body.
        let type_byte = match frame.typ {
            F_CONNECTION_CLOSE | F_APPLICATION_CLOSE => {
                if frame.close.as_ref().expect("close frame").application {
                    F_APPLICATION_CLOSE
                } else {
                    F_CONNECTION_CLOSE
                }
            }
            F_MAX_DATA | F_MAX_STREAM_DATA => {
                if frame.id == INVALID_STREAM_ID {
                    F_MAX_DATA
                } else {
                    F_MAX_STREAM_DATA
                }
            }
            F_DATA_BLOCKED | F_STREAM_DATA_BLOCKED => {
                if frame.id == INVALID_STREAM_ID {
                    F_DATA_BLOCKED
                } else {
                    F_STREAM_DATA_BLOCKED
                }
            }
            F_STREAM => get_ietf_stream_frame_type_byte(frame, last_frame_in_packet),
            F_ACK | F_ACK_ECN | F_EXTENSION_DATAGRAM_V99 | F_EXTENSION_DATAGRAM_NO_LENGTH_V99 => return true,
            F_PADDING
            | F_RST_STREAM
            | F_PING
            | F_NEW_CONNECTION_ID
            | F_RETIRE_CONNECTION_ID
            | F_NEW_TOKEN
            | F_MAX_STREAMS_BIDIRECTIONAL
            | F_MAX_STREAMS_UNIDIRECTIONAL
            | F_STREAMS_BLOCKED_BIDIRECTIONAL
            | F_STREAMS_BLOCKED_UNIDIRECTIONAL
            | F_PATH_RESPONSE
            | F_PATH_CHALLENGE
            | F_STOP_SENDING
            | F_CRYPTO
            | F_HANDSHAKE_DONE
            | F_ACK_FREQUENCY
            | F_IMMEDIATE_ACK => frame.typ,
            _ => return false,
        };
        w.write_var_int62(type_byte)
    }

    /// Records the detail when `ok` is false.
    fn check_write(&self, ok: bool, detail: &'static str) -> bool {
        if !ok {
            self.set_detailed_error(detail);
        }
        ok
    }

    fn append_new_token_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.data.len() as u64), "Writing token length failed.")
            && self.check_write(w.write_bytes(&frame.data), "Writing token buffer failed.")
    }

    pub(super) fn append_ietf_stream_frame(
        &self,
        w: &mut QuicDataWriter,
        frame: &QuicFrame,
        last_frame_in_packet: bool,
    ) -> bool {
        if !self.check_write(w.write_var_int62(frame.id as u64), "Writing stream id failed.") {
            return false;
        }
        if frame.offset != 0 && !self.check_write(w.write_var_int62(frame.offset), "Writing data offset failed.") {
            return false;
        }
        if !last_frame_in_packet
            && !self.check_write(w.write_var_int62(frame.data_length as u64), "Writing data length failed.")
        {
            return false;
        }
        if frame.data_length == 0 {
            return true;
        }
        match self.data_producer() {
            None => {
                let ok = frame.data.get(..frame.data_length as usize).is_some_and(|data| w.write_bytes(data));
                self.check_write(ok, "Writing frame data failed.")
            }
            Some(producer) => {
                let result = producer.write_stream_data(frame.id, frame.offset, frame.data_length as u64, w);
                self.check_write(
                    result == WriteStreamDataResult::WriteSuccess,
                    "Writing frame data from producer failed.",
                )
            }
        }
    }

    fn append_crypto_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        if !self.check_write(w.write_var_int62(frame.offset), "Writing data offset failed.")
            || !self.check_write(w.write_var_int62(frame.data_length as u64), "Writing data length failed.")
        {
            return false;
        }
        match self.data_producer() {
            None => {
                let ok = frame.data.get(..frame.data_length as usize).is_some_and(|data| w.write_bytes(data));
                self.check_write(ok, "Writing frame data failed.")
            }
            Some(producer) => self.check_write(
                producer.write_crypto_data(frame.level, frame.offset, frame.data_length as u64, w),
                "Writing frame data from producer failed.",
            ),
        }
    }

    fn append_ack_frequency_frame(&self, w: &mut QuicDataWriter, frame: &AckFrequencyFrame) -> bool {
        let max_ack_delay_us = frame.requested_max_ack_delay.in_microseconds() as u64;
        self.check_write(w.write_var_int62(frame.sequence_number), "Writing sequence number failed.")
            && self.check_write(w.write_var_int62(frame.ack_eliciting_threshold), "Writing packet tolerance failed.")
            && self.check_write(w.write_var_int62(max_ack_delay_us), "Writing max_ack_delay_us failed.")
            && self.check_write(w.write_var_int62(frame.reordering_threshold), "Writing reordering_threshold failed.")
    }

    pub(super) fn append_ietf_ack_frame_and_type_byte(&self, w: &mut QuicDataWriter, frame: &AckFrame) -> bool {
        let send_ecn = frame.ecn_counters.is_some();
        let typ = select_ack_frame_type(send_ecn);
        let ecn_size = if send_ecn { ack_ecn_count_size(frame) } else { 0 };
        if !self.check_write(w.write_var_int62(typ), "No room for frame-type") {
            return false;
        }
        let largest_acked = largest_acked(frame);
        if !self.check_write(w.write_var_int62(largest_acked), "No room for largest-acked in ack frame") {
            return false;
        }
        let mut ack_delay_time_us = MAX_VAR_INT;
        if frame.ack_delay_time != INFINITE_DURATION {
            ack_delay_time_us = self.local_ack_delay(frame);
        }
        if !self.check_write(w.write_var_int62(ack_delay_time_us), "No room for ack-delay in ack frame") {
            return false;
        }
        if frame.packets.empty() || frame.packets.max() != largest_acked {
            self.set_detailed_error("Malformed ack frame");
            return false;
        }
        let ack_block_count = frame.packets.num_intervals() as u64 - 1;
        let count_offset = w.length();
        if !self.check_write(w.write_var_int62(ack_block_count), "No room for ack block count in ack frame") {
            return false;
        }
        let mut intervals = frame.packets.0.iter().rev();
        let last = intervals.next().expect("not empty");
        if !self.check_write(w.write_var_int62(last.length() - 1), "No room for first ack block in ack frame") {
            return false;
        }
        let mut previous_smallest = last.lo;
        let mut appended_ack_blocks = 0u64;
        let min_tail_size = ecn_size;
        for interval in intervals {
            let gap = previous_smallest - interval.hi - 1;
            let ack_range = interval.length() - 1;
            let block_size = get_var_int62_len(gap) + get_var_int62_len(ack_range);
            if w.remaining() < block_size + min_tail_size {
                break;
            }
            if !w.write_var_int62(gap) || !w.write_var_int62(ack_range) {
                return false;
            }
            previous_smallest = interval.lo;
            appended_ack_blocks += 1;
        }
        if appended_ack_blocks < ack_block_count {
            let count_length = get_var_int62_len(ack_block_count);
            let rewritten = get_var_int62_len(appended_ack_blocks) == count_length
                && QuicDataWriter::new(&mut w.buffer()[count_offset..count_offset + count_length])
                    .write_var_int62(appended_ack_blocks);
            if !self.check_write(rewritten, "ACK frame truncation fails") {
                return false;
            }
        }
        if let Some(counts) = &frame.ecn_counters {
            return self.check_write(w.write_var_int62(counts.ect0), "No room for ect_0_count in ack frame")
                && self.check_write(w.write_var_int62(counts.ect1), "No room for ect_1_count in ack frame")
                && self.check_write(w.write_var_int62(counts.ce), "No room for ecn_ce_count in ack frame");
        }
        true
    }

    fn append_blocked_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        if frame.id == INVALID_STREAM_ID {
            return self.append_data_blocked_frame(w, frame);
        }
        self.append_stream_data_blocked_frame(w, frame)
    }

    fn append_padding_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        if frame.value == 0 {
            return false;
        }
        if frame.value == u64::MAX {
            w.write_padding();
            return true;
        }
        w.write_padding_bytes(frame.value as usize - 1)
    }

    fn append_datagram_frame_and_type_byte(
        &self,
        w: &mut QuicDataWriter,
        frame: &QuicFrame,
        last_frame_in_packet: bool,
    ) -> bool {
        let type_byte =
            if last_frame_in_packet { F_EXTENSION_DATAGRAM_NO_LENGTH_V99 } else { F_EXTENSION_DATAGRAM_V99 };
        w.write_uint8(type_byte as u8)
            && (last_frame_in_packet || w.write_var_int62(frame.data.len() as u64))
            && w.write_bytes(&frame.data)
    }

    fn append_ietf_connection_close_frame(&self, w: &mut QuicDataWriter, frame: &ConnectionError) -> bool {
        if !self.check_write(w.write_var_int62(frame.code), "Can not write connection close frame error code") {
            return false;
        }
        if !frame.application
            && !self.check_write(w.write_var_int62(frame.frame_type), "Writing frame type failed.")
        {
            return false;
        }
        let final_error_string = generate_error_string(&frame.reason, frame.internal);
        self.check_write(
            w.write_string_piece_var_int62(truncate_error_string(&final_error_string)),
            "Can not write connection close phrase",
        )
    }

    fn append_path_challenge_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(
            frame.data.len() == PATH_FRAME_BUFFER_SIZE && w.write_bytes(&frame.data),
            "Writing Path Challenge data failed.",
        )
    }

    fn append_path_response_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(
            frame.data.len() == PATH_FRAME_BUFFER_SIZE && w.write_bytes(&frame.data),
            "Writing Path Response data failed.",
        )
    }

    fn append_ietf_reset_stream_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.id as u64), "Writing reset-stream stream id failed.")
            && self.check_write(w.write_var_int62(frame.value), "Writing reset-stream error code failed.")
            && self.check_write(w.write_var_int62(frame.offset), "Writing reset-stream final-offset failed.")
    }

    fn append_stop_sending_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.id as u64), "Can not write stop sending stream id")
            && self.check_write(w.write_var_int62(frame.value), "Can not write application error code")
    }

    fn append_max_data_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.offset), "Can not write MAX_DATA byte-offset")
    }

    fn append_max_stream_data_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.id as u64), "Can not write MAX_STREAM_DATA stream id")
            && self.check_write(w.write_var_int62(frame.offset), "Can not write MAX_STREAM_DATA byte-offset")
    }

    fn append_max_streams_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.stream_count as u64), "Can not write MAX_STREAMS stream count")
    }

    fn append_data_blocked_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.offset), "Can not write blocked offset.")
    }

    fn append_stream_data_blocked_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.id as u64), "Can not write stream blocked stream id.")
            && self.check_write(w.write_var_int62(frame.offset), "Can not write stream blocked offset.")
    }

    fn append_streams_blocked_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.stream_count as u64), "Can not write STREAMS_BLOCKED stream count")
    }

    fn append_new_connection_id_frame(&self, w: &mut QuicDataWriter, frame: &NewConnectionIDFrame) -> bool {
        self.check_write(
            w.write_var_int62(frame.sequence_number),
            "Can not write New Connection ID sequence number",
        ) && self.check_write(
            w.write_var_int62(frame.retire_prior_to),
            "Can not write New Connection ID retire_prior_to",
        ) && self.check_write(
            w.write_length_prefixed_connection_id(&frame.connection_id),
            "Can not write New Connection ID frame connection ID",
        ) && self.check_write(
            w.write_bytes(&frame.stateless_reset_token),
            "Can not write New Connection ID Reset Token",
        )
    }

    fn append_retire_connection_id_frame(&self, w: &mut QuicDataWriter, frame: &QuicFrame) -> bool {
        self.check_write(w.write_var_int62(frame.value), "Can not write Retire Connection ID sequence number")
    }
}
