// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

/// A saved packet keeps the identity of its buffer. Reprocessing it must not
/// queue it a second time.
#[derive(Clone)]
pub(super) struct UndecryptablePacket {
    pub(super) packet: Rc<[u8]>,
    pub(super) encryption_level: EncryptionLevel,
    pub(super) packet_info: ReceivedPacketInfo,
}

/// QuicReceivedPacketInfo stores only the metadata needed while visiting
/// authenticated frames. No receive buffer survives the call.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ReceivedPacketInfo {
    pub(super) receipt_time: TimeTicks,
    pub(super) length: u64,
    pub(super) packet_number: u64,
    pub(super) decrypted: bool,
    pub(super) decrypted_level: EncryptionLevel,
    pub(super) now: TimeTicks,
}

pub(super) fn packet_can_replace_server_connection_id(header: &PacketHeader) -> bool {
    header.form == PacketHeaderFormat::IetfLongHeaderPacket
        && header.version.is_known()
        && header.version.is_ietf_quic()
        && (header.long_packet_type == QuicLongHeaderType::InitialPacket
            || header.long_packet_type == QuicLongHeaderType::RetryPacket)
}

pub(super) fn new_server_connection_id_might_be_valid(
    header: &PacketHeader,
    connection_id_already_replaced: bool,
) -> bool {
    header.form == PacketHeaderFormat::IetfLongHeaderPacket
        && header.version.is_known()
        && header.version.is_ietf_quic()
        && header.long_packet_type == QuicLongHeaderType::HandshakePacket
        && !connection_id_already_replaced
}

/// CRYPTO_memcmp
fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

impl QuicConnection {
    fn update_received_packet_info(&self, f: impl FnOnce(&mut ReceivedPacketInfo)) {
        let mut info = self.last_received_packet_info.get();
        f(&mut info);
        self.last_received_packet_info.set(info);
    }

    pub(super) fn get_original_destination_connection_id(&self) -> ConnectionID {
        match &*self.original_destination_connection_id.borrow() {
            Some(id) => id.clone(),
            None => self.creator.server_id.borrow().clone(),
        }
    }

    pub(super) fn validate_server_connection_id(&self, header: &PacketHeader) -> bool {
        if header.form == PacketHeaderFormat::IetfShortHeaderPacket {
            return true;
        }
        let server_connection_id = header.get_server_connection_id_as_recipient();
        if *server_connection_id == *self.creator.server_id.borrow()
            || self.original_destination_connection_id.borrow().as_ref() == Some(server_connection_id)
        {
            return true;
        }
        if packet_can_replace_server_connection_id(header) {
            return true;
        }
        if new_server_connection_id_might_be_valid(header, self.server_connection_id_replaced_by_initial.get()) {
            return true;
        }
        false
    }

    /// The list of received frame types is used only by diagnostic output on
    /// IETF clients. Peer migration based on packet content is server-side.
    fn update_packet_content(&self) -> VisitorResult {
        self.check_error()
    }

    /// v154 drops a reverse challenge when a preceding PATH_RESPONSE in
    /// this packet has promoted the socket but not yet unblocked its writer.
    fn defer_path_response_after_migration(&self, data: &[u8]) {
        if self.has_error() || !self.creator.flusher_attached.get() {
            return;
        }
        let Some(writer) = self.writer() else {
            return;
        };
        if !writer.force_write_blocked.get() || writer.has_packet() {
            return;
        }
        let Some(m) = self.visitor().migration() else {
            return;
        };
        let Some(receiving) = m.receiving.borrow().clone() else {
            return;
        };
        let Some(path) = m.paths.borrow().last().cloned() else {
            return;
        };
        if path.validated.get()
            && Rc::ptr_eq(&path.reader, &receiving)
            && Rc::ptr_eq(&path.writer, &writer)
            && path.response_packet.get() == self.last_received_packet_info.get().packet_number
            && path.pending_response.borrow().is_none()
        {
            *path.pending_response.borrow_mut() = Some(data.to_vec());
        }
    }

    pub(super) fn on_new_connection_id_frame_inner(&self, frame: NewConnectionIDFrame) -> VisitorResult {
        if self.peer_issued_cid_manager.borrow().limit == 0 {
            return Err(new_connection_close_frame(
                Q_PROTOCOL_VIOLATION,
                0,
                "Receives NEW_CONNECTION_ID while peer uses zero length connection ID",
                F_NEW_CONNECTION_ID,
            )
            .into());
        }
        let duplicate_new_connection_id =
            self.peer_issued_cid_manager.borrow_mut().on_new_connection_id_frame(frame)?;
        if duplicate_new_connection_id {
            return Ok(());
        }
        self.maybe_update_ack_timeout();
        Ok(())
    }

    fn clear_last_frames(&self) {
        self.should_last_packet_instigate_acks.set(false);
    }

    fn close_if_too_many_outstanding_sent_packets(&self) -> VisitorResult {
        let unacked = &self.sent.unacked;
        let should_close = unacked.largest_sent.get() != NO_PACKET_NUMBER
            && unacked.largest_sent.get() > unacked.least.get().wrapping_add(MAX_TRACKED_PACKETS);
        if should_close {
            return Err(new_connection_close_frame(
                Q_TOO_MANY_OUTSTANDING_SENT_PACKETS,
                0,
                format!(
                    "More than {} outstanding, least_unacked: {}, packets_processed: {}, last_decrypted_packet_level: {}",
                    MAX_TRACKED_PACKETS,
                    unacked.least.get(),
                    self.stats.packets_processed.get(),
                    self.last_received_packet_info.get().decrypted_level,
                ),
                0,
            )
            .into());
        }
        Ok(())
    }

    pub(super) fn should_enqueue_undecryptable_packet(
        &self,
        decryption_level: EncryptionLevel,
        has_decryption_key: bool,
    ) -> bool {
        if has_decryption_key {
            return false;
        }
        if self.is_handshake_complete() {
            return false;
        }
        if self.undecryptable_packets.borrow().len() >= self.max_undecryptable_packets.get() {
            return false;
        }
        if decryption_level == EncryptionLevel::Initial {
            return false;
        }
        if decryption_level == EncryptionLevel::EarlyData {
            return false;
        }
        true
    }

    /// The UDP connection is already bound to the peer. The protocol loop
    /// flushes writes after ProcessUdpPacket, including coalesced packets.
    pub(super) fn process_udp_packet(
        &self,
        packet: &[u8],
        receipt: TimeTicks,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        if self.has_error() {
            return Ok(());
        }
        self.last_received_packet_info.set(ReceivedPacketInfo {
            receipt_time: receipt,
            now,
            length: packet.len() as u64,
            packet_number: NO_PACKET_NUMBER,
            ..Default::default()
        });
        // Each connected socket fixes the peer. The default local endpoint
        // changes only after successful path validation.
        if self.self_address.get().is_none() {
            self.self_address.set(self.visitor().local.get());
        }
        self.stats.bytes_received.add(packet.len() as u64);
        self.stats.packets_received.add(1);
        if let Some(writer) = self.writer() {
            if self.buffered_packets.borrow().empty() && !self.probe_pending.get() {
                let flusher = self.scoped_packet_flusher(now);
                let result = self.process_received_packet(packet, now);
                return flusher.finish_receive(&writer, result);
            }
        }
        self.process_received_packet(packet, now)
    }

    fn process_received_packet(&self, packet: &[u8], now: TimeTicks) -> Result<(), QuicError> {
        let processed = self.framer.process_packet(packet)?;
        if !processed {
            self.maybe_process_coalesced_packets(now)?;
            return Ok(());
        }
        self.stats.packets_processed.add(1);
        let processed = self.maybe_process_coalesced_packets(now)?;
        if !processed {
            self.maybe_process_undecryptable_packets(now)?;
            self.maybe_send_in_response_to_packet(now)?;
        }
        self.set_ping_alarm(now);
        self.retire_peer_issued_connection_ids_no_longer_on_path();
        Ok(())
    }

    fn maybe_send_in_response_to_packet(&self, now: TimeTicks) -> Result<(), QuicError> {
        if self.has_error() {
            return Ok(());
        }
        if self.is_missing_destination_connection_id() {
            return Ok(());
        }
        let Some(writer) = self.writer() else {
            return Ok(());
        };
        if writer.is_write_blocked() {
            return Ok(());
        }
        // defer_send_in_response_to_packets_ is disabled for this client.
        self.write_if_not_blocked(Some(&writer), now)
    }

    pub(super) fn replace_initial_server_connection_id(&self, new_server_connection_id: ConnectionID) {
        if new_server_connection_id.is_empty() {
            self.reset_peer_issued_cid_manager();
        } else if self.peer_issued_cid_manager.borrow().limit != 0 {
            let old_id = self.creator.server_id.borrow().clone();
            self.peer_issued_cid_manager.borrow_mut().replace_connection_id(&old_id, new_server_connection_id.clone());
        } else {
            self.initialize_peer_issued_cid_manager(new_server_connection_id.clone());
        }
        self.creator.set_server_connection_id(new_server_connection_id);
    }

    fn save_original_destination_connection_id(&self) {
        let mut original = self.original_destination_connection_id.borrow_mut();
        if original.is_none() {
            *original = Some(self.creator.server_id.borrow().clone());
        }
    }

    fn process_validated_packet(&self, header: &PacketHeader) -> bool {
        let replaces_server_id = packet_can_replace_server_connection_id(header)
            && header.source_connection_id != *self.creator.server_id.borrow();
        if replaces_server_id {
            if self.server_connection_id_replaced_by_initial.get() {
                return false;
            }
            self.server_connection_id_replaced_by_initial.set(true);
            self.save_original_destination_connection_id();
            self.replace_initial_server_connection_id(header.source_connection_id.clone());
        }
        if !self.validate_received_packet_number(header.packet_number) {
            return false;
        }
        if !self.version_negotiated.get() {
            self.version_negotiated.set(true);
        }
        let length = self.last_received_packet_info.get().length;
        if length > self.largest_received_packet_size.get() {
            self.largest_received_packet_size.set(length);
        }
        true
    }

    fn validate_received_packet_number(&self, packet_number: u64) -> bool {
        self.received
            .borrow()
            .is_awaiting_packet(self.last_received_packet_info.get().decrypted_level, packet_number)
    }

    pub(super) fn queue_undecryptable_packet(&self, packet: &[u8], decryption_level: EncryptionLevel) {
        {
            let mut undecryptable_packets = self.undecryptable_packets.borrow_mut();
            if !packet.is_empty()
                && undecryptable_packets
                    .iter()
                    .any(|saved| saved.packet.len() == packet.len() && saved.packet.as_ptr() == packet.as_ptr())
            {
                return;
            }
            undecryptable_packets.push(UndecryptablePacket {
                encryption_level: decryption_level,
                packet: packet.into(),
                packet_info: self.last_received_packet_info.get(),
            });
        }
        self.set_retransmission_alarm(self.last_received_packet_info.get().now);
    }

    pub(super) fn on_process_undecryptable_packets_alarm(
        &self,
        writer: Option<&ChromiumPacketWriter>,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        let Some(writer) = writer else {
            return self.maybe_process_undecryptable_packets(now);
        };
        if !self.buffered_packets.borrow().empty() || self.probe_pending.get() {
            return self.maybe_process_undecryptable_packets(now);
        }
        let flusher = self.scoped_packet_flusher(now);
        let result = self.maybe_process_undecryptable_packets(now);
        flusher.finish_receive(writer, result)
    }

    pub(super) fn maybe_process_undecryptable_packets(&self, now: TimeTicks) -> Result<(), QuicError> {
        self.process_undecryptable_packets_alarm.set(TimeTicks::default());
        if self.undecryptable_packets.borrow().is_empty() || self.encryption_level.get() == EncryptionLevel::Initial {
            return Ok(());
        }

        let mut i = 0;
        while !self.has_error() {
            let Some(packet) = self.undecryptable_packets.borrow().get(i).cloned() else {
                break;
            };
            // A queued ACK can change while the next packet is parsed.
            self.creator.packet.flush_current_packet(self, now)?;
            self.check_error()?;
            self.last_received_packet_info.set(ReceivedPacketInfo { now, ..packet.packet_info });
            let processed = self.framer.process_packet(&packet.packet)?;
            if processed {
                self.erase_undecryptable_packet(i);
                self.stats.packets_processed.add(1);
                continue;
            }
            let has_decryption_key = self.framer.has_decrypter(packet.encryption_level);
            if self.framer.error_code.get() == Q_DECRYPTION_FAILURE
                && self.should_enqueue_undecryptable_packet(packet.encryption_level, has_decryption_key)
            {
                i += 1;
                continue;
            }
            self.erase_undecryptable_packet(i);
        }
        if self.is_handshake_complete() {
            self.undecryptable_packets.borrow_mut().clear();
        }
        self.set_retransmission_alarm(now);
        Ok(())
    }

    fn erase_undecryptable_packet(&self, i: usize) {
        self.undecryptable_packets.borrow_mut().remove(i);
    }

    fn queue_coalesced_packet(&self, packet: &[u8]) {
        self.received_coalesced_packets.borrow_mut().push_back(packet.to_vec());
        self.stats.num_coalesced_packets_received.add(1);
    }

    pub(super) fn maybe_process_coalesced_packets(&self, now: TimeTicks) -> Result<bool, QuicError> {
        let mut processed = false;
        while !self.has_error() && !self.received_coalesced_packets.borrow().empty() {
            // A queued ACK can change while the next packet is parsed.
            self.creator.packet.flush_current_packet(self, now)?;
            self.check_error()?;
            let packet = {
                let mut packets = self.received_coalesced_packets.borrow_mut();
                let packet = std::mem::take(packets.front_mut());
                packets.pop_front();
                packet
            };
            if self.framer.process_packet(&packet)? {
                processed = true;
                self.stats.num_coalesced_packets_processed.add(1);
            }
        }
        if processed {
            self.maybe_process_undecryptable_packets(now)?;
            self.maybe_send_in_response_to_packet(now)?;
        }
        Ok(processed)
    }

    pub(super) fn post_process_after_ack_frame(&self, acked_new_packet: bool) -> VisitorResult {
        let info = self.last_received_packet_info.get();
        if !self.creator.packet.borrow().has_ack {
            let space = get_packet_number_space(info.decrypted_level);
            let mut largest_packet_peer_knows_is_acked =
                self.sent.get_largest_packet_peer_knows_is_acked(info.decrypted_level);
            if largest_packet_peer_knows_is_acked != NO_PACKET_NUMBER {
                largest_packet_peer_knows_is_acked += 1;
            }
            let mut received = self.received.borrow_mut();
            received.dont_wait_for_packets_before(info.decrypted_level, largest_packet_peer_knows_is_acked);
            if received.is_ack_frame_empty(space) {
                received.reset_ack_states(info.decrypted_level);
                return Err(new_connection_close_frame(
                    Q_PROTOCOL_VIOLATION,
                    0,
                    "Opportunistic ACK received",
                    self.framer.current_frame_type.get(),
                )
                .into());
            }
        }
        self.set_retransmission_alarm(info.now);
        if acked_new_packet {
            self.on_forward_progress_made(info.now);
        } else if !self.sent.unacked.has_in_flight_packets() && self.blackhole_detector.is_detection_in_progress() {
            self.blackhole_detector.stop_detection(false);
        }
        Ok(())
    }

    fn largest_received_packet_with_ack_index(&self) -> usize {
        get_packet_number_space(self.last_received_packet_info.get().decrypted_level).idx()
    }

    fn set_largest_received_packet_with_ack(&self, packet_number: u64) {
        let mut largest = self.largest_seen_packets_with_ack.get();
        largest[self.largest_received_packet_with_ack_index()] = packet_number;
        self.largest_seen_packets_with_ack.set(largest);
    }

    fn get_largest_received_packet_with_ack(&self) -> u64 {
        self.largest_seen_packets_with_ack.get()[self.largest_received_packet_with_ack_index()]
    }

    /// This ACK arrived in a packet that is older than one already processed.
    fn is_ack_out_of_order(&self) -> bool {
        let largest = self.get_largest_received_packet_with_ack();
        largest != NO_PACKET_NUMBER && self.last_received_packet_info.get().packet_number <= largest
    }

    pub(super) fn maybe_update_ack_timeout(&self) {
        if self.should_last_packet_instigate_acks.get() {
            return;
        }
        self.should_last_packet_instigate_acks.set(true);
        self.update_ack_timeout(true);
    }

    fn update_ack_timeout(&self, should_last_packet_instigate_acks: bool) {
        let info = self.last_received_packet_info.get();
        self.received.borrow_mut().maybe_update_ack_timeout(
            should_last_packet_instigate_acks,
            info.decrypted_level,
            info.packet_number,
            info.receipt_time,
            info.now,
            &self.sent.rtt.borrow(),
        );
    }

    fn invalid_ack(&self, details: &str) -> VisitorResult {
        Err(new_connection_close_frame(Q_INVALID_ACK_DATA, 0, details, self.framer.current_frame_type.get()).into())
    }
}

impl QuicFramerVisitor for QuicConnection {
    fn on_stream_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        let result = self.visitor().on_stream_frame(frame, self.last_received_packet_info.get().now);
        self.stats.stream_bytes_received.add(frame.data_length as u64);
        result?;
        self.check_error()
    }

    fn on_crypto_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.visitor().on_crypto_frame(frame)?;
        self.check_error()
    }

    fn on_ack_frame_start(&self, largest_acked: u64, ack_delay_time: TimeDelta) -> VisitorResult {
        if self.processing_ack_frame.get() {
            return self.invalid_ack("Received a new ack while processing an ack frame.");
        }
        self.update_packet_content()?;
        if self.is_ack_out_of_order() {
            return Ok(());
        }
        let largest_sent = self.sent.unacked.largest_sent.get();
        if largest_sent == NO_PACKET_NUMBER || largest_acked > largest_sent {
            return self.invalid_ack("Largest observed too high.");
        }
        self.processing_ack_frame.set(true);
        self.sent.on_ack_frame_start(
            largest_acked,
            ack_delay_time,
            self.idle_network_detector.time_of_last_received_packet.get(),
        );
        Ok(())
    }

    fn on_ack_range(&self, start: u64, end: u64) -> bool {
        if self.is_ack_out_of_order() {
            return true;
        }
        self.sent.on_ack_range(start, end);
        true
    }

    fn on_ack_frame_end(&self, _: u64, counts: Option<EcnCounts>) -> VisitorResult {
        if self.is_ack_out_of_order() {
            return Ok(());
        }
        let info = self.last_received_packet_info.get();
        let one_rtt_packet_was_acked = self.sent.one_rtt_acked.get();
        let result = self.sent.on_ack_frame_end(
            self.idle_network_detector.time_of_last_received_packet.get(),
            info.decrypted_level,
            counts.as_ref(),
        );
        if result != AckResult::PacketsNewlyAcked && result != AckResult::NoPacketsNewlyAcked {
            return self.invalid_ack("Error occurs when visitor finishes processing the ACK frame.");
        }
        if !one_rtt_packet_was_acked && self.sent.one_rtt_acked.get() {
            self.visitor().on_one_rtt_packet_acknowledged(info.now);
        }
        if !self.send_alarm.get().is_null() {
            self.send_alarm.set(TimeTicks::default());
        }
        self.set_largest_received_packet_with_ack(info.packet_number);
        let processed = self.post_process_after_ack_frame(result == AckResult::PacketsNewlyAcked);
        self.processing_ack_frame.set(false);
        processed?;
        self.check_error()
    }

    fn on_padding_frame(&self, _: &QuicFrame) -> VisitorResult {
        self.update_packet_content()
    }

    fn on_ping_frame(&self, _: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        Ok(())
    }

    fn on_rst_stream_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.visitor().on_rst_stream(frame, self.last_received_packet_info.get().now)?;
        self.check_error()
    }

    fn on_stop_sending_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.visitor().on_stop_sending_frame(frame)?;
        self.check_error()
    }

    fn on_path_challenge_frame(&self, frame: &QuicFrame) -> VisitorResult {
        if self.has_path_challenge_in_current_packet.get() {
            return Ok(());
        }
        self.update_packet_content()?;
        self.has_path_challenge_in_current_packet.set(true);
        self.maybe_update_ack_timeout();
        if !self.send_path_response(&frame.data) {
            self.defer_path_response_after_migration(&frame.data);
        }
        self.stats.num_connectivity_probing_received.add(1);
        self.check_error()
    }

    fn on_path_response_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.stats.num_path_response_received.add(1);
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        if let Some(migration) = self.visitor().migration() {
            let receiving = migration.receiving.borrow().clone();
            migration.validator.on_path_response(&frame.data, receiving.as_ref());
        }
        self.check_error()
    }

    fn on_connection_close_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        match &frame.close {
            Some(close) => Err(QuicError::Connection(close.clone())),
            None => Ok(()),
        }
    }

    fn on_max_streams_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.visitor().on_max_streams_frame(frame);
        self.check_error()
    }

    fn on_streams_blocked_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.visitor().on_streams_blocked_frame(frame)?;
        self.check_error()
    }

    fn on_window_update_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.visitor().on_window_update_frame(frame)?;
        self.check_error()
    }

    fn on_new_connection_id_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        match &frame.new_id {
            Some(new_id) => self.on_new_connection_id_frame_inner((**new_id).clone()),
            None => Ok(()),
        }
    }

    fn on_retire_connection_id_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        // This client never issues connection IDs.
        Err(new_connection_close_frame(
            Q_PROTOCOL_VIOLATION,
            0,
            "Receives RETIRE_CONNECTION_ID while new connection ID is never issued",
            frame.typ,
        )
        .into())
    }

    fn on_new_token_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.visitor().on_new_token_received(&frame.data);
        Ok(())
    }

    fn on_datagram_frame(&self, frame: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.visitor().on_datagram_received(&frame.data)?;
        self.check_error()
    }

    fn on_handshake_done_frame(&self, _: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.visitor().on_handshake_done_received(self.last_received_packet_info.get().now)?;
        self.check_error()
    }

    /// Returning false from a frame visitor ends this packet successfully.
    /// Neither ACK_FREQUENCY nor IMMEDIATE_ACK is negotiated by this client.
    fn on_ack_frequency_frame(&self, _: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        Err(QuicError::StopPacketProcessing)
    }

    fn on_immediate_ack_frame(&self, _: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        Err(QuicError::StopPacketProcessing)
    }

    fn on_blocked_frame(&self, _: &QuicFrame) -> VisitorResult {
        self.update_packet_content()?;
        self.maybe_update_ack_timeout();
        self.stats.blocked_frames_received.add(1);
        self.check_error()
    }
}

impl QuicFramerConnection for QuicConnection {
    fn on_error(&self, framer: &QuicFramer) -> VisitorResult {
        if self.has_error() || !self.last_received_packet_info.get().decrypted {
            return Ok(());
        }
        Err(new_connection_close_frame(
            framer.error_code.get(),
            0,
            framer.detailed_error(),
            framer.current_frame_type.get(),
        )
        .into())
    }

    fn on_packet(&self) {
        self.update_received_packet_info(|info| info.decrypted = false);
    }

    fn on_version_negotiation_packet(&self, packet: &VersionNegotiationPacket) -> VisitorResult {
        if self.version_negotiated.get() {
            return Ok(());
        }
        let version = self.framer.version;
        if packet.versions.contains(&version) {
            let error_details = format!(
                "Server already supports client's version {} and should have accepted the connection instead of sending {{{}}}.",
                parsed_quic_version_to_string(version),
                parsed_quic_version_vector_to_string(&packet.versions, ",", packet.versions.len()),
            );
            self.silent.set(true);
            return Err(new_connection_close_frame(
                Q_INVALID_VERSION_NEGOTIATION_PACKET,
                0,
                error_details,
                0,
            )
            .into());
        }
        *self.server_supported_versions.borrow_mut() = packet.versions.clone();
        // The framer supports the one version of this connection.
        let supported_versions = [version];
        let error_details = format!(
            "Client may support one of the versions in the server's list, but it's going to close the connection anyway. Supported versions: {{{}}}, peer supported versions: {{{}}}",
            parsed_quic_version_vector_to_string(&supported_versions, ",", supported_versions.len()),
            parsed_quic_version_vector_to_string(&packet.versions, ",", packet.versions.len()),
        );
        // The proxy does not request kINVC.
        self.silent.set(true);
        Err(new_connection_close_frame(Q_INVALID_VERSION, 0, error_details, 0).into())
    }

    fn on_retry_packet(
        &self,
        new_connection_id: &ConnectionID,
        retry_token: &[u8],
        retry_integrity_tag: &[u8],
        retry_without_tag: &[u8],
    ) -> VisitorResult {
        let server_id = self.creator.server_id.borrow().clone();
        if !validate_retry_integrity_tag(&server_id, retry_without_tag, retry_integrity_tag) {
            return Ok(());
        }
        self.framer.drop_incoming_retry_packets.set(true);
        self.stats.retry_packet_processed.set(true);
        self.save_original_destination_connection_id();
        *self.retry_source_connection_id.borrow_mut() = Some(new_connection_id.clone());
        self.replace_initial_server_connection_id(new_connection_id.clone());
        self.creator.set_retry_token(retry_token);
        self.install_initial_crypters(new_connection_id)?;
        self.sent.mark_initial_packets_for_retransmission();
        Ok(())
    }

    fn on_unauthenticated_public_header(&self, header: &PacketHeader) -> bool {
        if header.version_flag && header.long_packet_type == QuicLongHeaderType::InitialPacket {
            self.framer.drop_incoming_retry_packets.set(true);
        }
        if !self.validate_server_connection_id(header) {
            self.stats.packets_dropped.add(1);
            return false;
        }
        if *header.get_client_connection_id_as_recipient() == *self.creator.client_id.borrow() {
            return true;
        }
        // This client does not issue additional connection IDs.
        self.stats.packets_dropped.add(1);
        false
    }

    fn on_unauthenticated_header(&self) -> VisitorResult {
        if self.creator.has_pending_frames() {
            return Err(new_connection_close_frame(
                Q_INTERNAL_ERROR,
                0,
                "Pending frames must be serialized before incoming packets are processed.",
                0,
            )
            .into());
        }
        Ok(())
    }

    fn on_decrypted_packet(&self, level: EncryptionLevel) {
        self.update_received_packet_info(|info| {
            info.decrypted_level = level;
            info.decrypted = true;
        });
        self.idle_network_detector.on_packet_received(self.last_received_packet_info.get().receipt_time);
        self.visitor().on_packet_decrypted(level);
    }

    fn on_packet_header(&self, header: &PacketHeader) -> bool {
        self.stats.packets_dropped.add(1);
        if !self.process_validated_packet(header) {
            return false;
        }
        self.has_path_challenge_in_current_packet.set(false);
        self.update_received_packet_info(|info| info.packet_number = header.packet_number);
        self.stats.packets_dropped.sub(1);
        if self.stats.first_decrypted_packet.get() == NO_PACKET_NUMBER {
            self.stats.first_decrypted_packet.set(header.packet_number);
        }
        let info = self.last_received_packet_info.get();
        self.received.borrow_mut().record_packet_received(info.decrypted_level, header, info.receipt_time);
        true
    }

    fn on_packet_complete(&self) -> VisitorResult {
        if let Err(err) = self.check_error() {
            self.clear_last_frames();
            return Err(err);
        }
        if !self.should_last_packet_instigate_acks.get() {
            self.update_ack_timeout(false);
        }
        self.clear_last_frames();
        self.close_if_too_many_outstanding_sent_packets()
    }

    fn is_valid_stateless_reset_token(&self, token: &[u8]) -> bool {
        if let Some(s) = self.try_visitor() {
            if let Some(m) = s.migration() {
                let receiving = m.receiving.borrow().clone();
                if receiving.is_some() && !same_object(receiving.as_ref(), s.reader().as_ref()) {
                    let on_validated_path =
                        m.validator.path().is_some_and(|path| same_object(receiving.as_ref(), Some(&path.reader)));
                    let alternative = m.alternative.borrow();
                    return on_validated_path
                        && !alternative.connection_id.is_empty()
                        && constant_time_compare(token, &alternative.stateless_reset_token);
                }
            }
        }
        let peer_reset_token = self.peer_reset_token.borrow();
        peer_reset_token.len() == STATELESS_RESET_TOKEN_LENGTH && constant_time_compare(token, &peer_reset_token)
    }

    fn on_authenticated_ietf_stateless_reset_packet(&self) -> VisitorResult {
        if let Some(s) = self.try_visitor() {
            if let Some(m) = s.migration() {
                let receiving = m.receiving.borrow().clone();
                if receiving.is_some() && !same_object(receiving.as_ref(), s.reader().as_ref()) {
                    if m.validator.path().is_some_and(|path| same_object(receiving.as_ref(), Some(&path.reader))) {
                        m.validator.cancel_path_validation();
                        self.stats.num_stateless_resets_on_alternate_path.add(1);
                    }
                    return Ok(());
                }
            }
        }
        let mut e = new_connection_close_frame(Q_PUBLIC_RESET, 0, "Received stateless reset.", 0);
        e.remote = true;
        Err(e.into())
    }

    fn on_coalesced_packet(&self, packet: &[u8]) {
        self.queue_coalesced_packet(packet);
    }

    fn on_undecryptable_packet(
        &self,
        packet: &[u8],
        decryption_level: EncryptionLevel,
        has_decryption_key: bool,
    ) -> VisitorResult {
        if self.encryption_level.get() != EncryptionLevel::Application {
            self.stats.undecryptable_packets_received_before_handshake_complete.add(1);
        }
        if self.should_enqueue_undecryptable_packet(decryption_level, has_decryption_key) {
            self.queue_undecryptable_packet(packet, decryption_level);
        }
        if has_decryption_key {
            self.stats.num_failed_authentication_packets_received.add(1);
            let failed = self.stats.num_failed_authentication_packets_received.get();
            let integrity_limit =
                self.framer.decrypter(decryption_level).map_or(u64::MAX, |decrypter| decrypter.integrity_limit());
            if failed >= integrity_limit {
                return Err(new_connection_close_frame(
                    Q_AEAD_LIMIT_REACHED,
                    0,
                    format!("decrypter integrity limit reached: num_failed_authentication_packets_received={failed} integrity_limit={integrity_limit}"),
                    0,
                )
                .into());
            }
        }
        Ok(())
    }

    fn advance_keys_and_create_current_one_rtt_decrypter(&self) -> Option<Rc<PacketCrypter>> {
        self.visitor().crypto_stream.advance_keys_and_create_current_one_rtt_decrypter()
    }

    fn create_current_one_rtt_encrypter(&self) -> Option<Rc<PacketCrypter>> {
        self.visitor().crypto_stream.create_current_one_rtt_encrypter()
    }

    fn on_key_update(&self) {
        self.lowest_packet_sent_in_current_key_phase.set(NO_PACKET_NUMBER);
        self.stats.key_update_count.add(1);
        self.discard_previous_one_rtt_keys_alarm.set(TimeTicks::default());
    }

    fn on_decrypted_first_packet_in_key_phase(&self) {
        self.discard_previous_one_rtt_keys_alarm
            .set(self.last_received_packet_info.get().now + self.sent.pto_delay() * 3);
    }

    fn last_decrypted_level(&self) -> EncryptionLevel {
        self.last_received_packet_info.get().decrypted_level
    }

    fn connection_error(&self) -> Option<QuicError> {
        self.err.borrow().clone()
    }
}
