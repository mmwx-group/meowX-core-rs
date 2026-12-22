// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::internal::base::TimeTicks;

impl QuicConnection {
    pub(super) fn on_stream_reset(&self, id: u32, code: ResetErrorCode) {
        if code == R_STREAM_NO_ERROR {
            return;
        }
        if self.creator.has_pending_stream_frames_of_stream(id) {
            // An active packet always belongs to an outer flusher. Serialize it
            // before the stream releases the ranges referenced by the packet.
            let flusher = self.scoped_packet_flusher(TimeTicks::now());
            if !flusher.flush_current_packet() {
                let err = flusher.err.borrow_mut().take().expect("the flush failed");
                self.visitor().fail(err, false);
            }
        }
    }

    /// Returns bytesConsumed and tailLength.
    pub(super) fn send_crypto_data(
        &self,
        flusher: &ScopedPacketFlusher,
        level: EncryptionLevel,
        write_length: u64,
        offset: u64,
    ) -> (u64, u64) {
        if write_length == 0 {
            return (0, 0);
        }
        let crypto_stream = self.visitor().crypto_stream.clone();
        let substream = &crypto_stream.substreams[get_packet_number_space(level).idx()];
        flusher.current().consume_crypto_data(Some(flusher), substream, write_length, offset)
    }

    pub(super) fn send_stream_data(
        &self,
        p: &CurrentPacket,
        id: u32,
        write_length: u64,
        offset: u64,
        fin: bool,
        fast: &Cell<bool>,
    ) -> (u64, bool) {
        if !fin && write_length == 0 {
            return (0, false);
        }
        p.consume_data(id, write_length, offset, fin, fast)
    }

    pub(super) fn send_control_frame(&self, p: &CurrentPacket, frame: &QuicFrame<'static>) -> bool {
        let level = p.borrow().encryption_level;
        if (level == EncryptionLevel::Initial || level == EncryptionLevel::Handshake) && frame.typ != F_PING {
            return false;
        }
        if !p.consume_retransmittable_control_frame(frame) {
            return false;
        }
        if frame.typ == F_PING {
            let now = p.borrow().now;
            if let Err(err) = p.flush_current_packet(self, now) {
                p.borrow_mut().err = Some(err);
            }
            self.stats.ping_frames_sent.add(1);
        }
        if frame.typ == F_DATA_BLOCKED || frame.typ == F_STREAM_DATA_BLOCKED {
            self.stats.blocked_frames_sent.add(1);
        }
        true
    }

    pub(super) fn send_path_response(&self, data_buffer: &[u8]) -> bool {
        if !self.framer.has_encrypter(EncryptionLevel::Application) {
            return false;
        }
        let visitor = self.visitor();
        let now = self.last_received_packet_info.get().now;
        if let Some(m) = visitor.migration() {
            let receiving = m.receiving.borrow().clone();
            if receiving.is_some() && !same_object(receiving.as_ref(), visitor.reader().as_ref()) {
                let path = m
                    .validator
                    .path()
                    .filter(|path| receiving.as_ref().is_some_and(|receiving| Rc::ptr_eq(receiving, &path.reader)));
                return self.write_path_probe(path.as_deref(), F_PATH_RESPONSE, data_buffer, now);
            }
        }
        if !self.creator.flusher_attached.get() {
            return false;
        }
        // On the default path, queue the response in the packet being
        // processed, before OnCanWrite adds any ACKs.
        let f = self.scoped_packet_flusher(now);
        f.packet_at_level(EncryptionLevel::Application).is_some_and(|p| p.add_path_response_frame(data_buffer))
    }

    /// The connected socket is the sole probing writer.
    pub(super) fn send_connectivity_probing_packet(&self, now: TimeTicks) -> Result<Vec<u8>, QuicError> {
        self.probe_pending.set(false);
        let mut challenge = [0; 8];
        self.creator.random.rand_bytes(&mut challenge)?;

        let Some(mut packet) =
            self.creator.serialize_path_challenge_connectivity_probing_packet(self.max_packet_length(), &challenge)
        else {
            return Err(new_connection_close_frame(
                Q_FAILED_TO_SERIALIZE_PACKET,
                0,
                "Failed to encrypt connectivity probe",
                0,
            )
            .into());
        };
        self.sent.on_packet_sent(&mut packet, now, false, true);
        Ok(packet.encrypted_buffer)
    }

    /// The protocol loop calls OnCanWrite only when the UDP writer is writable.
    pub(super) fn on_can_write(&self, now: TimeTicks) -> Result<Vec<u8>, QuicError> {
        self.check_error()?;
        if self.is_writer_blocked() {
            return Err(new_connection_close_frame(
                Q_INTERNAL_ERROR,
                0,
                "Writer is blocked while calling OnCanWrite.",
                0,
            )
            .into());
        }
        let flusher = self.scoped_packet_flusher(now);
        let wire = self.write_queued_packets();
        if !wire.is_empty() {
            // Resume pending ACK and session callbacks after queued packets.
            flusher.clear();
            return Ok(wire);
        }
        self.flusher.continuing.set(false);
        if self.probe_pending.get() {
            flusher.clear();
            return self.send_connectivity_probing_packet(now);
        }
        let ack_timeout = self.received.borrow().get_earliest_ack_timeout();
        if expired(ack_timeout, now) {
            self.send_all_pending_acks(&flusher);
        }
        let visitor = self.visitor();
        if !self.can_write(HAS_RETRANSMITTABLE_DATA, now) {
            visitor.pause_stream_writes();
            return flusher.flush();
        }
        visitor.on_can_write(&flusher);
        // The rest of a synchronous stream write has not re-entered
        // QUICHE's blocked stream list.
        if !self.flusher.continuing.get()
            && self.flusher.direct.borrow().is_empty()
            && visitor.willing_and_able_to_write()
            && self.send_alarm.get().is_null()
            && self.can_write(HAS_RETRANSMITTABLE_DATA, now)
        {
            self.send_alarm.set(now);
        }
        flusher.flush()
    }

    pub(super) fn has_queued_data(&self) -> bool {
        self.creator.has_pending_frames() || !self.buffered_packets.borrow().empty()
    }

    /// Take one datagram from the front of buffered_packets_ per submission.
    pub(super) fn write_queued_packets(&self) -> Vec<u8> {
        let mut buffered_packets = self.buffered_packets.borrow_mut();
        if buffered_packets.empty() {
            return Vec::new();
        }
        let wire = std::mem::take(buffered_packets.front_mut());
        buffered_packets.pop_front();
        wire
    }

    /// QuicConnection::OnSendAlarm and WriteIfNotBlocked. The session
    /// lends the connection its UDP writer.
    pub(super) fn write_if_not_blocked(
        &self,
        writer: Option<&ChromiumPacketWriter>,
        mut now: TimeTicks,
    ) -> Result<(), QuicError> {
        if self.framer.is_processing_packet.get() {
            return Ok(());
        }
        if self.is_missing_destination_connection_id() {
            return Ok(());
        }
        let Some(writer) = writer else {
            return Ok(());
        };
        while !writer.is_write_blocked() {
            let (wire, result) = match self.on_can_write(now) {
                Ok(wire) => (wire, Ok(())),
                Err(err) => (Vec::new(), Err(err)),
            };
            // ConsumeData continues synchronously until the socket, pacing
            // or congestion control blocks the next datagram.
            if !writer.submit_packet(wire, result.is_ok() && self.flusher.continuing.get()) {
                return result;
            }
            now = TimeTicks::now();
        }
        Ok(())
    }

    pub(super) fn is_missing_destination_connection_id(&self) -> bool {
        self.peer_issued_cid_manager.borrow().limit != 0 && self.creator.server_id.borrow().is_empty()
    }

    pub(super) fn should_generate_packet(&self, retransmittable: bool, now: TimeTicks) -> bool {
        if self.is_missing_destination_connection_id() {
            return false;
        }
        // QUICHE still considers the connection live during SendConnectionClosePacket.
        // The event loop has already stored its terminal error at this point.
        if self.sending_connection_close.get() {
            return !self.is_writer_blocked();
        }
        self.can_write(retransmittable, now)
    }

    pub(super) fn can_write(&self, retransmittable: bool, now: TimeTicks) -> bool {
        if self.has_error() {
            return false;
        }
        if self.is_missing_destination_connection_id() {
            return false;
        }
        if self.framer.has_encrypter(EncryptionLevel::Initial) && self.framer.is_processing_packet.get() {
            return false;
        }
        if self.fill_coalesced_packet.get() {
            return self.coalesced_packet.borrow().has_soft_max_packet_length();
        }
        if self.sent.pending_timer_transmission_count.get() > 0 {
            return true;
        }
        // Flushing a previous datagram does not block filling the current one.
        if (self.coalesced_packet.borrow().length == 0 && !self.buffered_packets.borrow().empty())
            || self.is_writer_blocked()
        {
            return false;
        }
        if !retransmittable {
            return true;
        }
        if !self.send_alarm.get().is_null() {
            return false;
        }
        let delay = self.sent.time_until_send(now);
        if delay == INFINITE_DURATION {
            self.send_alarm.set(TimeTicks::default());
            return false;
        }
        if !delay.is_zero() {
            update_alarm(&self.send_alarm, now + delay, ALARM_GRANULARITY);
            return false;
        }
        true
    }

    fn maybe_bundle_crypto_data_with_acks(&self, flusher: &ScopedPacketFlusher) {
        if self.is_handshake_confirmed() {
            return;
        }
        let space = PacketNumberSpace::HandshakeData;
        let (ack_timeout, earliest) = {
            let received = self.received.borrow();
            (received.get_ack_timeout(space), received.get_earliest_ack_timeout())
        };
        if ack_timeout.is_null() || (ack_timeout > flusher.now && ack_timeout > earliest) {
            return;
        }
        if self.coalesced_packet.borrow().length > 0 {
            return;
        }
        if !self.framer.has_an_encrypter_for_space(space) {
            return;
        }
        self.sent.retransmit_data_of_space_if_any(space, flusher.now);
    }

    pub(super) fn on_ack_alarm(&self, writer: Option<&ChromiumPacketWriter>, now: TimeTicks) -> Result<(), QuicError> {
        let flusher = self.scoped_packet_flusher(now);
        self.send_all_pending_acks(&flusher);
        flusher.submit(writer)
    }

    pub(super) fn send_all_pending_acks(&self, flusher: &ScopedPacketFlusher) {
        self.ack_alarm.set(TimeTicks::default());
        self.maybe_bundle_crypto_data_with_acks(flusher);
        self.visitor().maybe_bundle_opportunistically();
        let earliest_ack_timeout = self.received.borrow().get_earliest_ack_timeout();
        if earliest_ack_timeout.is_null() {
            return;
        }
        for space in PacketNumberSpace::ALL {
            let ack_timeout = self.received.borrow().get_ack_timeout(space);
            if ack_timeout.is_null() {
                continue;
            }
            if !self.framer.has_an_encrypter_for_space(space) {
                continue;
            }
            if ack_timeout > flusher.now && ack_timeout > earliest_ack_timeout {
                continue;
            }
            let level = get_encryption_level_to_send_ack_of_space(space);
            let scope = self.scoped_encryption_level_context(level);
            let flushed = flusher.packet_at_level(level).is_some_and(|p| {
                let frame = self.received.borrow_mut().get_updated_ack_frame(space, flusher.now);
                p.flush_ack_frame(&frame)
            });
            if !flushed {
                scope.restore();
                break;
            }
            self.reset_ack_states();
            scope.restore();
        }
        if self.has_error() {
            return;
        }
        let timeout = self.received.borrow().get_earliest_ack_timeout();
        if !timeout.is_null() {
            update_alarm(&self.ack_alarm, timeout, ALARM_GRANULARITY);
        }
        if self.encryption_level.get() != EncryptionLevel::Application
            || !self.should_bundle_retransmittable_frame_with_ack()
        {
            return;
        }
        self.consecutive_non_retransmittable.set(0);
        if flusher.current().borrow().has_pending_retransmittable_frames()
            || self.visitor().willing_and_able_to_write()
        {
            return;
        }
        // A temporary ACK may already have been flushed. Prepare the
        // application packet for the visitor's synchronous control write.
        flusher.packet_at_level(EncryptionLevel::Application);
        self.visitor().on_ack_needs_retransmittable_frame();
    }

    pub(super) fn should_bundle_retransmittable_frame_with_ack(&self) -> bool {
        // Naive's client does not enable kEACK for PTO ACKs.
        self.consecutive_non_retransmittable.get() >= MAX_CONSECUTIVE_NON_RETRANSMITTABLE_PACKETS
    }

    pub(super) fn maybe_bundle_opportunistically(&self, p: &CurrentPacket, typ: TransmissionType, now: TimeTicks) {
        if typ == TransmissionType::NotRetransmission {
            self.visitor().maybe_bundle_opportunistically();
        }
        self.maybe_bundle_ack(p, now);
    }

    pub(super) fn get_updated_ack_frame(&self, now: TimeTicks) -> QuicFrame<'static> {
        let space = get_packet_number_space(self.encryption_level.get());
        self.received.borrow_mut().get_updated_ack_frame(space, now)
    }

    pub(super) fn reset_ack_states(&self) {
        self.ack_alarm.set(TimeTicks::default());
        self.received.borrow_mut().reset_ack_states(self.encryption_level.get());
    }

    pub(super) fn maybe_bundle_ack(&self, p: &CurrentPacket, now: TimeTicks) {
        if p.is_empty()
            || self.encryption_level.get() == EncryptionLevel::EarlyData
            || p.borrow().has_ack
            || !self.can_write(NO_RETRANSMITTABLE_DATA, now)
        {
            return;
        }
        let space = get_packet_number_space(self.encryption_level.get());
        if self.received.borrow().get_ack_timeout(space).is_null() {
            return;
        }
        let saved = self.received.borrow().received_packet_managers[space.idx()].clone();
        let alarm = self.ack_alarm.get();
        self.reset_ack_states();
        if !p.flush_ack_frame(&self.get_updated_ack_frame(now)) {
            // A full packet can consume the last write opportunity while the
            // previous datagram is still in flight. Leave this ACK pending.
            self.received.borrow_mut().received_packet_managers[space.idx()] = saved;
            self.ack_alarm.set(alarm);
        }
    }

    pub(super) fn check_if_application_limited(&self) {
        if self.has_error() {
            return;
        }
        let application_limited =
            self.buffered_packets.borrow().empty() && !self.visitor().willing_and_able_to_write();
        if !application_limited {
            return;
        }
        self.sent.on_application_limited();
    }

    pub(super) fn should_discard_packet(&self, level: EncryptionLevel) -> bool {
        // The session publishes the error before serializing its close frames.
        if self.has_error() && !self.sending_connection_close.get() {
            return true;
        }
        if self.encryption_level.get() == EncryptionLevel::Application && level == EncryptionLevel::Initial {
            return true;
        }
        false
    }

    pub(super) fn get_serialized_packet_fate(&self, level: EncryptionLevel) -> SerializedPacketFate {
        if self.should_discard_packet(level) {
            return SerializedPacketFate::DiscardPacket;
        }
        // The client never sends MTU discovery packets.
        if !self.coalescing_done.get() {
            if !self.is_handshake_confirmed() {
                return SerializedPacketFate::CoalescePacket;
            }
            if self.coalesced_packet.borrow().length > 0 {
                return SerializedPacketFate::CoalescePacket;
            }
        }
        if !self.buffered_packets.borrow().empty()
            || self.coalesced_packet.borrow().direct.is_some()
            || self.is_writer_blocked()
        {
            return SerializedPacketFate::BufferPacket;
        }
        SerializedPacketFate::SendToWriter
    }

    pub(super) fn serialize_packet(&self, mut p: PacketBuilder, now: TimeTicks) -> Result<(), QuicError> {
        p.header.destination_connection_id = self.creator.server_id.borrow().clone();
        p.packet_number = self.creator.assign_packet_number(&mut p.header);
        p.fate = self.get_serialized_packet_fate(p.encryption_level);
        if !p.serialize_packet(true) {
            if let Some(err) = p.err.take() {
                return Err(err);
            }
            return Err(
                new_connection_close_frame(Q_FAILED_TO_SERIALIZE_PACKET, 0, "Failed to serialize packet", 0).into()
            );
        }
        self.creator.on_serialized_packet(self, &mut p, now)
    }

    pub(super) fn on_serialized_packet(&self, p: &mut PacketBuilder, now: TimeTicks) -> Result<(), QuicError> {
        if p.encrypted_length == 0 {
            self.silent.set(true);
            return Err(new_connection_close_frame(
                Q_ENCRYPTION_FAILURE,
                0,
                "Serialized packet does not have an encrypted buffer.",
                0,
            )
            .into());
        }
        if p.retransmittable_frames.is_empty() {
            self.consecutive_non_retransmittable.add(1);
        } else {
            self.consecutive_non_retransmittable.set(0);
        }
        self.write_packet(p, now)
    }

    pub(super) fn write_packet(&self, p: &mut PacketBuilder, now: TimeTicks) -> Result<(), QuicError> {
        let largest = self.sent.unacked.largest_sent.get();
        if largest != NO_PACKET_NUMBER && p.packet_number < largest {
            return Err(new_connection_close_frame(Q_INTERNAL_ERROR, 0, "Packet written out of order.", 0).into());
        }
        let termination = is_termination_packet(p);
        let packet_number = p.packet_number;
        let encrypted_length = p.encrypted_length as u64;
        match p.fate {
            SerializedPacketFate::DiscardPacket => {
                self.stats.packets_discarded.add(1);
                return Ok(());
            }
            SerializedPacketFate::CoalescePacket => self.coalesce_serialized_packet(p)?,
            SerializedPacketFate::BufferPacket => self.buffer_serialized_packet(p),
            SerializedPacketFate::SendToWriter => {
                self.coalescing_done.set(true);
                let mut c = self.coalesced_packet.borrow_mut();
                c.length = p.encrypted_length as u16;
                c.direct = Some(std::mem::take(&mut p.encrypted_buffer));
            }
        }
        let retransmittable = is_retransmittable(p);
        if retransmittable && !termination {
            if !self.blackhole_detector.is_detection_in_progress() {
                self.blackhole_detector.restart_detection(
                    self.get_path_degrading_deadline(now),
                    self.get_network_blackhole_deadline(now),
                    self.get_path_mtu_reduction_deadline(now),
                );
            }
            self.idle_network_detector.on_packet_sent(now);
        }
        // OnPacketSent sees the actual protected length before padding the
        // coalesced Initial. A truncated ACK may use less than its reservation.
        let in_flight = self.sent.on_packet_sent(&mut p.packet, now, retransmittable, true);

        if p.encryption_level == EncryptionLevel::Handshake {
            self.handshake_packet_sent.set(true);
        }
        if p.encryption_level == EncryptionLevel::Application {
            if self.lowest_packet_sent_in_current_key_phase.get() == NO_PACKET_NUMBER {
                self.lowest_packet_sent_in_current_key_phase.set(packet_number);
            }
            if !termination {
                self.maybe_handle_aead_confidentiality_limits(p)?;
            }
        }
        if in_flight || self.retransmission_alarm.get().is_null() {
            self.set_retransmission_alarm(now);
        }
        self.set_ping_alarm(now);
        self.retire_peer_issued_connection_ids_no_longer_on_path();
        self.creator.update_packet_number_length(
            self.sent.least_packet_awaited_by_peer(self.encryption_level.get()),
            self.sent.estimate_max_packets_in_flight(self.max_packet_length()),
        );

        self.stats.record_sent_packet(p, encrypted_length);
        Ok(())
    }

    fn coalesce_serialized_packet(&self, p: &PacketBuilder) -> Result<(), QuicError> {
        let max_packet_length = self.max_packet_length() as u16;
        if self.coalesced_packet.borrow_mut().maybe_coalesce_packet(p, max_packet_length) {
            return Ok(());
        }
        // A soft length limit may be lifted for an empty packet. Flush the
        // previous datagram before retrying with the actual encrypted length.
        let flushed = self.flush_coalesced_packet()?;
        if !flushed.is_empty() {
            self.buffered_packets.borrow_mut().push_back(flushed);
        }
        let mut c = self.coalesced_packet.borrow_mut();
        *c = CoalescedPacket { limit: max_packet_length, ..Default::default() };
        // v154 sets only WriteResult.error_code if the retry fails. Its
        // status stays WRITE_STATUS_OK and WritePacket continues accounting.
        c.maybe_coalesce_packet(p, max_packet_length);
        Ok(())
    }

    fn buffer_serialized_packet(&self, packet: &mut SerializedPacket) {
        let mut c = self.coalesced_packet.borrow_mut();
        let mut buffered_packets = self.buffered_packets.borrow_mut();
        // Preserve the order of a preceding direct write still held by the
        // outer flusher. Each queued datagram owns its ciphertext.
        if let Some(direct) = c.direct.take() {
            buffered_packets.push_back(direct);
            c.length = 0;
        }
        buffered_packets.push_back(std::mem::take(&mut packet.encrypted_buffer));
    }

    pub(super) fn get_encryption_level_to_send_ping_for_space(&self, space: PacketNumberSpace) -> EncryptionLevel {
        match space {
            PacketNumberSpace::InitialData => EncryptionLevel::Initial,
            PacketNumberSpace::HandshakeData => EncryptionLevel::Handshake,
            PacketNumberSpace::ApplicationData => self.framer.get_encryption_level_to_send_application_data(),
            _ => EncryptionLevel::LevelCount,
        }
    }

    pub(super) fn send_ping_at_level(
        &self,
        level: EncryptionLevel,
        writer: Option<&ChromiumPacketWriter>,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        if !encryption_level_is_valid(level) || !self.framer.has_encrypter(level) {
            return Ok(());
        }
        let scope = self.scoped_encryption_level_context(level);
        let flusher = self.scoped_packet_flusher(now);
        // PING bypasses ShouldGeneratePacket. A blocked writer still queues
        // the protected datagram in order and starts the retransmission timer.
        flusher.sending_ping.set(true);
        let p = flusher.packet_for_data(level, TransmissionType::NotRetransmission);
        flusher.sending_ping.set(false);
        if let Some(p) = p {
            self.send_control_frame(p, &QuicFrame { typ: F_PING, ..Default::default() });
        }
        let result = flusher.submit(writer);
        scope.restore();
        result
    }

    /// An Initial or Handshake retransmission may give the peer enough
    /// CRYPTO data to derive its next decrypter. Fill spare space with
    /// outstanding data from that higher number space.
    pub(super) fn maybe_coalesce_packet_of_higher_space(&self, now: TimeTicks) {
        if self.has_error() || !self.coalesced_packet.borrow().has_soft_max_packet_length() {
            return;
        }
        if self.fill_coalesced_packet.get() {
            return;
        }
        for retransmission_level in [EncryptionLevel::Initial, EncryptionLevel::Handshake] {
            let mut coalesced_level = EncryptionLevel::Handshake;
            if retransmission_level == EncryptionLevel::Handshake {
                coalesced_level = EncryptionLevel::Application;
            }
            let retransmit = {
                let c = self.coalesced_packet.borrow();
                c.contains_packet_of_encryption_level(retransmission_level)
                    && c.transmission_type_of_packet(retransmission_level) != TransmissionType::NotRetransmission
                    && self.framer.has_encrypter(coalesced_level)
                    && !c.contains_packet_of_encryption_level(coalesced_level)
            };
            if retransmit {
                self.fill_coalesced_packet.set(true);
                self.sent.retransmit_data_of_space_if_any(get_packet_number_space(coalesced_level), now);
                self.fill_coalesced_packet.set(false);
            }
        }
    }

    pub(super) fn flush_coalesced_packet(&self) -> Result<Vec<u8>, QuicError> {
        let mut c = self.coalesced_packet.take();
        if let Some(direct) = c.direct {
            return Ok(direct);
        }
        if c.contains_packet_of_encryption_level(EncryptionLevel::Initial)
            && !self.framer.has_encrypter(EncryptionLevel::Initial)
        {
            c.neuter_initial_packet();
        }
        if c.length == 0 {
            return Ok(Vec::new());
        }
        let mut wire = match self.creator.serialize_coalesced_packet(&c, c.limit as usize) {
            Ok(wire) => wire,
            Err(err) => {
                self.silent.set(true);
                return Err(err);
            }
        };
        let padding_size = (wire.len() as u64).saturating_sub(c.length as u64);
        if !self.buffered_packets.borrow().empty()
            || self.is_writer_blocked() && !self.sending_connection_close.get()
        {
            self.buffered_packets.borrow_mut().push_back(std::mem::take(&mut wire));
        }
        if padding_size > 0 {
            self.stats.bytes_sent.add(padding_size);
            if c.initial_packet
                .as_ref()
                .is_some_and(|packet| packet.transmission_type != TransmissionType::NotRetransmission)
            {
                self.stats.bytes_retransmitted.add(padding_size);
            }
        }
        Ok(wire)
    }

    /// The UDP writer drains these datagrams after the session has closed.
    pub(super) fn send_connection_close_packet(&self, e: &Rc<ConnectionError>, now: TimeTicks) -> Vec<Vec<u8>> {
        self.sending_connection_close.set(true);
        self.coalesced_packet.borrow_mut().clear();
        self.clear_queued_packets();
        let flusher = self.scoped_packet_flusher(now);

        let p = flusher.current();
        for level in [
            EncryptionLevel::Initial,
            EncryptionLevel::Handshake,
            EncryptionLevel::EarlyData,
            EncryptionLevel::Application,
        ] {
            if !self.framer.has_encrypter(level) {
                continue;
            }
            let scope = self.scoped_encryption_level_context(level);
            if p.is_empty() {
                let (limit, length) = {
                    let c = self.coalesced_packet.borrow();
                    (c.limit as usize, c.length as usize)
                };
                let (mut packet, ok) = self.start_packet(level, limit - length);
                if !ok {
                    packet = self.start_packet(level, limit).0;
                }
                p.set(packet);
            }
            let has_ack = {
                let mut p = p.borrow_mut();
                p.delegate = Some(self.weak_self.clone());
                p.now = now;
                p.has_ack
            };
            // RFC 9000 section 12.4 excludes ACK in 0-RTT.
            let space = get_packet_number_space(self.encryption_level.get());
            if e.internal != Q_PACKET_WRITE_ERROR
                && level != EncryptionLevel::EarlyData
                && !self.received.borrow().is_ack_frame_empty(space)
                && !has_ack
            {
                p.flush_ack_frame(&self.get_updated_ack_frame(now));
            }
            let mut frame = QuicFrame { typ: F_CONNECTION_CLOSE, close: Some(e.clone()), ..Default::default() };
            if e.application {
                frame.typ = F_APPLICATION_CLOSE;
                if level == EncryptionLevel::Initial || level == EncryptionLevel::Handshake {
                    // RFC 9000 section 10.2.3 replaces application errors before 0-RTT.
                    let close =
                        ConnectionError { code: 0xc, internal: Q_IETF_GQUIC_ERROR_MISSING, ..Default::default() };
                    frame =
                        QuicFrame { typ: F_CONNECTION_CLOSE, close: Some(Rc::new(close)), ..Default::default() };
                }
            }
            let flushed = p.consume_retransmittable_control_frame(&frame) && flusher.flush_current_packet();
            scope.restore();
            if !flushed {
                break;
            }
        }
        let wire = self.flush_coalesced_packet();
        // The async writer takes ownership once, after all levels are flushed.
        let mut datagrams = Vec::new();
        while !self.buffered_packets.borrow().empty() {
            datagrams.push(self.write_queued_packets());
        }
        if let Ok(wire) = wire {
            if !wire.is_empty() {
                datagrams.push(wire);
            }
        }
        flusher.clear();
        self.sending_connection_close.set(false);
        datagrams
    }

    pub(super) fn has_queued_packets(&self) -> bool {
        !self.buffered_packets.borrow().empty()
    }

    pub(super) fn clear_queued_packets(&self) {
        self.buffered_packets.borrow_mut().clear();
    }
}

impl QuicConnectionStats {
    pub(super) fn record_sent_packet(&self, packet: &SerializedPacket, encrypted_length: u64) {
        self.bytes_sent.add(encrypted_length);
        self.packets_sent.add(1);
        if packet.has_ack_ecn {
            self.num_ack_frames_sent_with_ecn.add(1);
        }
        if packet.transmission_type != TransmissionType::NotRetransmission {
            if encrypted_length >= packet.bytes_not_retransmitted {
                self.bytes_retransmitted.add(encrypted_length - packet.bytes_not_retransmitted);
            }
            self.packets_retransmitted.add(1);
        }
    }
}

pub(super) fn is_retransmittable(packet: &SerializedPacket) -> bool {
    packet.transmission_type != TransmissionType::NotRetransmission || !packet.retransmittable_frames.is_empty()
}

pub(super) fn is_termination_packet(packet: &SerializedPacket) -> bool {
    packet
        .retransmittable_frames
        .iter()
        .any(|frame| frame.typ == F_CONNECTION_CLOSE || frame.typ == F_APPLICATION_CLOSE)
}
