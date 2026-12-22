// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::TimeTicks;
use crate::internal::net::base::{NetError, ERR_MSG_TOO_BIG};
use crate::internal::quiche::common::QuicheCircularDeque;

/// The connection owns packet parsing, keys, recovery and alarms. It
/// dispatches stream and handshake events to its QuicSession visitor.
pub struct QuicConnection {
    pub(super) weak_self: Weak<QuicConnection>,
    pub(super) alarm_factory: RefCell<QuicChromiumAlarmFactory>,
    pub(super) alarms: RefCell<Rc<AlarmMultiplexer>>,
    pub(super) framer: Rc<QuicFramer>,
    pub(super) writer: RefCell<Option<Rc<ChromiumPacketWriter>>>,
    pub(super) self_address: Cell<Option<SocketAddr>>,
    /// Empty when the path has no token.
    pub(super) peer_reset_token: RefCell<Vec<u8>>,
    pub(super) lowest_packet_sent_in_current_key_phase: Cell<u64>,
    pub(super) largest_seen_packets_with_ack: Cell<[u64; SPACE_COUNT]>,
    pub(super) undecryptable_packets: RefCell<Vec<UndecryptablePacket>>,
    pub(super) received_coalesced_packets: RefCell<QuicheCircularDeque<Vec<u8>>>,
    pub(super) max_undecryptable_packets: Cell<usize>,
    pub(super) stats: Rc<QuicConnectionStats>,
    pub(super) received: RefCell<UberReceivedPacketManager>,

    /// The multiplexer borrows the other deadlines from their managers.
    pub(super) send_alarm: Cell<TimeTicks>,
    pub(super) ack_alarm: Cell<TimeTicks>,
    pub(super) retransmission_alarm: Cell<TimeTicks>,
    pub(super) process_undecryptable_packets_alarm: Cell<TimeTicks>,
    pub(super) discard_previous_one_rtt_keys_alarm: Cell<TimeTicks>,

    pub(super) visitor: RefCell<Weak<Session>>,
    pub(super) creator: PacketCreator,
    pub(super) last_received_packet_info: Cell<ReceivedPacketInfo>,
    pub(super) sent: Rc<SentPacketManager>,
    pub(super) server_supported_versions: RefCell<Vec<ParsedQuicVersion>>,
    pub(super) long_term_mtu: Cell<u64>,
    pub(super) peer_max_packet_size: Cell<u64>,
    pub(super) largest_received_packet_size: Cell<u64>,
    pub(super) consecutive_non_retransmittable: Cell<usize>,
    pub(super) peer_issued_cid_manager: RefCell<PeerIssuedConnectionIDManager>,
    pub(super) original_destination_connection_id: RefCell<Option<ConnectionID>>,
    pub(super) retry_source_connection_id: RefCell<Option<ConnectionID>>,
    pub(super) buffered_packets: RefCell<QuicheCircularDeque<Vec<u8>>>,
    pub(super) coalesced_packet: RefCell<CoalescedPacket>,
    pub(super) blackhole_detector: NetworkBlackholeDetector,
    pub(super) idle_network_detector: IdleNetworkDetector,
    pub(super) ping_manager: PingManager,
    pub(super) received_server_preferred_address: Cell<Option<SocketAddr>>,

    pub(super) previous_validated_mtu: Cell<u16>,
    pub(super) silent_idle_timeout: Cell<bool>,
    pub(super) encryption_level: Cell<EncryptionLevel>,
    pub(super) has_path_challenge_in_current_packet: Cell<bool>,
    pub(super) server_connection_id_replaced_by_initial: Cell<bool>,
    pub(super) version_negotiated: Cell<bool>,
    pub(super) support_key_update_for_connection: Cell<bool>,
    pub(super) should_last_packet_instigate_acks: Cell<bool>,
    pub(super) pending_retransmission_alarm: Cell<bool>,
    pub(super) err: RefCell<Option<QuicError>>,
    pub(super) silent: Cell<bool>,
    pub(super) sending_connection_close: Cell<bool>,
    pub(super) write_error_occurred: Cell<bool>,
    pub(super) is_path_degrading: Cell<bool>,
    pub(super) processing_ack_frame: Cell<bool>,
    pub(super) coalescing_done: Cell<bool>,
    pub(super) fill_coalesced_packet: Cell<bool>,
    pub(super) handshake_packet_sent: Cell<bool>,
    pub(super) in_probe_time_out: Cell<bool>,
    pub(super) active_migration_disabled: Cell<bool>,

    /// Writes resumed by the datagram loop.
    pub(super) probe_pending: Cell<bool>,
    pub(super) flusher: PacketFlusher,
}

impl QuicConnection {
    /// initialize in Go. The caller owns the session and sets `visitor`.
    pub(super) fn new(
        random: Rc<QuicheRandom>,
        server: ConnectionID,
        now: TimeTicks,
    ) -> Result<Rc<QuicConnection>, QuicError> {
        let stats = Rc::new(QuicConnectionStats::default());
        let framer = Rc::new(QuicFramer::new());
        let sent = SentPacketManager::new(stats.clone());
        let conn = Rc::new_cyclic(|weak_self: &Weak<QuicConnection>| QuicConnection {
            weak_self: weak_self.clone(),
            alarm_factory: RefCell::default(),
            alarms: RefCell::default(),
            writer: RefCell::default(),
            self_address: Cell::default(),
            peer_reset_token: RefCell::default(),
            lowest_packet_sent_in_current_key_phase: Cell::new(NO_PACKET_NUMBER),
            largest_seen_packets_with_ack: Cell::new([NO_PACKET_NUMBER; SPACE_COUNT]),
            undecryptable_packets: RefCell::default(),
            received_coalesced_packets: RefCell::default(),
            max_undecryptable_packets: Cell::default(),
            received: RefCell::new(UberReceivedPacketManager::new(stats.clone())),
            send_alarm: Cell::default(),
            ack_alarm: Cell::default(),
            retransmission_alarm: Cell::default(),
            process_undecryptable_packets_alarm: Cell::default(),
            discard_previous_one_rtt_keys_alarm: Cell::default(),
            visitor: RefCell::default(),
            creator: PacketCreator::new(random, framer.clone(), server.clone()),
            framer,
            last_received_packet_info: Cell::new(ReceivedPacketInfo {
                receipt_time: now,
                now,
                packet_number: NO_PACKET_NUMBER,
                ..Default::default()
            }),
            sent,
            server_supported_versions: RefCell::default(),
            long_term_mtu: Cell::default(),
            peer_max_packet_size: Cell::new(DEFAULT_MAX_PACKET_SIZE_TRANSPORT_PARAM),
            largest_received_packet_size: Cell::default(),
            consecutive_non_retransmittable: Cell::default(),
            peer_issued_cid_manager: RefCell::default(),
            original_destination_connection_id: RefCell::default(),
            retry_source_connection_id: RefCell::default(),
            buffered_packets: RefCell::default(),
            coalesced_packet: RefCell::default(),
            blackhole_detector: NetworkBlackholeDetector::default(),
            idle_network_detector: IdleNetworkDetector::new(now),
            ping_manager: PingManager::default(),
            received_server_preferred_address: Cell::default(),
            previous_validated_mtu: Cell::default(),
            silent_idle_timeout: Cell::default(),
            encryption_level: Cell::default(),
            has_path_challenge_in_current_packet: Cell::default(),
            server_connection_id_replaced_by_initial: Cell::default(),
            version_negotiated: Cell::default(),
            support_key_update_for_connection: Cell::default(),
            should_last_packet_instigate_acks: Cell::default(),
            pending_retransmission_alarm: Cell::default(),
            err: RefCell::default(),
            silent: Cell::default(),
            sending_connection_close: Cell::default(),
            write_error_occurred: Cell::default(),
            is_path_degrading: Cell::default(),
            processing_ack_frame: Cell::default(),
            coalescing_done: Cell::default(),
            fill_coalesced_packet: Cell::default(),
            handshake_packet_sent: Cell::default(),
            in_probe_time_out: Cell::default(),
            active_migration_disabled: Cell::default(),
            probe_pending: Cell::default(),
            flusher: PacketFlusher::default(),
            stats,
        });
        conn.stats.first_decrypted_packet.set(NO_PACKET_NUMBER);
        conn.ping_manager.keep_alive_timeout.set(PING_TIMEOUT);

        let weak: Weak<QuicConnection> = Rc::downgrade(&conn);
        *conn.framer.visitor.borrow_mut() = Some(weak.clone());
        conn.stats.start.set(now);
        *conn.sent.network_change_visitor.borrow_mut() = Some(weak);
        conn.set_max_packet_length(DEFAULT_MAX_PACKET_SIZE);
        {
            let mut received = conn.received.borrow_mut();
            received.set_max_ack_ranges(MAX_ACK_RANGES);
            received.enable_multiple_packet_number_spaces_support();
        }
        conn.install_initial_crypters(&server)?;
        Ok(conn)
    }

    /// The session owns this connection, so it outlives every call made here.
    pub(super) fn visitor(&self) -> Rc<Session> {
        self.try_visitor().expect("the session owns the connection")
    }

    pub(super) fn try_visitor(&self) -> Option<Rc<Session>> {
        self.visitor.borrow().upgrade()
    }

    pub(super) fn writer(&self) -> Option<Rc<ChromiumPacketWriter>> {
        self.writer.borrow().clone()
    }

    /// conn.writer != nil && conn.writer.isWriteBlocked()
    pub(super) fn is_writer_blocked(&self) -> bool {
        self.writer.borrow().as_ref().is_some_and(|writer| writer.is_write_blocked())
    }

    /// conn.err != nil
    pub(super) fn has_error(&self) -> bool {
        self.err.borrow().is_some()
    }

    /// `return conn.err`
    pub(super) fn check_error(&self) -> Result<(), QuicError> {
        match &*self.err.borrow() {
            Some(err) => Err(err.clone()),
            None => Ok(()),
        }
    }

    /// The socket writer has already mapped the system error.
    pub(super) fn on_write_error(&self, code: NetError) {
        if self.write_error_occurred.get() {
            return;
        }
        self.write_error_occurred.set(true);
        // QuicChromiumPacketWriter returns negative net errors. In the
        // upstream Linux ARM64 musl build strerror maps all of them to its
        // entry zero. The phrase is sent on the wire for ERR_MSG_TOO_BIG.
        let detail = format!("Write failed with error: {code} (No error information)");
        let mut e = new_connection_close_frame(Q_PACKET_WRITE_ERROR, 0, detail, 0);
        e.cause = Some(QuicError::Net(code));
        if code == ERR_MSG_TOO_BIG {
            self.visitor().fail(e.into(), false);
            return;
        }
        self.visitor().fail(e.into(), true);
    }

    pub(super) fn max_packet_length(&self) -> usize {
        self.creator.max_packet_length.get() as usize
    }

    pub(super) fn set_max_packet_length(&self, length: u64) {
        self.long_term_mtu.set(length);
        self.stats.max_egress_mtu.set(max_bytes(self.stats.max_egress_mtu.get(), self.long_term_mtu.get()));
        self.creator.set_max_packet_length(self.get_limited_max_packet_size(length));
    }

    pub(super) fn get_limited_max_packet_size(&self, suggested_max_packet_size: u64) -> u64 {
        // QuicChromiumPacketWriter::GetMaxPacketSize is fixed on this socket.
        const WRITER_LIMIT: u64 = MAX_OUTGOING_PACKET_SIZE as u64;
        let mut max_packet_size = suggested_max_packet_size;
        if max_packet_size > WRITER_LIMIT {
            max_packet_size = WRITER_LIMIT;
        }
        if max_packet_size > self.peer_max_packet_size.get() {
            max_packet_size = self.peer_max_packet_size.get();
        }
        if max_packet_size > MAX_OUTGOING_PACKET_SIZE as u64 {
            max_packet_size = MAX_OUTGOING_PACKET_SIZE as u64;
        }
        max_packet_size
    }

    pub(super) fn cancel_all_alarms(&self) {
        self.alarms.borrow().cancel_all_alarms();
        // The ACK alarm is derived from the deadlines of the three spaces.
        for manager in &mut self.received.borrow_mut().received_packet_managers {
            manager.ack_timeout = TimeTicks::default();
        }
        self.ping_manager.stop();
        self.retransmission_alarm.set(TimeTicks::default());
        self.send_alarm.set(TimeTicks::default());
        self.ack_alarm.set(TimeTicks::default());
        self.process_undecryptable_packets_alarm.set(TimeTicks::default());
        self.discard_previous_one_rtt_keys_alarm.set(TimeTicks::default());
        self.blackhole_detector.stop_detection(true);
        self.idle_network_detector.stop_detection();
    }

    /// closeConnection runs after the packet visitor unwinds. A peer close,
    /// a silent close or host cancellation only tears down local state.
    pub(super) fn close_connection(&self, now: TimeTicks) -> Vec<Vec<u8>> {
        let mut datagrams = Vec::new();
        let err = self.err.borrow().clone();
        if let Some(QuicError::Connection(frame)) = err {
            if !frame.remote && !self.silent.get() {
                let retrying = self.writer().is_some_and(|writer| writer.retry_timer.is_running());
                // A previous UDP submission can still be outstanding. Preserve the
                // packet already under construction without waiting for a socket retry.
                if !self.is_writer_blocked() || self.creator.has_pending_frames() && !retrying {
                    datagrams = self.send_connection_close_packet(&frame, now);
                }
            }
        }
        self.tear_down_local_connection_state();
        datagrams
    }

    pub(super) fn tear_down_local_connection_state(&self) {
        self.visitor().on_chromium_connection_closed();
        self.cancel_all_alarms();
        self.reset_peer_issued_cid_manager();

        // Stream handles may outlive the socket. Drop packet storage and
        // references retained by the connection.
        *self.writer.borrow_mut() = None;
        self.undecryptable_packets.borrow_mut().clear();
        *self.buffered_packets.borrow_mut() = QuicheCircularDeque::default();
        *self.received_coalesced_packets.borrow_mut() = QuicheCircularDeque::default();
        self.server_supported_versions.borrow_mut().clear();
        self.sent.unacked.discard();
        *self.sent.last_ack_frame.borrow_mut() = AckFrame::default();
        self.sent.acked.borrow_mut().clear();
        self.sent.lost.borrow_mut().clear();
        *self.received.borrow_mut() = UberReceivedPacketManager::new(self.stats.clone());
        self.framer.discard();
        self.creator.token.borrow_mut().clear();
        self.peer_reset_token.borrow_mut().clear();
        // A pending scope may still be released by the application after close.
        self.flusher.discard();
    }

    pub(super) fn reset_peer_issued_cid_manager(&self) {
        let manager = self.peer_issued_cid_manager.take();
        manager.retire_connection_id_alarm.cancel();
    }

    pub(super) fn install_initial_crypters(&self, connection_id: &ConnectionID) -> Result<(), QuicError> {
        let (encrypter, decrypter) = create_initial_obfuscators(connection_id)?;
        self.set_encrypter(EncryptionLevel::Initial, Rc::new(encrypter));
        self.install_decrypter(EncryptionLevel::Initial, Rc::new(decrypter));
        Ok(())
    }

    pub(super) fn neuter_unencrypted_packets(&self, now: TimeTicks) {
        self.sent.neuter_unencrypted_packets();
        self.set_retransmission_alarm(now);
        self.on_forward_progress_made(now);
        self.received.borrow_mut().reset_ack_states(EncryptionLevel::Initial);
        update_alarm(&self.ack_alarm, self.received.borrow().get_earliest_ack_timeout(), ALARM_GRANULARITY);
    }

    pub(super) fn on_handshake_complete(&self, now: TimeTicks) {
        self.sent.set_handshake_confirmed();
        self.set_retransmission_alarm(now);
        self.on_forward_progress_made(now);
        self.received.borrow_mut().reset_ack_states(EncryptionLevel::Handshake);
        update_alarm(&self.ack_alarm, self.received.borrow().get_earliest_ack_timeout(), ALARM_GRANULARITY);
        if let Some(address) = self.received_server_preferred_address.get() {
            self.visitor().on_server_preferred_address_available(address);
        }
    }

    pub(super) fn is_handshake_complete(&self) -> bool {
        self.visitor().get_handshake_state() >= HandshakeState::HandshakeComplete
    }

    pub(super) fn is_handshake_confirmed(&self) -> bool {
        self.visitor().get_handshake_state() == HandshakeState::HandshakeConfirmed
    }

    pub(super) fn get_stats(&self) -> Rc<QuicConnectionStats> {
        let rtt = self.sent.rtt.borrow();
        let mut minimum = rtt.minimum;
        if minimum.is_zero() {
            minimum = rtt.initial;
        }
        let stats = &self.stats;
        stats.min_rttus.set(minimum.in_microseconds());
        stats.srtt_us.set(rtt.smoothed_or_initial_rtt().in_microseconds());
        stats.estimated_bandwidth.set(self.sent.pacing.borrow().sender.bandwidth_estimate());
        // TcpCubicSenderBytes::PopulateConnectionStats is empty.
        stats.egress_mtu.set(self.long_term_mtu.get());
        stats.ingress_mtu.set(self.largest_received_packet_size.get());
        stats.clone()
    }

    pub(super) fn maybe_handle_aead_confidentiality_limits(&self, packet: &SerializedPacket) -> Result<(), QuicError> {
        if packet.encryption_level != EncryptionLevel::Application {
            return Ok(());
        }
        let packet_number = packet.packet_number;
        let lowest_packet_sent = self.lowest_packet_sent_in_current_key_phase.get();
        if lowest_packet_sent == NO_PACKET_NUMBER {
            return Ok(());
        }
        if packet_number < lowest_packet_sent {
            return Err(new_connection_close_frame(
                Q_INTERNAL_ERROR,
                0,
                format!(
                    "packet_number({packet_number}) < lowest_packet_sent_in_current_key_phase_ ({lowest_packet_sent})"
                ),
                0,
            )
            .into());
        }
        let num_packets_encrypted_in_current_key_phase = packet_number - lowest_packet_sent + 1;
        let confidentiality_limit = self.framer.get_one_rtt_encrypter_confidentiality_limit();
        const KEY_UPDATE_CONFIDENTIALITY_LIMIT_OFFSET: u64 = 1000;
        let mut key_update_limit = 0;
        if confidentiality_limit > KEY_UPDATE_CONFIDENTIALITY_LIMIT_OFFSET {
            key_update_limit = confidentiality_limit - KEY_UPDATE_CONFIDENTIALITY_LIMIT_OFFSET;
        }
        if num_packets_encrypted_in_current_key_phase >= confidentiality_limit {
            let allowed = self.is_key_update_allowed() as i32;
            return Err(new_connection_close_frame(
                Q_AEAD_LIMIT_REACHED,
                0,
                format!("encrypter confidentiality limit reached: num_packets_encrypted_in_current_key_phase={num_packets_encrypted_in_current_key_phase} key_update_limit={key_update_limit} confidentiality_limit={confidentiality_limit} IsKeyUpdateAllowed()={allowed}"),
                0,
            )
            .into());
        }
        if self.is_key_update_allowed() && num_packets_encrypted_in_current_key_phase >= key_update_limit {
            self.initiate_key_update();
        }
        Ok(())
    }

    pub(super) fn set_encrypter(&self, level: EncryptionLevel, encrypter: Rc<PacketCrypter>) {
        self.creator.set_encrypter(level, encrypter);
    }

    pub(super) fn remove_encrypter(&self, level: EncryptionLevel) {
        self.framer.remove_encrypter(level);
    }

    pub(super) fn set_default_encryption_level(&self, level: EncryptionLevel) {
        let changing_level = level != self.encryption_level.get();
        if changing_level && self.creator.flusher_attached.get() && !self.creator.packet.is_empty() {
            let now = self.creator.packet.borrow().now;
            if let Err(err) = self.creator.packet.flush_current_packet(self, now) {
                self.visitor().fail(err, false);
                return;
            }
        }
        self.encryption_level.set(level);
        if !changing_level {
            return;
        }
        self.creator.update_packet_number_length(
            self.sent.least_packet_awaited_by_peer(level),
            self.sent.estimate_max_packets_in_flight(self.max_packet_length()),
        );
    }

    pub(super) fn install_decrypter(&self, level: EncryptionLevel, decrypter: Rc<PacketCrypter>) {
        self.framer.install_decrypter(level, decrypter);
        if !self.undecryptable_packets.borrow().is_empty() && self.process_undecryptable_packets_alarm.get().is_null()
        {
            self.process_undecryptable_packets_alarm.set(TimeTicks::now());
        }
    }

    pub(super) fn set_source_address_token_to_send(&self, token: &[u8]) {
        if !self.creator.has_retry_token() {
            self.creator.set_retry_token(token);
        }
    }

    pub(super) fn remove_decrypter(&self, level: EncryptionLevel) {
        self.framer.remove_decrypter(level);
    }

    pub(super) fn on_discard_previous_one_rtt_keys_alarm(&self) {
        self.framer.discard_previous_one_rtt_keys();
    }

    pub(super) fn get_largest_acked_packet(&self) -> u64 {
        self.sent.get_largest_acked_packet(self.last_received_packet_info.get().decrypted_level)
    }

    pub(super) fn is_key_update_allowed(&self) -> bool {
        self.support_key_update_for_connection.get()
            && self.get_largest_acked_packet() != NO_PACKET_NUMBER
            && self.lowest_packet_sent_in_current_key_phase.get() != NO_PACKET_NUMBER
            && self.get_largest_acked_packet() >= self.lowest_packet_sent_in_current_key_phase.get()
    }

    pub(super) fn initiate_key_update(&self) -> bool {
        if !self.is_key_update_allowed() {
            return false;
        }
        self.framer.do_key_update()
    }

    pub(super) fn on_peer_issued_connection_id_retired(&self) {
        // Replace the default path's ID before the alternative path's ID.
        let mut cid = self.creator.server_id.borrow().clone();
        if !cid.is_empty() && !self.peer_issued_cid_manager.borrow().is_connection_id_active(&cid) {
            cid = ConnectionID::default();
        }
        if cid.is_empty() {
            let next = self.peer_issued_cid_manager.borrow_mut().consume_one_unused_connection_id();
            if let Some(next) = next {
                *self.peer_reset_token.borrow_mut() = next.stateless_reset_token.to_vec();
                self.creator.set_server_connection_id(next.connection_id);
            }
        }
        if let Some(migration) = self.visitor().migration() {
            migration.replace_retired_connection_id(&mut self.peer_issued_cid_manager.borrow_mut());
        }
        let retired =
            self.peer_issued_cid_manager.borrow_mut().consume_to_be_retired_connection_id_sequence_numbers();
        for sequence_number in retired {
            self.stats.num_retire_connection_id_sent.add(1);
            self.visitor().send_retire_connection_id(sequence_number);
        }
    }

    pub(super) fn retire_peer_issued_connection_ids_no_longer_on_path(&self) {
        if self.peer_issued_cid_manager.borrow().limit == 0 {
            return;
        }
        let mut alternative = ConnectionID::default();
        if let Some(migration) = self.visitor().migration() {
            alternative = migration.alternative.borrow().connection_id.clone();
        }
        let on_path = [self.creator.server_id.borrow().clone(), alternative];
        self.peer_issued_cid_manager.borrow_mut().maybe_retire_unused_connection_ids(&on_path);
    }

    pub(super) fn create_connection_id_manager(&self) {
        let server_id = self.creator.server_id.borrow().clone();
        if !server_id.is_empty() {
            self.initialize_peer_issued_cid_manager(server_id);
        }
    }

    pub(super) fn initialize_peer_issued_cid_manager(&self, server_id: ConnectionID) {
        let session = self.visitor.borrow().clone();
        self.peer_issued_cid_manager.borrow_mut().initialize(
            server_id,
            MIN_NUM_OF_ACTIVE_CONNECTION_IDS,
            &self.alarm_factory.borrow(),
            Rc::new(move || {
                if let Some(session) = session.upgrade() {
                    session.on_retire_connection_id_alarm();
                }
            }),
        );
    }
}

impl NetworkChangeVisitor for QuicConnection {
    fn on_path_mtu_increased(&self, packet_size: u16) {
        if packet_size as usize > self.max_packet_length() {
            self.previous_validated_mtu.set(self.max_packet_length() as u16);
            self.set_max_packet_length(packet_size as u64);
            // The proxy enables neither MTUH nor MTUL. OnMaxPacketLengthUpdated
            // returns immediately on a disabled MTU discoverer.
        }
    }
}
