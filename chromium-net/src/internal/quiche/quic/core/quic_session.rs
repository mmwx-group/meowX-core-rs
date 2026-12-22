// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write;
use std::net::SocketAddr;
use std::ops::Deref;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{OneShotTimer, TimeDelta, TimeTicks};
use crate::internal::net::quic::SessionKey;

/// Session is a QUICHE client session bound to one connected datagram
/// transport. The host supplies any replacement path and resolves its peer.
/// Protocol state, TLS callbacks and network I/O all run on the client's
/// network sequence, so there is no lock.
///
/// Deref reaches the connection, which Go embeds.
pub struct Session {
    pub(super) weak_self: Weak<Session>,
    pub(super) connection: Rc<QuicConnection>,
    pub(super) num_draining_streams: Cell<i64>,
    pub(super) write_blocked_streams: RefCell<WriteBlockedList>,
    pub(super) stream_map: RefCell<BTreeMap<u32, Rc<Stream>>>,
    pub(super) closed_streams: RefCell<Vec<Rc<Stream>>>,
    pub(super) num_zombie_streams: Cell<i64>,
    pub(super) num_static_streams: Cell<i64>,
    pub(super) streams_with_pending_retransmission: RefCell<QuicheLinkedHashMap<u32, bool>>,
    pub(super) flow_controller: FlowController,
    pub(super) control_frame_manager: ControlFrameManager,
    pub(super) is_configured: Cell<bool>,
    pub(super) was_zero_rtt_rejected: Cell<bool>,
    pub(super) liveness_testing: Cell<bool>,
    pub(super) num_outgoing_draining_streams: Cell<i64>,
    pub(super) locally_closed_streams_highest_offset: RefCell<HashMap<u32, u64>>,
    pub(super) pending_stream_map: RefCell<QuicheLinkedHashMap<u32, PendingStream>>,
    pub(super) ietf_stream_id_manager: RefCell<Rc<UberQuicStreamIDManager>>,

    pub(super) saved_config: RefCell<SavedConfig>,

    // QuicSpdySession and QuicChromiumClientSession.
    pub(super) application: RefCell<Option<Rc<dyn ClientApplication>>>,
    pub(super) require_confirmation: bool,
    pub(super) crypto_stream: Rc<QuicCryptoClientStream>,
    pub(super) pool: Option<Rc<QuicSessionPool>>,
    pub(super) session_key: SessionKey,
    pub(super) reader: RefCell<Option<Rc<ChromiumPacketReader>>>,
    pub(super) migration: RefCell<Option<Rc<ClientMigration>>>,
    pub(super) stream_requests: RefCell<VecDeque<Rc<dyn StreamRequest>>>,
    pub(super) num_total_streams: Cell<i64>,
    pub(super) going_away: Cell<bool>,
    pub(super) handles_closed: Cell<bool>,
    pub(super) attempted_zero_rtt: Cell<bool>,
    pub(super) received_connection_options: RefCell<Vec<u32>>,
    pub(super) connection_migration_disabled: Cell<bool>,
    pub(super) pool_active: Cell<bool>,

    // Host datagram transport and completion notifications.
    pub(super) local: Cell<Option<SocketAddr>>,
    pub(super) remote: Option<SocketAddr>,
    /// s.cancel != nil: CryptoConnect has started the packet loop.
    pub(super) io_running: Cell<bool>,
    pub(super) close_watchdog: OneShotTimer,
    pub(super) done: SessionDone,
    pub(super) on_closed: RefCell<Option<Rc<dyn Fn()>>>,
    pub(super) events: RefCell<Option<Rc<SessionIO>>>,
}

impl Deref for Session {
    type Target = QuicConnection;
    fn deref(&self) -> &QuicConnection {
        &self.connection
    }
}

pub(super) const EXPECTED_UNIDIRECTIONAL_STATIC_STREAMS: u32 = 3;

fn close_error(code: QuicErrorCode, details: impl Into<Vec<u8>>, frame_type: u64) -> QuicError {
    new_connection_close_frame(code, 0, details, frame_type).into()
}

/// What the QuicChromiumClientSession constructor receives besides the
/// connection and its configuration.
pub(super) struct ClientSessionParams {
    pub(super) pool: Option<Rc<QuicSessionPool>>,
    pub(super) key: SessionKey,
    pub(super) socket: Option<Rc<DatagramSocket>>,
    pub(super) require_confirmation: bool,
}

impl Session {
    /// constructSession in Go, with the member initializers of
    /// constructClientSession. QuicSpdySession calls the QuicSession constructor
    /// overload that takes datagram_observer. The shorter overload delegates to it.
    pub(super) fn construct_session(
        connection: Rc<QuicConnection>,
        mut config: QuicConfig,
        num_expected_unidirectional_static_streams: u32,
        params: ClientSessionParams,
    ) -> Rc<Session> {
        Rc::new_cyclic(|weak_self: &Weak<Session>| {
            let flow_controller = FlowController::new(
                weak_self.clone(),
                INVALID_STREAM_ID,
                true,
                0,
                config.initial_session_flow_control_window_bytes.send_value,
                SESSION_RECEIVE_WINDOW_LIMIT,
                true,
            );
            let max_unidirectional_streams =
                config.max_unidirectional_streams.send_value + num_expected_unidirectional_static_streams;
            let ietf_stream_id_manager = UberQuicStreamIDManager::new(
                weak_self.clone(),
                0,
                num_expected_unidirectional_static_streams,
                config.max_bidirectional_streams.send_value,
                max_unidirectional_streams,
            );
            config.max_unidirectional_streams.set_send_value(max_unidirectional_streams);
            Session {
                weak_self: weak_self.clone(),
                connection,
                num_draining_streams: Cell::default(),
                write_blocked_streams: RefCell::default(),
                stream_map: RefCell::default(),
                closed_streams: RefCell::default(),
                num_zombie_streams: Cell::default(),
                num_static_streams: Cell::default(),
                streams_with_pending_retransmission: RefCell::default(),
                flow_controller,
                control_frame_manager: ControlFrameManager::new(weak_self.clone()),
                is_configured: Cell::default(),
                was_zero_rtt_rejected: Cell::default(),
                liveness_testing: Cell::default(),
                num_outgoing_draining_streams: Cell::default(),
                locally_closed_streams_highest_offset: RefCell::default(),
                pending_stream_map: RefCell::default(),
                ietf_stream_id_manager: RefCell::new(Rc::new(ietf_stream_id_manager)),
                saved_config: RefCell::new(SavedConfig::new(config)),
                application: RefCell::default(),
                require_confirmation: params.require_confirmation,
                crypto_stream: QuicCryptoClientStream::new(weak_self.clone()),
                pool: params.pool,
                session_key: params.key,
                local: Cell::new(params.socket.as_ref().and_then(|socket| socket.local_addr)),
                remote: params.socket.as_ref().and_then(|socket| socket.remote_addr),
                reader: RefCell::new(params.socket.map(ChromiumPacketReader::new)),
                migration: RefCell::default(),
                stream_requests: RefCell::default(),
                num_total_streams: Cell::default(),
                going_away: Cell::default(),
                handles_closed: Cell::default(),
                attempted_zero_rtt: Cell::default(),
                received_connection_options: RefCell::default(),
                connection_migration_disabled: Cell::default(),
                pool_active: Cell::default(),
                io_running: Cell::default(),
                close_watchdog: OneShotTimer::new(),
                done: SessionDone::default(),
                on_closed: RefCell::default(),
                events: RefCell::default(),
            }
        })
    }

    pub(super) fn strong(&self) -> Rc<Session> {
        self.weak_self.upgrade().expect("a session method runs on a live session")
    }

    pub(super) fn application(&self) -> Option<Rc<dyn ClientApplication>> {
        self.application.borrow().clone()
    }

    pub(super) fn reader(&self) -> Option<Rc<ChromiumPacketReader>> {
        self.reader.borrow().clone()
    }

    pub(super) fn migration(&self) -> Option<Rc<ClientMigration>> {
        self.migration.borrow().clone()
    }

    pub(super) fn ietf_stream_id_manager(&self) -> Rc<UberQuicStreamIDManager> {
        self.ietf_stream_id_manager.borrow().clone()
    }

    /// s.streamMap[id]
    pub(super) fn stream(&self, id: u32) -> Option<Rc<Stream>> {
        self.stream_map.borrow().get(&id).cloned()
    }

    fn streams(&self) -> Vec<Rc<Stream>> {
        self.stream_map.borrow().values().cloned().collect()
    }

    /// Initialize binds the connection and HTTP/3 callbacks once the pool has
    /// registered the session. No reads or TLS callbacks have run at this point.
    pub fn initialize(&self, application: Option<Rc<dyn ClientApplication>>) -> Result<(), QuicError> {
        *self.application.borrow_mut() = application;
        self.bind_connection();
        // The quic_preallocate_unacked_packets flag defaults to zero.
        self.sent.unacked.packets.borrow_mut().reserve(DEFAULT_UNACKED_PACKETS_INITIAL_CAPACITY);
        self.set_from_config(&self.config())?;
        self.create_connection_id_manager();
        Ok(())
    }

    /// The callbacks of the connection that lead to this session.
    pub(super) fn bind_connection(&self) {
        let weak = self.weak_self.clone();
        *self.connection.visitor.borrow_mut() = weak.clone();
        let on_alarm = weak.clone();
        let alarms = AlarmMultiplexer::new(
            &self.alarm_factory.borrow(),
            Rc::new(move || {
                if let Some(s) = on_alarm.upgrade() {
                    s.on_alarm();
                }
            }),
        );
        *self.alarms.borrow_mut() = Rc::new(alarms);
        self.sent.unacked.set_session_notifier(weak.clone());
        *self.framer.data_producer.borrow_mut() = Some(weak);
    }

    /// onConnectionClosed follows QuicSession::OnConnectionClosed after the
    /// final packet has been serialized. A caller may keep any Stream handle
    /// alive after Done, so release the transport queues here.
    pub(super) fn on_connection_closed(&self) {
        self.perform_action_on_non_static_streams(|st| {
            st.on_connection_closed();
            true
        });
        // No further alarm will run after the connection closes.
        self.clean_up_closed_streams();
        for st in self.streams() {
            st.destroy();
        }
        let pending = self.pending_stream_map.take();
        let mut it = pending.begin();
        while let Some(at) = it {
            pending.value(at).release_transport_state();
            it = pending.next(at);
        }
        let released = (self.application.take(), self.stream_map.take(), pending);
        drop(released);
        self.locally_closed_streams_highest_offset.take();
        self.num_draining_streams.set(0);
        self.num_outgoing_draining_streams.set(0);
        self.num_zombie_streams.set(0);
        self.num_static_streams.set(0);
        self.streams_with_pending_retransmission.take();
        let no_delegate = Weak::<Session>::new();
        *self.ietf_stream_id_manager.borrow_mut() =
            Rc::new(UberQuicStreamIDManager::new(no_delegate, 0, 0, 0, 0));
        self.write_blocked_streams.take();
        self.control_frame_manager.release();
        self.crypto_stream.release();
        self.crypto_stream.close();
    }

    pub(super) fn perform_action_on_non_static_streams(&self, mut action: impl FnMut(&Rc<Stream>) -> bool) {
        // The callback can move streams out of the active map.
        for st in self.streams().iter().filter(|st| !st.is_static.get()) {
            if !action(st) {
                return;
            }
        }
    }

    pub(super) fn get_next_outgoing_bidirectional_stream_id(&self) -> u32 {
        self.ietf_stream_id_manager().get_next_outgoing_bidirectional_stream_id()
    }

    pub(super) fn get_next_outgoing_unidirectional_stream_id(&self) -> u32 {
        self.ietf_stream_id_manager().get_next_outgoing_unidirectional_stream_id()
    }

    pub(super) fn can_open_next_outgoing_bidirectional_stream(&self) -> bool {
        if self.has_error() {
            return false;
        }
        if self.liveness_testing.get() {
            return false;
        }
        let ietf_stream_id_manager = self.ietf_stream_id_manager();
        if !ietf_stream_id_manager.can_open_next_outgoing_bidirectional_stream() {
            if self.is_configured.get() {
                self.control_frame_manager.write_or_buffer_streams_blocked(
                    ietf_stream_id_manager.max_outgoing_bidirectional_streams(),
                    false,
                );
                self.signal();
            }
            return false;
        }
        if self.maybe_test_liveness(TimeTicks::now()) {
            self.liveness_testing.set(true);
            return false;
        }
        !self.has_error()
    }

    fn pending_stream_on_stream_frame(
        &self,
        frame: &QuicFrame<'_>,
        now: TimeTicks,
    ) -> Result<Option<PendingStream>, QuicError> {
        let stream_id = frame.id;
        let Some(pending) = self.get_or_create_pending_stream(stream_id, frame.typ)? else {
            if frame.fin {
                let final_byte_offset = frame.offset + frame.data.len() as u64;
                self.on_final_byte_offset_received(stream_id, final_byte_offset, now)?;
            }
            return Ok(None);
        };
        pending.on_pending_stream_frame(frame)?;
        Ok(Some(pending))
    }

    pub(super) fn maybe_process_pending_stream(&self, pending: &PendingStream) -> Result<(), QuicError> {
        let stream_id = pending.id;
        let stream = self.process_read_unidirectional_pending_stream(pending)?;
        if let Some(stream) = stream {
            if !stream.pending_duration.get().is_zero() {
                self.stats.num_total_pending_streams.add(1);
            }
            self.pending_stream_map.borrow_mut().erase(&stream_id);
            return stream.on_stream_created_from_pending_stream();
        }
        if pending.sequencer.borrow().is_closed() {
            self.close_pending_stream(stream_id);
        }
        Ok(())
    }

    pub(super) fn on_stream_frame(&self, frame: &QuicFrame<'_>, now: TimeTicks) -> Result<(), QuicError> {
        let stream_id = frame.id;
        if stream_id == INVALID_STREAM_ID {
            return Err(close_error(Q_INVALID_STREAM_ID, "Received data for an invalid stream", frame.typ));
        }
        if self.should_process_frame_by_pending_stream(F_STREAM, stream_id) {
            if let Some(pending) = self.pending_stream_on_stream_frame(frame, now)? {
                if self.crypto_stream.encryption_established.get() {
                    return self.maybe_process_pending_stream(&pending);
                }
            }
            return Ok(());
        }
        match self.get_or_create_stream(stream_id, frame.typ)? {
            Some(stream) => stream.on_stream_frame(frame),
            None if frame.fin => {
                self.on_final_byte_offset_received(stream_id, frame.offset + frame.data.len() as u64, now)
            }
            None => Ok(()),
        }
    }

    pub(super) fn on_crypto_frame(&self, frame: &QuicFrame<'_>) -> Result<(), QuicError> {
        self.crypto_stream.on_crypto_frame(frame)
    }

    pub(super) fn on_packet_decrypted(&self, _: EncryptionLevel) {
        // QuicCryptoClientStream::OnPacketDecrypted is a no-op.
        if self.liveness_testing.get() {
            self.liveness_testing.set(false);
            self.probe_pending.set(false);
            self.on_can_create_new_outgoing_stream(false);
        }
    }

    pub(super) fn on_one_rtt_packet_acknowledged(&self, now: TimeTicks) {
        self.crypto_stream.on_handshake_confirmed(now);
    }

    pub(super) fn on_stop_sending_frame(&self, frame: &QuicFrame<'_>) -> Result<(), QuicError> {
        let stream_id = frame.id;
        if stream_id == INVALID_STREAM_ID {
            let details = "Received STOP_SENDING for an invalid stream";
            return Err(close_error(Q_INVALID_STREAM_ID, details, frame.typ));
        }
        if get_stream_type(stream_id, self.is_incoming_stream(stream_id)) == StreamType::ReadUnidirectional {
            let details = "Received STOP_SENDING for a read-only stream";
            return Err(close_error(Q_INVALID_STREAM_ID, details, frame.typ));
        }
        // quic_deliver_stop_sending_to_zombie_streams is enabled.
        if let Some(stream) = self.stream(stream_id) {
            return stream.on_stop_sending(frame.reset_stream_error());
        }
        match self.get_or_create_stream(stream_id, frame.typ)? {
            Some(stream) => stream.on_stop_sending(frame.reset_stream_error()),
            None => Ok(()),
        }
    }

    fn pending_stream_on_rst_stream(&self, frame: &QuicFrame<'_>, now: TimeTicks) -> Result<(), QuicError> {
        let stream_id = frame.id;
        let Some(pending) = self.get_or_create_pending_stream(stream_id, frame.typ)? else {
            return self.handle_rst_on_valid_nonexistent_stream(frame, now);
        };
        pending.on_rst_stream_frame(frame)?;
        self.close_pending_stream(stream_id);
        Ok(())
    }

    pub(super) fn on_rst_stream(&self, frame: &QuicFrame<'_>, now: TimeTicks) -> Result<(), QuicError> {
        let stream_id = frame.id;
        if stream_id == INVALID_STREAM_ID {
            return Err(close_error(Q_INVALID_STREAM_ID, "Received data for an invalid stream", frame.typ));
        }
        if get_stream_type(stream_id, self.is_incoming_stream(stream_id)) == StreamType::WriteUnidirectional {
            let details = "Received RESET_STREAM for a write-only stream";
            return Err(close_error(Q_INVALID_STREAM_ID, details, frame.typ));
        }
        if self.should_process_frame_by_pending_stream(F_RST_STREAM, stream_id) {
            return self.pending_stream_on_rst_stream(frame, now);
        }
        match self.get_or_create_stream(stream_id, frame.typ)? {
            Some(stream) => stream.on_stream_reset(frame),
            None => self.handle_rst_on_valid_nonexistent_stream(frame, now),
        }
    }

    /// OneRTTKeysAvailable reports the TLS state even when the handshake
    /// callback opens a stream before returning to the session.
    pub fn one_rtt_keys_available(&self) -> bool {
        self.crypto_stream.one_rtt_keys_available()
    }

    pub(super) fn get_handshake_state(&self) -> HandshakeState {
        self.crypto_stream.state.get()
    }

    pub(super) fn on_handshake_done_received(&self, now: TimeTicks) -> Result<(), QuicError> {
        self.crypto_stream.on_handshake_done_received(now)
    }

    pub(super) fn send_retire_connection_id(&self, sequence_number: u64) {
        if self.has_error() {
            return;
        }
        self.control_frame_manager.write_or_buffer_retire_connection_id(sequence_number);
    }

    pub(super) fn on_new_token_received(&self, token: &[u8]) {
        self.crypto_stream.on_new_token_received(token);
    }

    pub(super) fn on_window_update_frame(&self, frame: &QuicFrame<'_>) -> Result<(), QuicError> {
        let stream_id = frame.id;
        if stream_id == INVALID_STREAM_ID {
            self.flow_controller.update_send_window_offset(frame.offset);
            return Ok(());
        }
        if get_stream_type(stream_id, self.is_incoming_stream(stream_id)) == StreamType::ReadUnidirectional {
            return Err(close_error(
                Q_WINDOW_UPDATE_RECEIVED_ON_READ_UNIDIRECTIONAL_STREAM,
                "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream.",
                frame.typ,
            ));
        }
        match self.get_or_create_stream(stream_id, frame.typ)? {
            Some(stream) => stream.on_window_update_frame(frame),
            None => Ok(()),
        }
    }

    pub(super) fn on_max_streams_frame(&self, frame: &QuicFrame<'_>) {
        let unidirectional = frame.typ == F_MAX_STREAMS_UNIDIRECTIONAL;
        let ietf_stream_id_manager = self.ietf_stream_id_manager();
        let allow_new_streams = if unidirectional {
            ietf_stream_id_manager.maybe_allow_new_outgoing_unidirectional_streams(frame.stream_count)
        } else {
            ietf_stream_id_manager.maybe_allow_new_outgoing_bidirectional_streams(frame.stream_count)
        };
        if allow_new_streams {
            self.on_can_create_new_outgoing_stream(unidirectional);
        }
    }

    pub(super) fn on_streams_blocked_frame(&self, frame: &QuicFrame<'_>) -> Result<(), QuicError> {
        self.ietf_stream_id_manager()
            .on_streams_blocked_frame(frame)
            .map_err(|details| close_error(Q_STREAMS_BLOCKED_ERROR, details, frame.typ))
    }

    pub(super) fn on_can_write(&self, flusher: &ScopedPacketFlusher) {
        if self.framer.is_processing_packet.get() {
            return;
        }
        if !self.retransmit_lost_data(flusher) {
            return;
        }
        let num_writes = if self.flow_controller.is_blocked() {
            self.write_blocked_streams.borrow().num_blocked_special_streams()
        } else {
            self.write_blocked_streams.borrow().num_blocked_streams()
        };
        let has_stream_writes = num_writes != 0 || self.has_stream_writes();
        let crypto_stream = &self.crypto_stream;
        if !has_stream_writes
            && !self.control_frame_manager.willing_to_write()
            && !crypto_stream.has_buffered_crypto_frames()
        {
            return;
        }
        if crypto_stream.has_buffered_crypto_frames() {
            crypto_stream.write_buffered_crypto_frames(flusher);
        }
        if self.has_error() || crypto_stream.has_buffered_crypto_frames() {
            return;
        }
        if self.control_frame_manager.willing_to_write() {
            let Some(p) = flusher.application_packet(TransmissionType::NotRetransmission) else {
                return;
            };
            let bundled = self.flusher.before_control.get() != 0 && self.flusher.depth.get() == 0;
            if bundled && !self.flusher.flush_direct_writes(p) {
                return;
            }
            if !self.control_frame_manager.on_can_write(p) || bundled {
                return;
            }
        }
        if self.get_handshake_state() != HandshakeState::HandshakeConfirmed && self.in_probe_time_out.get() {
            return;
        }
        if !has_stream_writes {
            return;
        }
        let Some(p) = flusher.application_packet(TransmissionType::NotRetransmission) else {
            return;
        };
        if !self.resume_stream_writes(p) {
            return;
        }
        for _ in 0..num_writes {
            if !self.has_write_blocked_streams() {
                self.fail(close_error(Q_INTERNAL_ERROR, "WriteBlockedStream is missing", 0), true);
                return;
            }
            if !self.can_write_stream_data(flusher.now) {
                return;
            }
            let stream_id = self.write_blocked_streams.borrow_mut().pop_front();
            let stream = match self.get_or_create_stream(stream_id, 0) {
                Ok(stream) => stream,
                Err(err) => {
                    self.fail(err, false);
                    return;
                }
            };
            if let Some(stream) = stream.filter(|stream| !stream.flow_controller.is_blocked()) {
                let end = stream.send_buffer.borrow().stream_offset;
                let fin = stream.fin_buffered.get();
                *self.flusher.active.borrow_mut() = Some(StreamWrite::new(stream, end, fin));
                if !self.resume_blocked_stream(p) {
                    return;
                }
            }
        }
    }

    pub(super) fn willing_and_able_to_write(&self) -> bool {
        if self.has_pending_handshake() {
            return true;
        }
        if !self.crypto_stream.encryption_established.get() {
            return false;
        }
        if self.control_frame_manager.willing_to_write()
            || !self.streams_with_pending_retransmission.borrow().empty()
        {
            return true;
        }
        if self.flow_controller.is_blocked() {
            return false;
        }
        self.has_stream_writes()
    }

    fn has_write_blocked_streams(&self) -> bool {
        let blocked = self.write_blocked_streams.borrow();
        blocked.has_write_blocked_special_stream() || blocked.has_write_blocked_data_streams()
    }

    pub(super) fn has_stream_writes(&self) -> bool {
        // In an open caller scope the synchronous writes have not returned.
        let f = &self.flusher;
        if f.depth.get() != 0 {
            return false;
        }
        if !f.direct.borrow().is_empty() || f.active.borrow().is_some() {
            return true;
        }
        if self.flow_controller.is_blocked() {
            return false;
        }
        self.has_write_blocked_streams()
    }

    pub(super) fn has_pending_handshake(&self) -> bool {
        self.crypto_stream.has_pending_crypto_retransmission() || self.crypto_stream.has_buffered_crypto_frames()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn writev_data(
        &self,
        p: &CurrentPacket,
        stream: &Stream,
        write_length: u64,
        offset: u64,
        fin: bool,
        typ: TransmissionType,
        fast: &Cell<bool>,
    ) -> (u64, bool) {
        if !self.crypto_stream.encryption_established.get() {
            return (0, false);
        }
        p.borrow_mut().set_transmission_type(typ);
        let (bytes_consumed, fin_consumed) =
            self.send_stream_data(p, stream.id, write_length, offset, fin, fast);
        if typ == TransmissionType::NotRetransmission {
            self.write_blocked_streams.borrow_mut().update_bytes_for_stream(stream.id, bytes_consumed as usize);
        }
        (bytes_consumed, fin_consumed)
    }

    /// sendCryptoData in Go. The connection has a method of the same name.
    pub(super) fn send_session_crypto_data(
        &self,
        flusher: Option<&ScopedPacketFlusher>,
        level: EncryptionLevel,
        write_length: u64,
        offset: u64,
        typ: TransmissionType,
    ) -> (u64, u64) {
        if !encryption_level_is_valid(level) || !self.framer.has_encrypter(level) {
            let details = format!("Try to send crypto data with missing keys of encryption level: {level}");
            self.fail(close_error(Q_MISSING_WRITE_KEYS, details, self.framer.current_frame_type.get()), false);
            return (0, 0);
        }
        let Some(flusher) = flusher else {
            return (0, 0);
        };
        let scope = self.scoped_encryption_level_context(level);
        let mut result = (0, 0);
        if let Some(p) = flusher.packet_at_level(level) {
            p.borrow_mut().set_transmission_type(typ);
            result = self.send_crypto_data(flusher, level, write_length, offset);
        }
        scope.restore();
        result
    }

    pub(super) fn on_control_frame_manager_error(&self, code: QuicErrorCode, details: String) {
        self.fail(close_error(code, details, self.framer.current_frame_type.get()), false);
    }

    pub(super) fn write_control_frame(
        &self,
        p: Option<&CurrentPacket>,
        frame: &QuicFrame<'static>,
        typ: TransmissionType,
    ) -> bool {
        if self.has_error() || !self.crypto_stream.encryption_established.get() {
            return false;
        }
        let p = match p {
            Some(p) => p,
            None => {
                // Without a live packet, preserve the order of nested QPACK writes
                // for OnCanWrite. A live builder visits the decoder itself in
                // ConsumeRetransmittableControlFrame.
                let flusher_attached = self.creator.flusher_attached.get();
                let in_scope = flusher_attached || self.flusher.depth.get() != 0;
                let live_packet = flusher_attached && !self.creator.packet.is_empty();
                if in_scope
                    && !live_packet
                    && typ == TransmissionType::NotRetransmission
                    && self.application().is_some()
                {
                    self.bundle_control_frame();
                    if self.has_error() {
                        return false;
                    }
                }
                // Bundling may have started a packet. Otherwise OnCanWrite
                // will retry when the writer is ready.
                if !flusher_attached || self.creator.packet.is_empty() {
                    self.signal();
                    return false;
                }
                &self.creator.packet
            }
        };
        if p.borrow().encryption_level != self.framer.get_encryption_level_to_send_application_data() {
            return false;
        }
        p.borrow_mut().set_transmission_type(typ);
        self.send_control_frame(p, frame)
    }

    pub(super) fn maybe_send_rst_stream_frame(&self, id: u32, code: ResetStreamError, bytes_written: u64) {
        if self.has_error() {
            return;
        }
        if get_stream_type(id, self.is_incoming_stream(id)) != StreamType::ReadUnidirectional {
            self.control_frame_manager.write_or_buffer_rst_stream(id, code, bytes_written);
        }
        self.connection.on_stream_reset(id, code.internal);
    }

    pub(super) fn maybe_send_stop_sending_frame(&self, id: u32, code: ResetStreamError) {
        if self.has_error() {
            return;
        }
        if get_stream_type(id, self.is_incoming_stream(id)) != StreamType::WriteUnidirectional {
            self.control_frame_manager.write_or_buffer_stop_sending(code, id);
        }
    }

    pub(super) fn send_blocked(&self, id: u32, byte_offset: u64) {
        self.control_frame_manager.write_or_buffer_blocked(id, byte_offset);
    }

    pub(super) fn send_window_update(&self, id: u32, byte_offset: u64) {
        self.control_frame_manager.write_or_buffer_window_update(id, byte_offset);
    }

    pub(super) fn register_stream_priority(&self, id: u32, is_static: bool, priority: HttpStreamPriority) {
        self.write_blocked_streams.borrow_mut().register_stream(id, is_static, priority);
    }

    pub(super) fn unregister_stream_priority(&self, id: u32) {
        self.write_blocked_streams.borrow_mut().unregister_stream(id);
    }

    pub(super) fn update_stream_priority(&self, id: u32, priority: HttpStreamPriority) {
        self.write_blocked_streams.borrow_mut().update_stream_priority(id, priority);
    }

    pub(super) fn activate_stream(&self, st: &Rc<Stream>) {
        self.stream_map.borrow_mut().insert(st.id, st.clone());
        if st.is_static.get() {
            self.num_static_streams.add(1);
        }
    }

    pub(super) fn get_num_active_streams(&self) -> i64 {
        self.stream_map.borrow().len() as i64
            - self.num_draining_streams.get()
            - self.num_static_streams.get()
            - self.num_zombie_streams.get()
    }

    pub(super) fn mark_connection_level_write_blocked(&self, id: u32) -> bool {
        let stream = self.get_or_create_stream(id, 0).unwrap_or_else(|err| {
            self.fail(err, false);
            None
        });
        self.write_blocked_streams.borrow_mut().add_stream(id);
        stream.is_some()
    }

    /// The current stream is held across packets while ConsumeData continues.
    /// Outside OnCanWrite QUICHE resets currently_writing_stream_id_ to zero.
    pub(super) fn should_yield(&self, st: &Stream) -> bool {
        let currently_writing_stream_id =
            self.flusher.active.borrow().as_ref().map_or(0, |active| active.stream.id);
        if st.id == currently_writing_stream_id {
            return false;
        }
        self.write_blocked_streams.borrow().should_yield(st.id)
    }

    pub(super) fn can_open_next_outgoing_unidirectional_stream(&self) -> bool {
        let ietf_stream_id_manager = self.ietf_stream_id_manager();
        if ietf_stream_id_manager.can_open_next_outgoing_unidirectional_stream() {
            return true;
        }
        if self.is_configured.get() {
            self.control_frame_manager
                .write_or_buffer_streams_blocked(ietf_stream_id_manager.max_outgoing_unidirectional_streams(), true);
        }
        false
    }

    pub(super) fn get_or_create_stream(
        &self,
        stream_id: u32,
        frame_type: u64,
    ) -> Result<Option<Rc<Stream>>, QuicError> {
        if let Some(stream) = self.stream(stream_id) {
            return Ok((!stream.is_zombie()).then_some(stream));
        }
        if self.is_closed_stream(stream_id) {
            return Ok(None);
        }
        if !self.is_incoming_stream(stream_id) {
            return Err(self.handle_frame_on_nonexistent_outgoing_stream(frame_type));
        }
        self.maybe_increase_largest_peer_stream_id(stream_id, frame_type)?;
        self.create_incoming_stream(stream_id)
    }

    pub(super) fn maybe_increase_largest_peer_stream_id(
        &self,
        stream_id: u32,
        frame_type: u64,
    ) -> Result<(), QuicError> {
        self.ietf_stream_id_manager()
            .maybe_increase_largest_peer_stream_id(stream_id)
            .map_err(|details| close_error(Q_INVALID_STREAM_ID, details, frame_type))
    }

    pub(super) fn get_or_create_pending_stream(
        &self,
        stream_id: u32,
        frame_type: u64,
    ) -> Result<Option<PendingStream>, QuicError> {
        {
            let pending_stream_map = self.pending_stream_map.borrow();
            if let Some(it) = pending_stream_map.find(&stream_id) {
                return Ok(Some(pending_stream_map.value(it).clone()));
            }
        }
        if self.is_closed_stream(stream_id) {
            return Ok(None);
        }
        self.maybe_increase_largest_peer_stream_id(stream_id, frame_type)?;
        let pending = PendingStream::new(stream_id, self);
        self.pending_stream_map.borrow_mut().insert(stream_id, pending.clone());
        Ok(Some(pending))
    }

    pub(super) fn is_closed_stream(&self, id: u32) -> bool {
        if self.is_open_stream(id) {
            return false;
        }
        !self.ietf_stream_id_manager().is_available_stream(id)
    }

    pub(super) fn is_open_stream(&self, id: u32) -> bool {
        if let Some(stream) = self.stream(id) {
            return !stream.is_zombie();
        }
        self.pending_stream_map.borrow().contains(&id)
    }

    pub(super) fn prepare_stream_for_destruction(&self, stream: &Rc<Stream>) {
        self.closed_streams.borrow_mut().push(stream.clone());
        self.stream_map.borrow_mut().remove(&stream.id);
    }

    pub(super) fn clean_up_closed_streams(&self) {
        let closed_streams = self.closed_streams.take();
        for st in &closed_streams {
            st.destroy();
        }
    }

    pub(super) fn on_stream_closed(&self, stream_id: u32) {
        let Some(stream) = self.stream(stream_id) else {
            return;
        };
        if stream.is_waiting_for_acks() {
            self.num_zombie_streams.add(1);
        } else {
            self.prepare_stream_for_destruction(&stream);
            self.remove_from_pending_retransmission(&stream);
            if self.closed_streams.borrow().len() == 1 {
                self.signal();
            }
        }
        if !stream.has_received_final_offset() {
            let highest = stream.flow_controller.highest_received_byte_offset.get();
            self.locally_closed_streams_highest_offset.borrow_mut().insert(stream_id, highest);
            return;
        }
        if stream.was_draining.get() {
            self.num_draining_streams.sub(1);
            if !self.is_incoming_stream(stream_id) {
                self.num_outgoing_draining_streams.sub(1);
            }
            return;
        }
        if self.has_error() {
            return;
        }
        if self.is_incoming_stream(stream_id) {
            self.ietf_stream_id_manager().on_stream_closed(stream_id);
        }
    }

    pub(super) fn maybe_close_zombie_stream(&self, id: u32) {
        let Some(stream) = self.stream(id) else {
            return;
        };
        self.num_zombie_streams.sub(1);
        self.prepare_stream_for_destruction(&stream);
        if self.closed_streams.borrow().len() == 1 {
            self.signal();
        }
        self.remove_from_pending_retransmission(&stream);
    }

    pub(super) fn stream_draining(&self, stream: &Stream) {
        self.ietf_stream_id_manager().on_stream_closed(stream.id);
        self.num_draining_streams.add(1);
        if !self.is_incoming_stream(stream.id) {
            self.num_outgoing_draining_streams.add(1);
        }
        stream.was_draining.set(true);
    }

    pub(super) fn close_pending_stream(&self, stream_id: u32) {
        self.pending_stream_map.borrow_mut().erase(&stream_id);
        if !self.has_error() {
            self.ietf_stream_id_manager().on_stream_closed(stream_id);
        }
    }

    pub(super) fn should_process_frame_by_pending_stream(&self, typ: u64, id: u32) -> bool {
        self.stream(id).is_none() && self.uses_pending_stream_for_frame(typ, id)
    }

    pub(super) fn is_incoming_stream(&self, id: u32) -> bool {
        !is_outgoing_stream_id(id)
    }

    pub(super) fn on_final_byte_offset_received(
        &self,
        id: u32,
        offset: u64,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        let previous = self.locally_closed_streams_highest_offset.borrow().get(&id).copied();
        let Some(previous) = previous else {
            return Ok(());
        };
        if offset < previous {
            return Err(close_error(Q_FLOW_CONTROL_FINAL_SIZE_CHANGED, "Invalid final byte offset", F_STREAM));
        }
        let diff = offset - previous;
        let highest = self.flow_controller.highest_received_byte_offset.get();
        if self.flow_controller.update_highest_received_offset(highest.wrapping_add(diff))
            && self.flow_controller.flow_control_violation()
        {
            return Err(close_error(
                Q_FLOW_CONTROL_RECEIVED_TOO_MUCH_DATA,
                "Connection level flow control violation",
                F_STREAM,
            ));
        }
        self.locally_closed_streams_highest_offset.borrow_mut().remove(&id);
        self.flow_controller.add_bytes_consumed(diff, now);
        if self.is_incoming_stream(id) {
            self.ietf_stream_id_manager().on_stream_closed(id);
        }
        self.check_error()
    }

    fn handle_frame_on_nonexistent_outgoing_stream(&self, frame_type: u64) -> QuicError {
        close_error(Q_HTTP_STREAM_WRONG_DIRECTION, "Data for nonexistent stream", frame_type)
    }

    fn handle_rst_on_valid_nonexistent_stream(
        &self,
        frame: &QuicFrame<'_>,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        if self.is_closed_stream(frame.id) {
            return self.on_final_byte_offset_received(frame.id, frame.offset, now);
        }
        Ok(())
    }

    pub(super) fn on_new_decryption_key_available(
        &self,
        level: EncryptionLevel,
        decrypter: PacketCrypter,
    ) -> Result<(), QuicError> {
        let ack_level = get_encryption_level_to_send_ack_of_space(get_packet_number_space(level));
        if !self.framer.has_encrypter(ack_level) {
            let details = "Missing encrypter for ACK packet number space.";
            return Err(close_error(Q_INTERNAL_ERROR, details, 0));
        }
        self.install_decrypter(level, Rc::new(decrypter));
        Ok(())
    }

    pub(super) fn on_session_new_encryption_key_available(&self, level: EncryptionLevel, encrypter: PacketCrypter) {
        self.set_encrypter(level, Rc::new(encrypter));
        // QuicConnection::SetDefaultEncryptionLevel. The writer uses an
        // explicit level for CRYPTO frames. Preserve the default for application
        // writes when Handshake keys arrive during 0-RTT.
        let reset_encryption_level =
            self.crypto_stream.encryption_established.get() && level == EncryptionLevel::Handshake;
        self.set_default_encryption_level(level);
        if reset_encryption_level {
            self.set_default_encryption_level(EncryptionLevel::EarlyData);
        }
    }

    pub(super) fn on_tls_handshake_complete(&self) {
        // The proxy does not advertise FTOE. SetFromConfig updated the
        // connection timeouts when it processed the transport parameters.
        self.stats.handshake_completion_time.set(TimeTicks::now());
    }

    /// CONNECT never queues DATAGRAM frames for retransmission.
    pub(super) fn on_ack_needs_retransmittable_frame(&self) {
        self.flow_controller.send_window_update();
    }

    fn remove_from_pending_retransmission(&self, stream: &Stream) {
        let mut pending = self.streams_with_pending_retransmission.borrow_mut();
        if pending.begin().is_some_and(|head| pending.key(head) == stream.id) {
            // A suspended fast-path write belongs only to the current head.
            self.flusher.loss_fast.set(false);
        }
        pending.erase(&stream.id);
    }

    fn retransmit_frames_in_scope(
        &self,
        flusher: &ScopedPacketFlusher,
        level: EncryptionLevel,
        frames: &[FrameRecord],
        typ: TransmissionType,
    ) -> bool {
        frames.iter().all(|frame| {
            if frame.typ == F_CRYPTO {
                return self.crypto_stream.retransmit_data(flusher, level, frame, typ);
            }
            if frame.typ != F_STREAM {
                return self.control_frame_manager.retransmit_control_frame(flusher, frame.control_id, typ);
            }
            self.stream(frame.id).map_or(true, |stream| stream.retransmit_stream_data(flusher, frame, typ))
        })
    }

    pub(super) fn can_write_stream_data(&self, now: TimeTicks) -> bool {
        if !self.buffered_packets.borrow().empty() {
            return false;
        }
        if self.has_pending_handshake() {
            return true;
        }
        self.can_write(HAS_RETRANSMITTABLE_DATA, now)
    }

    fn head_pending_retransmission(&self) -> Option<u32> {
        let pending = self.streams_with_pending_retransmission.borrow();
        pending.begin().map(|head| pending.key(head))
    }

    fn retransmit_lost_data(&self, flusher: &ScopedPacketFlusher) -> bool {
        if self.crypto_stream.has_pending_crypto_retransmission() {
            self.crypto_stream.write_pending_crypto_retransmission(flusher);
            if self.crypto_stream.has_pending_crypto_retransmission() {
                return false;
            }
        }
        if !self.control_frame_manager.has_pending_retransmission() && self.head_pending_retransmission().is_none() {
            return true;
        }
        let Some(p) = flusher.application_packet(TransmissionType::LossRetransmission) else {
            return false;
        };

        if self.control_frame_manager.has_pending_retransmission() {
            self.control_frame_manager.on_can_write(p);
            if self.has_error() || self.control_frame_manager.has_pending_retransmission() {
                return false;
            }
        }
        while let Some(id) = self.head_pending_retransmission() {
            if !self.can_write_stream_data(flusher.now) {
                break;
            }
            if let Some(stream) = self.stream(id) {
                if stream.has_pending_retransmission() && !stream.on_can_write(p) {
                    return false;
                }
                if stream.has_pending_retransmission() {
                    break;
                }
                if self.head_pending_retransmission() != Some(id) {
                    // OnCanWrite may have closed this stream and erased the entry.
                    continue;
                }
            }
            self.flusher.loss_fast.set(false);
            self.streams_with_pending_retransmission.borrow_mut().pop_front();
        }
        self.head_pending_retransmission().is_none()
    }

    pub(super) fn neuter_unencrypted_data(&self, now: TimeTicks) {
        self.crypto_stream.neuter_stream_data_of_encryption_level(EncryptionLevel::Initial);
        self.neuter_unencrypted_packets(now);
    }

    /// QuicSession::GetStreamsInfoForLogging. Stream bodies and peer names
    /// never appear in this diagnostic. The close encoder caps it at 256 bytes.
    pub(super) fn get_streams_info_for_logging(&self, now: TimeTicks) -> String {
        let mut sample = String::new();
        for st in self.streams().iter().filter(|st| !st.is_static.get()).take(5) {
            let _ = write!(
                sample,
                "{{{}:{};{},{},{},{};{},{}}}",
                st.id,
                delta_debugging_value(now - st.creation_time.get()),
                st.send_buffer.borrow().stream_bytes_written,
                st.fin_sent.get() as i32,
                st.has_buffered_data() as i32,
                st.fin_buffered.get() as i32,
                st.stream_bytes_read.get(),
                st.fin_received.get() as i32
            );
        }
        format!(
            "num_active_streams: {}, num_pending_streams: {}, num_outgoing_draining_streams: {} {}",
            self.get_num_active_streams(),
            self.pending_stream_map.borrow().size(),
            self.num_outgoing_draining_streams.get(),
            sample
        )
    }
}

impl StreamIDManagerDelegate for Session {
    fn can_send_max_streams(&self) -> bool {
        self.control_frame_manager.num_buffered_max_streams() < 2
    }

    fn send_max_streams(&self, stream_count: u32, unidirectional: bool) {
        if !self.is_configured.get() {
            return;
        }
        self.control_frame_manager.write_or_buffer_max_streams(stream_count, unidirectional);
    }
}

impl SessionNotifier for Session {
    fn on_frame_acked(
        &self,
        level: EncryptionLevel,
        frame: FrameRecord,
        ack_delay_time: TimeDelta,
        receive_timestamp: TimeTicks,
        is_retransmission: bool,
    ) -> bool {
        if frame.typ == F_CRYPTO {
            return self.crypto_stream.on_crypto_frame_acked(level, &frame, ack_delay_time);
        }
        if frame.typ != F_STREAM {
            let acked = self.control_frame_manager.on_control_frame_acked(&frame);
            if acked && (frame.typ == F_MAX_STREAMS_BIDIRECTIONAL || frame.typ == F_MAX_STREAMS_UNIDIRECTIONAL) {
                self.ietf_stream_id_manager().maybe_send_max_streams_frame();
            }
            return acked;
        }
        let Some(stream) = self.stream(frame.id) else {
            return false;
        };
        let mut newly_acked_length = 0;
        let new_stream_data_acked = stream.on_stream_frame_acked(
            frame.offset,
            frame.length,
            frame.fin,
            ack_delay_time,
            receive_timestamp,
            &mut newly_acked_length,
            is_retransmission,
        );
        self.stats.application_data_acked.add(newly_acked_length);
        if !stream.has_pending_retransmission() {
            self.remove_from_pending_retransmission(&stream);
        }
        new_stream_data_acked
    }

    fn on_frame_lost(&self, level: EncryptionLevel, frame: FrameRecord) {
        if frame.typ == F_CRYPTO {
            self.crypto_stream.on_crypto_frame_lost(level, &frame);
            return;
        }
        if frame.typ != F_STREAM {
            self.control_frame_manager.on_control_frame_lost(frame.control_id);
            return;
        }
        let Some(stream) = self.stream(frame.id) else {
            return;
        };
        stream.on_stream_frame_lost(&frame);
        let mut pending = self.streams_with_pending_retransmission.borrow_mut();
        if stream.has_pending_retransmission() && !pending.contains(&frame.id) {
            pending.insert(frame.id, true);
        }
    }

    fn retransmit_frames(
        &self,
        level: EncryptionLevel,
        frames: &[FrameRecord],
        typ: TransmissionType,
        now: TimeTicks,
    ) -> bool {
        let writer = self.writer();
        if writer.is_none() && !self.creator.flusher_attached.get() {
            return false;
        }
        let flusher = self.scoped_packet_flusher(now);
        let ok = self.retransmit_frames_in_scope(&flusher, level, frames, typ);
        if let Err(err) = flusher.submit(writer.as_deref()) {
            self.fail(err, false);
            return false;
        }
        ok
    }

    fn is_frame_outstanding(&self, level: EncryptionLevel, frame: FrameRecord) -> bool {
        if frame.typ == F_CRYPTO {
            return self.crypto_stream.is_frame_outstanding(level, frame.offset, frame.length);
        }
        if frame.typ != F_STREAM {
            return self.control_frame_manager.is_control_frame_outstanding(frame.control_id);
        }
        self.stream(frame.id)
            .is_some_and(|stream| stream.is_stream_frame_outstanding(frame.offset, frame.length, frame.fin))
    }
}

impl StreamFrameDataProducer for Session {
    fn get_flow_control_send_window_size(&self, id: u32) -> u64 {
        self.stream(id).map_or(u64::MAX, |stream| stream.calculate_send_window_size())
    }

    fn write_stream_data(
        &self,
        id: u32,
        offset: u64,
        data_length: u64,
        writer: &mut QuicDataWriter,
    ) -> WriteStreamDataResult {
        match self.stream(id) {
            None => WriteStreamDataResult::StreamMissing,
            Some(stream) if stream.write_stream_data(offset, data_length, writer) => {
                WriteStreamDataResult::WriteSuccess
            }
            Some(_) => WriteStreamDataResult::WriteFailed,
        }
    }

    fn write_crypto_data(
        &self,
        level: EncryptionLevel,
        offset: u64,
        data_length: u64,
        writer: &mut QuicDataWriter,
    ) -> bool {
        self.crypto_stream.write_crypto_frame(level, offset, data_length, writer)
    }
}
