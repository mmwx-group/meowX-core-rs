// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::net::SocketAddr;
use std::rc::Rc;

use super::*;
use crate::internal::base::TimeTicks;
use crate::internal::net::base::{
    error_to_string, NetError, ERR_CONNECTION_CLOSED, ERR_IO_PENDING, ERR_STRICT_ECH_REQUIRED,
};

pub(super) const ADDITIONAL_OVERHEAD_FOR_IPV6: usize = 20;

/// Receives the result of CryptoConnect once.
pub type CompletionOnceCallback = Box<dyn FnOnce(Result<(), QuicError>)>;

/// StreamRequest is the request owned by the HTTP/3 session handle.
/// Success runs on the network sequence and may reenter the transport.
/// Failure posts its callback so session teardown can finish first.
pub trait StreamRequest {
    fn on_request_complete_success(&self, stream: Rc<Stream>);
    fn on_request_complete_failure(&self, err: QuicError);
}

fn same_request(a: &Rc<dyn StreamRequest>, b: &Rc<dyn StreamRequest>) -> bool {
    std::ptr::addr_eq(Rc::as_ptr(a), Rc::as_ptr(b))
}

impl Session {
    /// Construct the base session before attaching the Chromium client fields.
    /// The HTTP/3 half of this constructor lives in net/http3.
    pub(super) fn construct_client_session(
        connection: Rc<QuicConnection>,
        config: QuicConfig,
        crypto_config: Option<&crypto::ClientConfig>,
        params: ClientSessionParams,
    ) -> Result<Rc<Session>, QuicError> {
        let s = Session::construct_session(connection, config, EXPECTED_UNIDIRECTIONAL_STATIC_STREAMS, params);
        s.crypto_stream.construct(crypto_config)?;
        s.adjust_packet_length_for_local_address(s.local.get());
        Ok(s)
    }

    /// QuicChromiumClientSession subtracts kAdditionalOverheadForIPv6 when
    /// GetLocalAddress reports IPv6, including explicit IPv4-mapped IPv6.
    pub(super) fn adjust_packet_length_for_local_address(&self, local: Option<SocketAddr>) {
        if local.is_some_and(|local| local.is_ipv6()) {
            self.set_max_packet_length((self.max_packet_length() - ADDITIONAL_OVERHEAD_FOR_IPV6) as u64);
        }
    }

    /// CryptoConnect starts the handshake on the network sequence. Early keys
    /// can be used synchronously once PrepareZeroRttConfig has returned.
    ///
    /// The attempt that gives up while the result is ERR_IO_PENDING calls
    /// `cancel_crypto_connect`. Go watches a context instead.
    pub fn crypto_connect(&self, callback: CompletionOnceCallback) -> Result<(), QuicError> {
        self.check_error()?;
        if self.io_running.get() {
            return Err(QuicError::new("quic: handshake already started"));
        }
        let (Some(reader), Some(runner)) = (self.reader(), self.alarm_factory.borrow().task_runner.clone()) else {
            return Err(QuicError::Closed);
        };

        {
            let config = self.crypto_stream.ssl_config.borrow();
            if config.reject_unusable_ech_config && config.ech_config_list.is_empty() {
                return Err(QuicError::Net(ERR_STRICT_ECH_REQUIRED));
            }
        }

        self.io_running.set(true);
        let events = SessionIO::new(runner, reader);
        self.start_io(&events);
        if let Err(err) = self.crypto_stream.crypto_connect() {
            self.fail(err.clone(), false);
            return Err(err);
        }
        if self.crypto_stream.one_rtt_keys_available() {
            return Ok(());
        }
        if !self.require_confirmation && self.crypto_stream.encryption_established.get() {
            return Ok(());
        }

        *events.on_connect.borrow_mut() = Some(callback);
        Err(QuicError::Net(ERR_IO_PENDING))
    }

    /// StartReading starts the datagram reader. It is safe to
    /// close the session before transferring the reader to CryptoConnect.
    pub fn start_reading(&self) {
        if self.has_error() {
            return;
        }
        if let Some(reader) = self.reader() {
            reader.start_read_loop(self.alarm_factory.borrow().task_runner.as_ref(), self.signal_callback());
        }
    }

    pub(super) fn on_read_error(&self, err: NetError, reader: &Rc<ChromiumPacketReader>) -> bool {
        // Each reader owns one socket. Old paths and probes cannot close this session.
        if !same_object(Some(reader), self.reader().as_ref()) {
            return false;
        }
        // The host does not perform network-change migration via ignore_read_error_.
        let mut e = new_connection_close_frame(Q_PACKET_READ_ERROR, 0, error_to_string(err), 0);
        e.cause = Some(QuicError::Net(err));
        self.fail(e.into(), true);
        false
    }

    pub(super) fn on_chromium_packet(&self, packet: &[u8], now: TimeTicks) -> bool {
        if let Err(err) = self.process_udp_packet(packet, now, now) {
            self.fail(err, self.silent.get());
        }
        if self.has_error() {
            self.going_away.set(true);
            return false;
        }
        true
    }

    /// QuicChromiumClientSession::OnConnectionClosed observes the live stream
    /// count before QuicSession closes the streams.
    pub(super) fn on_chromium_connection_closed(&self) {
        let code = self.err.borrow().as_ref().and_then(QuicError::connection).map(|frame| frame.internal);
        if let (Some(code), Some(pool)) = (code, &self.pool) {
            if self.crypto_stream.one_rtt_keys_available()
                && (code == Q_TOO_MANY_RTOS || code == Q_NETWORK_IDLE_TIMEOUT && self.get_num_active_streams() > 0)
            {
                pool.on_blackhole_after_handshake_confirmed();
            }
        }
        self.notify_factory_of_session_going_away();
        self.on_connection_closed();
        self.handles_closed.set(true);
        self.cancel_all_requests(QuicError::Net(ERR_CONNECTION_CLOSED));
    }

    /// QuicChromiumClientSession::OnCryptoHandshakeComplete. This is separate
    /// from confirming an alternative service when a session goes away.
    pub(super) fn on_crypto_handshake_complete(&self) {
        if let Some(pool) = &self.pool {
            pool.set_has_quic_ever_worked_on_current_network(true);
        }
    }

    /// GoingAway is read by AddHandle.
    pub fn going_away(&self) -> bool {
        self.going_away.get() || self.has_error()
    }

    /// HandlesClosed reports CloseAllHandles. A GOAWAY by itself only prevents
    /// acquiring new handles. Posted close tasks may run before socket cleanup.
    pub fn handles_closed(&self) -> bool {
        self.handles_closed.get()
    }

    pub fn try_create_stream(&self, request: Rc<dyn StreamRequest>) -> Result<Rc<Stream>, QuicError> {
        self.check_error()?;
        if self.going_away.get() {
            return Err(QuicError::Closed);
        }

        if self.can_open_next_outgoing_bidirectional_stream() {
            return Ok(self.create_outgoing_reliable_stream_impl());
        }

        // CanOpenNextOutgoingBidirectionalStream may close the connection.
        self.check_error()?;
        self.stream_requests.borrow_mut().push_back(request);
        Err(QuicError::Net(ERR_IO_PENDING))
    }

    /// Returns whether the request was still queued.
    pub fn cancel_stream_request(&self, request: &Rc<dyn StreamRequest>) -> bool {
        let removed = {
            let mut requests = self.stream_requests.borrow_mut();
            let position = requests.iter().position(|pending| same_request(pending, request));
            position.and_then(|i| requests.remove(i))
        };
        removed.is_some()
    }

    fn next_stream_request(&self) -> Option<Rc<dyn StreamRequest>> {
        self.stream_requests.borrow_mut().pop_front()
    }

    fn cancel_all_requests(&self, err: QuicError) {
        while let Some(request) = self.next_stream_request() {
            request.on_request_complete_failure(err.clone());
        }
    }

    fn should_create_incoming_stream(&self, id: u32) -> Result<bool, QuicError> {
        if self.has_error() {
            return Ok(false);
        }
        // The HTTP/3 session owns goaway_received(). It calls
        // NotifySessionGoingAway synchronously before returning to the framer.
        if self.going_away.get() {
            return Ok(false);
        }
        // STREAM and RESET_STREAM reject the reserved ID before admission.
        // IsClientInitiatedStreamId tests the low bit on IETF stream IDs.
        if is_client_initiated_stream_id(id) || is_bidirectional_stream_id(id) {
            return Err(new_connection_close_frame(
                Q_INVALID_STREAM_ID,
                0,
                "Server created non write unidirectional stream",
                self.framer.current_frame_type.get(),
            )
            .into());
        }
        Ok(true)
    }

    pub(super) fn create_incoming_stream(&self, id: u32) -> Result<Option<Rc<Stream>>, QuicError> {
        if !self.should_create_incoming_stream(id)? {
            return Ok(None);
        }
        Ok(Some(self.create_reliable_stream_impl(id)))
    }

    /// CreateIncomingReliableStreamImpl and the common part of
    /// CreateOutgoingReliableStreamImpl.
    pub(super) fn create_reliable_stream_impl(&self, id: u32) -> Rc<Stream> {
        let stream = new_spdy_stream(id, self);
        self.activate_stream(&stream);
        self.num_total_streams.add(1);
        stream
    }

    pub(super) fn create_outgoing_reliable_stream_impl(&self) -> Rc<Stream> {
        self.create_reliable_stream_impl(self.get_next_outgoing_bidirectional_stream_id())
    }

    /// QuicChromiumClientSession rechecks the bidirectional queue on either
    /// MAX_STREAMS update. Static HTTP/3 streams never enter this queue.
    pub(super) fn on_can_create_new_outgoing_stream(&self, _unidirectional: bool) {
        while self.can_open_next_outgoing_bidirectional_stream()
            && self.num_pending_stream_requests() != 0
            && self.crypto_stream.encryption_established.get()
            && !self.going_away.get()
            && !self.has_error()
        {
            let Some(request) = self.next_stream_request() else {
                return;
            };
            request.on_request_complete_success(self.create_outgoing_reliable_stream_impl());
        }
    }

    pub fn num_pending_stream_requests(&self) -> usize {
        self.stream_requests.borrow().len()
    }

    pub(super) fn on_chromium_config_negotiated(&self) -> Result<(), QuicError> {
        {
            let config = self.config();
            self.connection_migration_disabled.set(config.connection_migration_disabled.has_receive_value);
            if !config.received_connection_options.is_empty() {
                *self.received_connection_options.borrow_mut() = config.received_connection_options.clone();
            }
        }
        self.on_config_negotiated()
    }

    pub(super) fn on_chromium_tls_handshake_complete(&self) {
        self.run_connect_callback();
        self.on_crypto_handshake_complete();
        self.on_tls_handshake_complete();
    }

    pub(super) fn on_new_encryption_key_available(
        &self,
        level: EncryptionLevel,
        encrypter: PacketCrypter,
    ) -> Result<(), QuicError> {
        if level == EncryptionLevel::EarlyData {
            self.attempted_zero_rtt.set(true);
        }
        self.on_spdy_new_encryption_key_available(level, encrypter)?;
        if !self.require_confirmation && level == EncryptionLevel::EarlyData {
            self.run_connect_callback();
        }
        Ok(())
    }

    /// OnWriteComplete and the posted WriteToNewSocket both resume the
    /// connection before dispatching the next read or alarm callback.
    pub(super) fn on_write_unblocked(&self, now: TimeTicks) {
        let Some(writer) = self.writer() else {
            return;
        };
        if let Err(err) = self.write_if_not_blocked(Some(&writer), now) {
            self.fail(err, self.silent.get());
            return;
        }
        let after_migration = self.migration().is_some_and(|m| m.send_packet_after_migration.replace(false));
        if after_migration && !writer.is_write_blocked() && !self.has_error() {
            let level = self.framer.get_encryption_level_to_send_application_data();
            if let Err(err) = self.send_ping_at_level(level, Some(&writer), now) {
                self.fail(err, self.silent.get());
            }
        }
    }

    pub(super) fn notify_factory_of_session_going_away(&self) {
        self.going_away.set(true);
        self.process_session_going_away();
    }
}
