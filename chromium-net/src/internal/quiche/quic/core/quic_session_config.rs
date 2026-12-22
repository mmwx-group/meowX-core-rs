// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::TimeTicks;

fn close_error(code: QuicErrorCode, details: impl Into<Vec<u8>>) -> QuicError {
    new_connection_close_frame(code, 0, details, 0).into()
}

pub(super) fn zero_rtt_limit_reduced(rejected: bool, detail: &str) -> QuicError {
    if rejected {
        let details = format!("Server rejected 0-RTT, aborting because {detail}");
        return close_error(Q_ZERO_RTT_REJECTION_LIMIT_REDUCED, details);
    }
    close_error(Q_ZERO_RTT_RESUMPTION_LIMIT_REDUCED, detail)
}

fn received<T: Copy>(has_receive_value: bool, receive_value: T) -> Option<T> {
    has_receive_value.then_some(receive_value)
}

impl Session {
    pub(super) fn on_config_negotiated(&self) -> Result<(), QuicError> {
        if self.is_configured.get() && self.encryption_level.get() != EncryptionLevel::Application {
            let details = "1-RTT keys missing when config is negotiated for the second time.";
            return Err(close_error(Q_INTERNAL_ERROR, details));
        }
        self.set_from_config(&self.config())?;

        // The callbacks below can discard the configuration.
        let config = self.config().clone();
        let rejected = self.was_zero_rtt_rejected.get();
        let manager = self.ietf_stream_id_manager();
        let c = &config.max_bidirectional_streams;
        let max_streams = received(c.has_receive_value, c.receive_value).unwrap_or(0);
        if rejected && max_streams < manager.outgoing_bidirectional_stream_count() {
            return Err(close_error(
                Q_ZERO_RTT_UNRETRANSMITTABLE,
                format!(
                    "Server rejected 0-RTT, aborting because new bidirectional initial stream limit {} is less than current open streams: {}",
                    max_streams,
                    manager.outgoing_bidirectional_stream_count()
                ),
            ));
        }
        if max_streams < manager.max_outgoing_bidirectional_streams() {
            return Err(zero_rtt_limit_reduced(
                rejected,
                &format!(
                    "new bidirectional limit {} decreases the current limit: {}",
                    max_streams,
                    manager.max_outgoing_bidirectional_streams()
                ),
            ));
        }
        if manager.maybe_allow_new_outgoing_bidirectional_streams(max_streams) {
            self.on_can_create_new_outgoing_stream(false);
        }

        let c = &config.max_unidirectional_streams;
        let max_streams = received(c.has_receive_value, c.receive_value).unwrap_or(0);
        if rejected && max_streams < manager.outgoing_unidirectional_stream_count() {
            return Err(close_error(
                Q_ZERO_RTT_UNRETRANSMITTABLE,
                format!(
                    "Server rejected 0-RTT, aborting because new unidirectional initial stream limit {} is less than current open streams: {}",
                    max_streams,
                    manager.outgoing_unidirectional_stream_count()
                ),
            ));
        }
        if max_streams < manager.max_outgoing_unidirectional_streams() {
            return Err(zero_rtt_limit_reduced(
                rejected,
                &format!(
                    "new unidirectional limit {} decreases the current limit: {}",
                    max_streams,
                    manager.max_outgoing_unidirectional_streams()
                ),
            ));
        }
        if manager.maybe_allow_new_outgoing_unidirectional_streams(max_streams) {
            self.on_can_create_new_outgoing_stream(true);
        }

        manager.set_max_open_incoming_bidirectional_streams(config.max_bidirectional_streams.send_value);
        manager.set_max_open_incoming_unidirectional_streams(config.max_unidirectional_streams.send_value);
        let c = &config.initial_max_stream_data_bytes_outgoing_bidirectional;
        if let Some(window) = received(c.has_receive_value, c.receive_value) {
            self.on_new_stream_outgoing_bidirectional_flow_control_window(window)?;
        }
        let c = &config.initial_max_stream_data_bytes_incoming_bidirectional;
        if let Some(window) = received(c.has_receive_value, c.receive_value) {
            self.on_new_stream_incoming_bidirectional_flow_control_window(window)?;
        }
        let c = &config.initial_max_stream_data_bytes_unidirectional;
        if let Some(window) = received(c.has_receive_value, c.receive_value) {
            self.on_new_stream_unidirectional_flow_control_window(window)?;
        }
        let c = &config.initial_session_flow_control_window_bytes;
        if let Some(window) = received(c.has_receive_value, c.receive_value) {
            self.on_new_session_flow_control_window(window)?;
        }
        self.is_configured.set(true);
        // The proxy's loss detector has no OnConfigNegotiated action. Resume
        // writes here unless packet processing or an outstanding socket write
        // owns the flusher. Those paths resume the session when they finish.
        if let Some(writer) = self.writer() {
            if !self.framer.is_processing_packet.get()
                && !writer.is_write_blocked()
                && self.buffered_packets.borrow().empty()
                && self.willing_and_able_to_write()
            {
                let flusher = self.scoped_packet_flusher(TimeTicks::now());
                self.on_can_write(&flusher);
                return flusher.submit(Some(&writer));
            }
        }
        Ok(())
    }

    fn config_send_window_of_streams(
        &self,
        new_window: u64,
        bidirectional: bool,
        outgoing: bool,
    ) -> Result<(), QuicError> {
        let streams: Vec<_> = self
            .stream_map
            .borrow()
            .iter()
            .filter(|(id, _)| {
                is_bidirectional_stream_id(**id) == bidirectional && is_outgoing_stream_id(**id) == outgoing
            })
            .map(|(_, stream)| stream.clone())
            .collect();
        for stream in streams {
            stream.maybe_config_send_window_offset(new_window, self.was_zero_rtt_rejected.get())?;
        }
        Ok(())
    }

    pub(super) fn on_new_stream_unidirectional_flow_control_window(&self, new_window: u64) -> Result<(), QuicError> {
        self.config_send_window_of_streams(new_window, false, true)
    }

    pub(super) fn on_new_stream_outgoing_bidirectional_flow_control_window(
        &self,
        new_window: u64,
    ) -> Result<(), QuicError> {
        self.config_send_window_of_streams(new_window, true, true)
    }

    pub(super) fn on_new_stream_incoming_bidirectional_flow_control_window(
        &self,
        new_window: u64,
    ) -> Result<(), QuicError> {
        self.config_send_window_of_streams(new_window, true, false)
    }

    pub(super) fn on_new_session_flow_control_window(&self, new_window: u64) -> Result<(), QuicError> {
        let rejected = self.was_zero_rtt_rejected.get();
        let bytes_sent = self.flow_controller.bytes_sent.get();
        if rejected && new_window < bytes_sent {
            return Err(close_error(
                Q_ZERO_RTT_UNRETRANSMITTABLE,
                format!(
                    "Server rejected 0-RTT. Aborting because the client received session flow control send window: {new_window}, which is below currently used: {bytes_sent}"
                ),
            ));
        }
        let send_window_offset = self.flow_controller.send_window_offset.get();
        if new_window < send_window_offset {
            return Err(zero_rtt_limit_reduced(
                rejected,
                &format!("new session max data {new_window} decreases current limit: {send_window_offset}"),
            ));
        }
        self.flow_controller.update_send_window_offset(new_window);
        Ok(())
    }

    pub(super) fn discard_old_decryption_key(&self, level: EncryptionLevel) {
        self.remove_decrypter(level);
    }

    pub(super) fn discard_old_encryption_key(&self, level: EncryptionLevel, now: TimeTicks) {
        self.remove_encrypter(level);
        match level {
            EncryptionLevel::Initial => self.neuter_unencrypted_data(now),
            EncryptionLevel::Handshake => self.neuter_handshake_data(now),
            _ => {}
        }
    }

    fn neuter_handshake_data(&self, now: TimeTicks) {
        self.crypto_stream.neuter_stream_data_of_encryption_level(EncryptionLevel::Handshake);
        self.on_handshake_complete(now);
        self.saved_config.borrow_mut().delete_config();
    }

    pub(super) fn on_zero_rtt_rejected(&self) {
        self.was_zero_rtt_rejected.set(true);
        // QuicSpdySession reads QuicSession::was_zero_rtt_rejected() even
        // when the peer sends no ALPS. Publish it to the separate HTTP/3 object.
        if let Some(app) = self.application() {
            app.on_zero_rtt_rejected();
        }
        self.sent.mark_zero_rtt_packets_for_retransmission();
        if self.encryption_level.get() == EncryptionLevel::Application {
            let details = "1-RTT keys already available when 0-RTT is rejected.";
            self.fail(close_error(Q_INTERNAL_ERROR, details), false);
        }
    }

    pub(super) fn fill_transport_parameters(&self, params: &mut TransportParameters) {
        let id = self.creator.client_id.borrow().clone();
        let mut config = self.config_mut();
        config.initial_source_connection_id_to_send = Some(id);
        config.fill_transport_parameters(params);
    }

    pub(super) fn process_transport_parameters(
        &self,
        params: &TransportParameters,
        is_resumption: bool,
    ) -> Result<(), QuicError> {
        self.config_mut().process_transport_parameters(params, is_resumption)
    }
}
