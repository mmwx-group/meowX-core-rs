// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_config.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use super::*;
use crate::internal::base::TimeDelta;

/// QuicFixedUint32 and QuicFixedUint62 have independent send and receive
/// values. Legacy handshake-message tags do not enter the IETF TLS path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FixedUint32 {
    pub(super) has_send_value: bool,
    pub(super) has_receive_value: bool,
    pub(super) send_value: u32,
    pub(super) receive_value: u32,
}

impl FixedUint32 {
    pub(super) fn set_send_value(&mut self, value: u32) {
        self.has_send_value = true;
        self.send_value = value;
    }

    pub(super) fn set_received_value(&mut self, value: u32) {
        self.has_receive_value = true;
        self.receive_value = value;
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FixedUint62 {
    pub(super) has_send_value: bool,
    pub(super) has_receive_value: bool,
    pub(super) send_value: u64,
    pub(super) receive_value: u64,
}

impl FixedUint62 {
    pub(super) fn set_send_value(&mut self, value: u64) {
        self.has_send_value = true;
        self.send_value = min_bytes(value, MAX_VAR_INT);
    }

    pub(super) fn set_received_value(&mut self, value: u64) {
        self.has_receive_value = true;
        self.receive_value = value;
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ConnectionIDAndToken {
    pub(super) connection_id: ConnectionID,
    pub(super) stateless_reset_token: [u8; STATELESS_RESET_TOKEN_LENGTH],
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct QuicConfig {
    pub(super) negotiated: bool,
    pub(super) max_time_before_crypto_handshake: TimeDelta,
    pub(super) max_idle_time_before_crypto_handshake: TimeDelta,
    pub(super) max_undecryptable_packets: usize,
    pub(super) connection_options_to_send: Vec<u32>,
    pub(super) received_connection_options: Vec<u32>,
    pub(super) max_idle_timeout_to_send: TimeDelta,
    pub(super) received_max_idle_timeout: TimeDelta,
    pub(super) max_bidirectional_streams: FixedUint32,
    pub(super) max_unidirectional_streams: FixedUint32,
    pub(super) initial_round_trip_time_us: FixedUint62,
    pub(super) initial_max_stream_data_bytes_incoming_bidirectional: FixedUint62,
    pub(super) initial_max_stream_data_bytes_outgoing_bidirectional: FixedUint62,
    pub(super) initial_max_stream_data_bytes_unidirectional: FixedUint62,
    pub(super) initial_stream_flow_control_window_bytes: FixedUint62,
    pub(super) initial_session_flow_control_window_bytes: FixedUint62,
    pub(super) connection_migration_disabled: FixedUint32,
    pub(super) received_alternate_server_address_ipv6: Option<SocketAddr>,
    pub(super) received_alternate_server_address_ipv4: Option<SocketAddr>,
    pub(super) preferred_address_connection_id_and_token: Option<ConnectionIDAndToken>,
    pub(super) received_stateless_reset_token: Vec<u8>,
    pub(super) max_ack_delay_ms: FixedUint32,
    pub(super) min_ack_delay_ms_draft10: FixedUint62,
    pub(super) ack_delay_exponent: FixedUint32,
    pub(super) max_udp_payload_size: FixedUint62,
    pub(super) max_datagram_frame_size: FixedUint62,
    pub(super) active_connection_id_limit: FixedUint62,
    pub(super) received_original_destination_connection_id: Option<ConnectionID>,
    pub(super) initial_source_connection_id_to_send: Option<ConnectionID>,
    pub(super) received_initial_source_connection_id: Option<ConnectionID>,
    pub(super) received_retry_source_connection_id: Option<ConnectionID>,
    pub(super) received_custom_transport_parameters: BTreeMap<u64, Vec<u8>>,
    pub(super) discard_length_to_send: i32,
    pub(super) discard_length_received: i32,
    pub(super) received_google_handshake_message: Option<Vec<u8>>,
    pub(super) received_debugging_sni: Option<Vec<u8>>,
    pub(super) scone_packet_interval: TimeDelta,
    pub(super) parse_scone_packets: bool,
    pub(super) reliable_stream_reset: bool,
}

impl QuicConfig {
    pub(super) fn set_idle_network_timeout(&mut self, idle_network_timeout: TimeDelta) {
        if idle_network_timeout.in_microseconds() <= 0 {
            return;
        }
        self.max_idle_timeout_to_send = idle_network_timeout;
    }

    pub(super) fn idle_network_timeout(&self) -> TimeDelta {
        // Received values are positive. Zero denotes a missing optional value.
        if self.received_max_idle_timeout.is_zero() {
            return self.max_idle_timeout_to_send;
        }
        self.received_max_idle_timeout
    }

    pub(super) fn set_initial_stream_flow_control_window_to_send(&mut self, window_bytes: u64) {
        self.initial_stream_flow_control_window_bytes
            .set_send_value(max_bytes(window_bytes, MINIMUM_FLOW_CONTROL_SEND_WINDOW));
    }

    pub(super) fn get_initial_max_stream_data_bytes_incoming_bidirectional_to_send(&self) -> u64 {
        if self.initial_max_stream_data_bytes_incoming_bidirectional.has_send_value {
            return self.initial_max_stream_data_bytes_incoming_bidirectional.send_value;
        }
        self.initial_stream_flow_control_window_bytes.send_value
    }

    pub(super) fn get_initial_max_stream_data_bytes_outgoing_bidirectional_to_send(&self) -> u64 {
        if self.initial_max_stream_data_bytes_outgoing_bidirectional.has_send_value {
            return self.initial_max_stream_data_bytes_outgoing_bidirectional.send_value;
        }
        self.initial_stream_flow_control_window_bytes.send_value
    }

    pub(super) fn get_initial_max_stream_data_bytes_unidirectional_to_send(&self) -> u64 {
        if self.initial_max_stream_data_bytes_unidirectional.has_send_value {
            return self.initial_max_stream_data_bytes_unidirectional.send_value;
        }
        self.initial_stream_flow_control_window_bytes.send_value
    }

    pub(super) fn set_initial_session_flow_control_window_to_send(&mut self, window_bytes: u64) {
        self.initial_session_flow_control_window_bytes
            .set_send_value(max_bytes(window_bytes, MINIMUM_FLOW_CONTROL_SEND_WINDOW));
    }

    pub(super) fn set_defaults(&mut self) {
        self.set_idle_network_timeout(MAXIMUM_IDLE_TIMEOUT);
        self.max_bidirectional_streams.set_send_value(DEFAULT_MAX_STREAMS_PER_CONNECTION);
        self.max_unidirectional_streams.set_send_value(DEFAULT_MAX_STREAMS_PER_CONNECTION);
        self.max_time_before_crypto_handshake = MAX_TIME_FOR_CRYPTO_HANDSHAKE;
        self.max_idle_time_before_crypto_handshake = INITIAL_IDLE_TIMEOUT;
        self.max_undecryptable_packets = DEFAULT_MAX_UNDECRYPTABLE_PACKETS;
        self.set_initial_stream_flow_control_window_to_send(MINIMUM_FLOW_CONTROL_SEND_WINDOW);
        self.set_initial_session_flow_control_window_to_send(MINIMUM_FLOW_CONTROL_SEND_WINDOW);
        self.max_ack_delay_ms.set_send_value(DEFAULT_DELAYED_ACK_TIME.in_milliseconds() as u32);
        self.ack_delay_exponent.set_send_value(DEFAULT_ACK_DELAY_EXPONENT);
        self.max_udp_payload_size.set_send_value(MAX_INCOMING_PACKET_SIZE as u64);
        self.max_datagram_frame_size.set_send_value(MAX_ACCEPTED_DATAGRAM_FRAME_SIZE);
        self.discard_length_to_send = -1;
        self.discard_length_received = -1;
        self.reliable_stream_reset = false;
        self.scone_packet_interval = TimeDelta::ZERO;
        self.parse_scone_packets = false;
    }

    pub(super) fn fill_transport_parameters(&self, params: &mut TransportParameters) {
        // Original destination ID, reset tokens, preferred addresses and retry
        // source IDs are server-only. This client sends no custom parameters.
        params.max_idle_timeout_ms.value = self.max_idle_timeout_to_send.in_milliseconds() as u64;
        params.max_udp_payload_size.value = self.max_udp_payload_size.send_value;
        params.max_datagram_frame_size.value = self.max_datagram_frame_size.send_value;
        params.initial_max_data.value = self.initial_session_flow_control_window_bytes.send_value;
        params.initial_max_stream_data_bidi_local.value =
            self.get_initial_max_stream_data_bytes_outgoing_bidirectional_to_send();
        params.initial_max_stream_data_bidi_remote.value =
            self.get_initial_max_stream_data_bytes_incoming_bidirectional_to_send();
        params.initial_max_stream_data_uni.value =
            self.get_initial_max_stream_data_bytes_unidirectional_to_send();
        params.initial_max_streams_bidi.value = self.max_bidirectional_streams.send_value as u64;
        params.initial_max_streams_uni.value = self.max_unidirectional_streams.send_value as u64;
        params.max_ack_delay.value = self.max_ack_delay_ms.send_value as u64;
        if self.min_ack_delay_ms_draft10.has_send_value {
            params.min_ack_delay_us_draft10 =
                Some(self.min_ack_delay_ms_draft10.send_value.wrapping_mul(NUM_MICROS_PER_MILLI as u64));
        }
        params.ack_delay_exponent.value = self.ack_delay_exponent.send_value as u64;
        params.disable_active_migration =
            self.connection_migration_disabled.has_send_value && self.connection_migration_disabled.send_value != 0;
        if self.active_connection_id_limit.has_send_value {
            params.active_connection_id_limit.value = self.active_connection_id_limit.send_value;
        }
        if self.initial_source_connection_id_to_send.is_some() {
            params.initial_source_connection_id = self.initial_source_connection_id_to_send.clone();
        }
        if self.initial_round_trip_time_us.has_send_value {
            params.initial_round_trip_time_us.value = self.initial_round_trip_time_us.send_value;
        }
        if !self.connection_options_to_send.is_empty() {
            params.google_connection_options = Some(self.connection_options_to_send.clone());
        }
        params.discard_length = self.discard_length_to_send;
        params.reliable_stream_reset = self.reliable_stream_reset;
        params.custom_parameters.clear();
        params.scone_supported = self.parse_scone_packets;
    }

    /// The input can also belong to a cached resumption state. Apply each
    /// received value independently without changing the parsed parameters.
    pub(super) fn process_transport_parameters(
        &mut self,
        params: &TransportParameters,
        is_resumption: bool,
    ) -> Result<(), QuicError> {
        if !is_resumption && params.original_destination_connection_id.is_some() {
            self.received_original_destination_connection_id = params.original_destination_connection_id.clone();
        }
        if params.max_idle_timeout_ms.value > 0
            && params.max_idle_timeout_ms.value < self.max_idle_timeout_to_send.in_milliseconds() as u64
        {
            self.received_max_idle_timeout = TimeDelta::from_milliseconds(params.max_idle_timeout_ms.value as i64);
        }
        if !is_resumption && !params.stateless_reset_token.is_empty() {
            if params.stateless_reset_token.len() != STATELESS_RESET_TOKEN_LENGTH {
                return Err(QuicError::new("Bad stateless reset token length"));
            }
            self.received_stateless_reset_token = params.stateless_reset_token.clone();
        }
        if params.max_udp_payload_size.is_valid() {
            self.max_udp_payload_size.set_received_value(params.max_udp_payload_size.value);
        }
        if params.max_datagram_frame_size.is_valid() {
            self.max_datagram_frame_size.set_received_value(params.max_datagram_frame_size.value);
        }
        self.initial_session_flow_control_window_bytes.set_received_value(params.initial_max_data.value);
        self.max_bidirectional_streams
            .set_received_value(min_bytes(params.initial_max_streams_bidi.value, MAX_QUIC_STREAM_COUNT as u64) as u32);
        self.max_unidirectional_streams
            .set_received_value(min_bytes(params.initial_max_streams_uni.value, MAX_QUIC_STREAM_COUNT as u64) as u32);
        // LOCAL and REMOTE refer to the endpoint which sent these parameters.
        self.initial_max_stream_data_bytes_incoming_bidirectional
            .set_received_value(params.initial_max_stream_data_bidi_local.value);
        self.initial_max_stream_data_bytes_outgoing_bidirectional
            .set_received_value(params.initial_max_stream_data_bidi_remote.value);
        self.initial_max_stream_data_bytes_unidirectional.set_received_value(params.initial_max_stream_data_uni.value);
        if !is_resumption {
            self.max_ack_delay_ms.set_received_value(params.max_ack_delay.value as u32);
            if params.ack_delay_exponent.is_valid() {
                self.ack_delay_exponent.set_received_value(params.ack_delay_exponent.value as u32);
            }
            // Save the advertised addresses without dialing them. The datagram
            // connection belongs to the host and has a fixed peer.
            if let Some(pref) = &params.preferred_address {
                if pref.ipv6_port != 0 {
                    self.received_alternate_server_address_ipv6 =
                        Some(SocketAddr::from((Ipv6Addr::from(pref.ipv6_address), pref.ipv6_port)));
                }
                if pref.ipv4_port != 0 {
                    self.received_alternate_server_address_ipv4 =
                        Some(SocketAddr::from((Ipv4Addr::from(pref.ipv4_address), pref.ipv4_port)));
                }
                if !pref.connection_id.is_empty() {
                    self.preferred_address_connection_id_and_token = Some(ConnectionIDAndToken {
                        connection_id: pref.connection_id.clone(),
                        stateless_reset_token: pref.stateless_reset_token,
                    });
                }
            }
            if let Some(delay) = params.min_ack_delay_us_draft10 {
                if delay > params.max_ack_delay.value * NUM_MICROS_PER_MILLI as u64 {
                    return Err(QuicError::new("MinAckDelay is greater than MaxAckDelay."));
                }
                self.min_ack_delay_ms_draft10.set_received_value(delay / NUM_MICROS_PER_MILLI as u64);
            }
        }
        if params.disable_active_migration {
            self.connection_migration_disabled.set_received_value(1);
        }
        self.active_connection_id_limit.set_received_value(params.active_connection_id_limit.value);
        if !is_resumption {
            if params.initial_source_connection_id.is_some() {
                self.received_initial_source_connection_id = params.initial_source_connection_id.clone();
            }
            if params.retry_source_connection_id.is_some() {
                self.received_retry_source_connection_id = params.retry_source_connection_id.clone();
            }
        }
        if params.initial_round_trip_time_us.value > 0 {
            self.initial_round_trip_time_us.set_received_value(params.initial_round_trip_time_us.value);
        }
        if let Some(options) = &params.google_connection_options {
            self.received_connection_options = options.clone();
        }
        if params.google_handshake_message.is_some() {
            self.received_google_handshake_message = params.google_handshake_message.clone();
        }
        if params.debugging_sni.is_some() {
            self.received_debugging_sni = params.debugging_sni.clone();
        }
        self.received_custom_transport_parameters = params.custom_parameters.clone();
        self.discard_length_received = params.discard_length;
        if self.reliable_stream_reset {
            self.reliable_stream_reset = params.reliable_stream_reset;
        }
        if !params.scone_supported {
            self.scone_packet_interval = TimeDelta::ZERO;
        }
        if !is_resumption {
            self.negotiated = true;
        }
        Ok(())
    }
}
