// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

fn bad_connection_id(details: String) -> QuicError {
    new_connection_close_frame(Q_PROTOCOL_VIOLATION, 0, details, 0).into()
}

fn received_value(id: &Option<ConnectionID>) -> String {
    match id {
        None => "none".to_string(),
        Some(id) => id.to_string(),
    }
}

impl QuicConnection {
    /// ValidateConfigConnectionIds uses only the client side of IETF QUIC.
    /// The caller propagates the close through the event loop.
    pub(super) fn validate_config_connection_ids(&self, config: &QuicConfig) -> Result<(), QuicError> {
        let expected_initial_source_connection_id = self.creator.server_id.borrow().clone();
        if config.received_initial_source_connection_id.as_ref() != Some(&expected_initial_source_connection_id) {
            return Err(bad_connection_id(format!(
                "Bad initial_source_connection_id: expected {}, received {}",
                expected_initial_source_connection_id,
                received_value(&config.received_initial_source_connection_id),
            )));
        }
        let original_destination_connection_id = self.get_original_destination_connection_id();
        if config.received_original_destination_connection_id.as_ref() != Some(&original_destination_connection_id) {
            return Err(bad_connection_id(format!(
                "Bad original_destination_connection_id: expected {}, received {}",
                original_destination_connection_id,
                received_value(&config.received_original_destination_connection_id),
            )));
        }
        if let Some(retry_source_connection_id) = &*self.retry_source_connection_id.borrow() {
            if config.received_retry_source_connection_id.as_ref() != Some(retry_source_connection_id) {
                return Err(bad_connection_id(format!(
                    "Bad retry_source_connection_id: expected {}, received {}",
                    retry_source_connection_id,
                    received_value(&config.received_retry_source_connection_id),
                )));
            }
        } else if let Some(received) = &config.received_retry_source_connection_id {
            return Err(bad_connection_id(format!(
                "Bad retry_source_connection_id: did not receive RETRY but received {received}"
            )));
        }
        Ok(())
    }

    pub(super) fn set_from_config(&self, config: &QuicConfig) -> Result<(), QuicError> {
        if config.negotiated {
            // ShouldFixTimeouts requires FTOE. The proxy sends ORIG and has no
            // independent client options or server-side timeout policy.
            self.set_network_timeouts(INFINITE_DURATION, config.idle_network_timeout());
            self.silent_idle_timeout.set(true);
            self.validate_config_connection_ids(config)?;
            self.support_key_update_for_connection.set(self.framer.version.is_ietf_quic());
            self.framer.set_key_update_support_for_connection(self.support_key_update_for_connection.get());
        } else {
            self.set_network_timeouts(
                config.max_time_before_crypto_handshake,
                config.max_idle_time_before_crypto_handshake,
            );
        }
        let pref = config.preferred_address_connection_id_and_token.as_ref();
        if let (true, Some(pref)) = (self.framer.version.is_ietf_quic(), pref) {
            self.on_new_connection_id_frame_inner(NewConnectionIDFrame {
                connection_id: pref.connection_id.clone(),
                stateless_reset_token: pref.stateless_reset_token,
                sequence_number: 1,
                retire_prior_to: 0,
            })?;
        }
        if config.connection_migration_disabled.has_receive_value {
            self.active_migration_disabled.set(true);
        }
        self.sent.set_from_config(config);
        self.max_undecryptable_packets.set(config.max_undecryptable_packets);
        if !config.received_stateless_reset_token.is_empty() {
            *self.peer_reset_token.borrow_mut() = config.received_stateless_reset_token.clone();
        }
        if config.ack_delay_exponent.has_receive_value {
            self.framer.peer_ack_delay_exponent.set(config.ack_delay_exponent.receive_value);
        }
        // SupportsServerPreferredAddress is true for clients. Without SPA2
        // the session is notified only after handshake confirmation.
        if self.framer.version.is_ietf_quic() && pref.is_some() {
            if let Some(local) = self.self_address.get() {
                if local.is_ipv4() && config.received_alternate_server_address_ipv4.is_some() {
                    self.received_server_preferred_address.set(config.received_alternate_server_address_ipv4);
                } else if local.is_ipv6() && config.received_alternate_server_address_ipv6.is_some() {
                    self.received_server_preferred_address.set(config.received_alternate_server_address_ipv6);
                }
            }
        }
        if config.max_udp_payload_size.has_receive_value {
            self.peer_max_packet_size.set(config.max_udp_payload_size.receive_value);
            self.creator.set_max_packet_length(
                self.get_limited_max_packet_size(self.creator.max_packet_length.get()),
            );
        }
        if config.max_datagram_frame_size.has_receive_value {
            self.creator.set_max_datagram_frame_size(config.max_datagram_frame_size.receive_value);
        }
        Ok(())
    }
}
