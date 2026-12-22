// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/transport_parameters.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use super::quic_connection_id::hex_bytes;
use super::*;

impl IntegerParameter {
    pub(super) fn to_string_for_list(&self, for_use_in_list: bool) -> String {
        if for_use_in_list && self.value == self.default_value {
            return String::new();
        }
        let mut b = String::new();
        if for_use_in_list {
            b.push(' ');
        }
        b.push_str(&format!("{} {}", transport_parameter_id_to_string(self.param_id), self.value));
        if !self.is_valid() {
            b.push_str(" (Invalid)");
        }
        b
    }
}

impl fmt::Display for PreferredAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ipv4 = SocketAddr::from((Ipv4Addr::from(self.ipv4_address), self.ipv4_port));
        let ipv6 = SocketAddr::from((Ipv6Addr::from(self.ipv6_address), self.ipv6_port));
        write!(
            f,
            "[{} {} connection_id {} stateless_reset_token {}]",
            ipv4,
            ipv6,
            self.connection_id,
            hex_bytes(&self.stateless_reset_token)
        )
    }
}

impl fmt::Display for VersionInformation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[chosen_version {}", quic_version_label_to_string(self.chosen_version))?;
        if !self.other_versions.is_empty() {
            let versions =
                quic_version_label_vector_to_string(&self.other_versions, ",", self.other_versions.len());
            write!(f, " other_versions {versions}")?;
        }
        f.write_str("]")
    }
}

/// TransportParameters::ToString appears in errors sent to the peer when
/// one or more integer parameters are outside their allowed ranges.
impl fmt::Display for TransportParameters {
    fn fmt(&self, b: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = transport_parameter_id_to_string;
        b.write_str(if self.server { "[Server" } else { "[Client" })?;
        if let Some(version_information) = &self.version_information {
            write!(b, " {version_information}")?;
        }
        if let Some(id) = &self.original_destination_connection_id {
            write!(b, " {} {}", name(TP_ORIGINAL_DESTINATION_CONNECTION_ID), id)?;
        }
        b.write_str(&self.max_idle_timeout_ms.to_string_for_list(true))?;
        if !self.stateless_reset_token.is_empty() {
            write!(b, " {} {}", name(TP_STATELESS_RESET_TOKEN), hex_bytes(&self.stateless_reset_token))?;
        }
        b.write_str(&self.max_udp_payload_size.to_string_for_list(true))?;
        b.write_str(&self.initial_max_data.to_string_for_list(true))?;
        b.write_str(&self.initial_max_stream_data_bidi_local.to_string_for_list(true))?;
        b.write_str(&self.initial_max_stream_data_bidi_remote.to_string_for_list(true))?;
        b.write_str(&self.initial_max_stream_data_uni.to_string_for_list(true))?;
        b.write_str(&self.initial_max_streams_bidi.to_string_for_list(true))?;
        b.write_str(&self.initial_max_streams_uni.to_string_for_list(true))?;
        b.write_str(&self.ack_delay_exponent.to_string_for_list(true))?;
        b.write_str(&self.max_ack_delay.to_string_for_list(true))?;
        if let Some(delay) = self.min_ack_delay_us_draft10 {
            write!(b, " {} {}", name(TP_MIN_ACK_DELAY_DRAFT10), delay)?;
        }
        if self.disable_active_migration {
            write!(b, " {}", name(TP_DISABLE_ACTIVE_MIGRATION))?;
        }
        if self.reliable_stream_reset {
            write!(b, " {}", name(TP_RELIABLE_STREAM_RESET))?;
        }
        if self.scone_supported {
            write!(b, " {}", name(TP_SCONE_SUPPORTED))?;
        }
        if let Some(address) = &self.preferred_address {
            write!(b, " {} {}", name(TP_PREFERRED_ADDRESS), address)?;
        }
        b.write_str(&self.active_connection_id_limit.to_string_for_list(true))?;
        if let Some(id) = &self.initial_source_connection_id {
            write!(b, " {} {}", name(TP_INITIAL_SOURCE_CONNECTION_ID), id)?;
        }
        if let Some(id) = &self.retry_source_connection_id {
            write!(b, " {} {}", name(TP_RETRY_SOURCE_CONNECTION_ID), id)?;
        }
        b.write_str(&self.max_datagram_frame_size.to_string_for_list(true))?;
        if self.discard_length >= 0 {
            write!(b, " {} length: {}", name(TP_DISCARD), self.discard_length)?;
        }
        if let Some(message) = &self.google_handshake_message {
            write!(b, " {} length: {}", name(TP_GOOGLE_HANDSHAKE_MESSAGE), message.len())?;
        }
        if let Some(sni) = &self.debugging_sni {
            write!(b, " {} value: {}", name(TP_DEBUGGING_SNI), String::from_utf8_lossy(sni))?;
        }
        b.write_str(&self.initial_round_trip_time_us.to_string_for_list(true))?;
        if let Some(options) = &self.google_connection_options {
            write!(b, " {} ", name(TP_GOOGLE_CONNECTION_OPTIONS))?;
            for (i, &option) in options.iter().enumerate() {
                if i != 0 {
                    b.write_str(",")?;
                }
                b.write_str(&quic_tag_to_string(option))?;
            }
        }
        for (&id, value) in &self.custom_parameters {
            write!(b, " 0x{:x}=", id as u32)?;
            const MAX_PRINTABLE_LENGTH: usize = 32;
            if value.len() <= MAX_PRINTABLE_LENGTH {
                b.write_str(&hex_bytes(value))?;
            } else {
                write!(b, "{}...(length {})", hex_bytes(&value[..MAX_PRINTABLE_LENGTH]), value.len())?;
            }
        }
        b.write_str("]")
    }
}
