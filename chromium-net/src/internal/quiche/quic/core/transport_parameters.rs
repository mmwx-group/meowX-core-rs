// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/transport_parameters.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::BTreeMap;

use super::*;
use crate::internal::quiche::common;

pub(super) fn obfuscate_sni(input: &[u8]) -> Vec<u8> {
    const OBFUSCATION_KEY: [u8; 16] =
        [0x42, 0x7b, 0x40, 0x63, 0x11, 0x2a, 0x6f, 0x05, 0x58, 0x1f, 0x7f, 0x33, 0x32, 0x4d, 0x64, 0x16];
    input.iter().enumerate().map(|(i, b)| b ^ OBFUSCATION_KEY[i % OBFUSCATION_KEY.len()]).collect()
}

pub(super) const TP_ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0;
pub(super) const TP_MAX_IDLE_TIMEOUT: u64 = 1;
pub(super) const TP_STATELESS_RESET_TOKEN: u64 = 2;
pub(super) const TP_MAX_PACKET_SIZE: u64 = 3;
pub(super) const TP_INITIAL_MAX_DATA: u64 = 4;
pub(super) const TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 5;
pub(super) const TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 6;
pub(super) const TP_INITIAL_MAX_STREAM_DATA_UNI: u64 = 7;
pub(super) const TP_INITIAL_MAX_STREAMS_BIDI: u64 = 8;
pub(super) const TP_INITIAL_MAX_STREAMS_UNI: u64 = 9;
pub(super) const TP_ACK_DELAY_EXPONENT: u64 = 0xa;
pub(super) const TP_MAX_ACK_DELAY: u64 = 0xb;
pub(super) const TP_DISABLE_ACTIVE_MIGRATION: u64 = 0xc;
pub(super) const TP_PREFERRED_ADDRESS: u64 = 0xd;
pub(super) const TP_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0xe;
pub(super) const TP_INITIAL_SOURCE_CONNECTION_ID: u64 = 0xf;
pub(super) const TP_RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
pub(super) const TP_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
pub(super) const TP_DISCARD: u64 = 0x173e;
pub(super) const TP_SCONE_SUPPORTED: u64 = 0x219e;
pub(super) const TP_GOOGLE_HANDSHAKE_MESSAGE: u64 = 0x26ab;
pub(super) const TP_DEBUGGING_SNI: u64 = 0x219bbcd0;
pub(super) const TP_INITIAL_ROUND_TRIP_TIME: u64 = 0x3127;
pub(super) const TP_GOOGLE_CONNECTION_OPTIONS: u64 = 0x3128;
pub(super) const TP_MIN_ACK_DELAY_DRAFT10: u64 = 0xff04de1b;
pub(super) const TP_VERSION_INFORMATION: u64 = 0x11;
pub(super) const TP_RELIABLE_STREAM_RESET: u64 = 0x17f7586d2cb571;

pub(super) const RESERVED_VERSION_MASK: u32 = 0x0f0f0f0f;
pub(super) const RESERVED_VERSION_BITS: u32 = 0x0a0a0a0a;
pub(super) const MIN_MAX_PACKET_SIZE_TRANSPORT_PARAM: u64 = 1200;
pub(super) const MAX_ACK_DELAY_EXPONENT_TRANSPORT_PARAM: u64 = 20;
pub(super) const DEFAULT_ACK_DELAY_EXPONENT_TRANSPORT_PARAM: u64 = 3;
pub(super) const MAX_MAX_ACK_DELAY_TRANSPORT_PARAM: u64 = 16383;
pub(super) const DEFAULT_MAX_ACK_DELAY_TRANSPORT_PARAM: u64 = 25;
pub(super) const MIN_ACTIVE_CONNECTION_ID_LIMIT_TRANSPORT_PARAM: u64 = 2;
pub(super) const DEFAULT_ACTIVE_CONNECTION_ID_LIMIT_TRANSPORT_PARAM: u64 = 2;

pub(super) fn transport_parameter_id_to_string(param_id: u64) -> String {
    let name = match param_id {
        TP_ORIGINAL_DESTINATION_CONNECTION_ID => "original_destination_connection_id",
        TP_MAX_IDLE_TIMEOUT => "max_idle_timeout",
        TP_STATELESS_RESET_TOKEN => "stateless_reset_token",
        TP_MAX_PACKET_SIZE => "max_udp_payload_size",
        TP_INITIAL_MAX_DATA => "initial_max_data",
        TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => "initial_max_stream_data_bidi_local",
        TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => "initial_max_stream_data_bidi_remote",
        TP_INITIAL_MAX_STREAM_DATA_UNI => "initial_max_stream_data_uni",
        TP_INITIAL_MAX_STREAMS_BIDI => "initial_max_streams_bidi",
        TP_INITIAL_MAX_STREAMS_UNI => "initial_max_streams_uni",
        TP_ACK_DELAY_EXPONENT => "ack_delay_exponent",
        TP_MAX_ACK_DELAY => "max_ack_delay",
        TP_DISABLE_ACTIVE_MIGRATION => "disable_active_migration",
        TP_PREFERRED_ADDRESS => "preferred_address",
        TP_ACTIVE_CONNECTION_ID_LIMIT => "active_connection_id_limit",
        TP_INITIAL_SOURCE_CONNECTION_ID => "initial_source_connection_id",
        TP_RETRY_SOURCE_CONNECTION_ID => "retry_source_connection_id",
        TP_MAX_DATAGRAM_FRAME_SIZE => "max_datagram_frame_size",
        TP_DISCARD => "discard",
        TP_SCONE_SUPPORTED => "scone_supported",
        TP_GOOGLE_HANDSHAKE_MESSAGE => "google_handshake_message",
        TP_DEBUGGING_SNI => "debugging_sni",
        TP_INITIAL_ROUND_TRIP_TIME => "initial_round_trip_time",
        TP_GOOGLE_CONNECTION_OPTIONS => "google_connection_options",
        TP_MIN_ACK_DELAY_DRAFT10 => "min_ack_delay_us",
        TP_VERSION_INFORMATION => "version_information",
        TP_RELIABLE_STREAM_RESET => "reliable_stream_reset",
        _ => return format!("Unknown({param_id})"),
    };
    name.to_string()
}

pub(super) fn write_integer_tlv(writer: &mut QuicDataWriter<'_>, param_id: u64, value: u64) -> bool {
    if !writer.write_var_int62(param_id) {
        return false;
    }
    let value_length = common::get_var_int62_len(value);
    if !writer.write_var_int62(value_length as u64) {
        return false;
    }
    if !writer.write_var_int62_with_forced_length(value, value_length) {
        return false;
    }
    true
}

pub(super) fn read_integer_value(
    reader: &mut QuicDataReader<'_>,
    param_id: u64,
    value: &mut u64,
) -> Result<(), QuicError> {
    if !reader.read_var_int62(value) {
        return Err(QuicError::new(format!("Failed to parse value {}", transport_parameter_id_to_string(param_id))));
    }
    if !reader.is_done_reading() {
        return Err(QuicError::new(format!(
            "Received unexpected {} bytes after parsing {}",
            reader.bytes_remaining(),
            transport_parameter_id_to_string(param_id)
        )));
    }
    Ok(())
}

pub(super) fn transport_parameter_id_is_known(param_id: u64) -> bool {
    KNOWN_PARAMETER_IDS.contains(&param_id)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct IntegerParameter {
    pub(super) param_id: u64,
    pub(super) value: u64,
    pub(super) default_value: u64,
    pub(super) min_value: u64,
    pub(super) max_value: u64,
    pub(super) has_been_read: bool,
}

impl IntegerParameter {
    pub(super) fn new_bounded(param_id: u64, default_value: u64, min_value: u64, max_value: u64) -> IntegerParameter {
        IntegerParameter { param_id, value: default_value, default_value, min_value, max_value, has_been_read: false }
    }

    pub(super) fn new(param_id: u64) -> IntegerParameter {
        IntegerParameter::new_bounded(param_id, 0, 0, MAX_VAR_INT)
    }

    pub(super) fn is_valid(&self) -> bool {
        self.min_value <= self.value && self.value <= self.max_value
    }

    pub(super) fn write(&self, writer: &mut QuicDataWriter<'_>) -> bool {
        if self.value == self.default_value {
            return true;
        }
        write_integer_tlv(writer, self.param_id, self.value)
    }

    pub(super) fn read(&mut self, reader: &mut QuicDataReader<'_>) -> Result<(), QuicError> {
        if self.has_been_read {
            return Err(QuicError::new(format!(
                "Received a second {}",
                transport_parameter_id_to_string(self.param_id)
            )));
        }
        self.has_been_read = true;
        read_integer_value(reader, self.param_id, &mut self.value)
    }
}

/// Fixed-size arrays enforce the address family and reset token length
/// checks in TransportParameters::AreValid by construction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct PreferredAddress {
    pub(super) ipv4_address: [u8; 4],
    pub(super) ipv4_port: u16,
    pub(super) ipv6_address: [u8; 16],
    pub(super) ipv6_port: u16,
    pub(super) connection_id: ConnectionID,
    pub(super) stateless_reset_token: [u8; STATELESS_RESET_TOKEN_LENGTH],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct VersionInformation {
    pub(super) chosen_version: u32,
    pub(super) other_versions: Vec<u32>,
}

/// Clone is TransportParameters' copy constructor. The session cache owns the
/// parameters independently of both the connection and its caller. PartialEq
/// (Equal in Go) compares decoded parameter values, including implicit
/// defaults, independently of wire order or integer encoding length.
///
/// Custom parameters are ordered by ID; neither flat_hash_map nor Go maps
/// specify an order.
#[derive(Clone, Debug, Default)]
pub struct TransportParameters {
    pub(super) version_information: Option<VersionInformation>,
    pub(super) original_destination_connection_id: Option<ConnectionID>,
    pub(super) max_idle_timeout_ms: IntegerParameter,
    pub(super) stateless_reset_token: Vec<u8>,
    pub(super) max_udp_payload_size: IntegerParameter,
    pub(super) initial_max_data: IntegerParameter,
    pub(super) initial_max_stream_data_bidi_local: IntegerParameter,
    pub(super) initial_max_stream_data_bidi_remote: IntegerParameter,
    pub(super) initial_max_stream_data_uni: IntegerParameter,
    pub(super) initial_max_streams_bidi: IntegerParameter,
    pub(super) initial_max_streams_uni: IntegerParameter,
    pub(super) ack_delay_exponent: IntegerParameter,
    pub(super) max_ack_delay: IntegerParameter,
    pub(super) min_ack_delay_us_draft10: Option<u64>,
    pub(super) preferred_address: Option<PreferredAddress>,
    pub(super) active_connection_id_limit: IntegerParameter,
    pub(super) initial_source_connection_id: Option<ConnectionID>,
    pub(super) retry_source_connection_id: Option<ConnectionID>,
    pub(super) max_datagram_frame_size: IntegerParameter,
    pub(super) scone_supported: bool,
    pub(super) initial_round_trip_time_us: IntegerParameter,
    pub(super) google_handshake_message: Option<Vec<u8>>,
    pub(super) discard_length: i32,
    pub(super) server: bool,
    pub(super) disable_active_migration: bool,
    pub(super) reliable_stream_reset: bool,
    pub(super) debugging_sni: Option<Vec<u8>>,
    pub(super) google_connection_options: Option<Vec<u32>>,
    pub(super) custom_parameters: BTreeMap<u64, Vec<u8>>,
}

impl PartialEq for TransportParameters {
    fn eq(&self, rhs: &TransportParameters) -> bool {
        self.server == rhs.server
            && self.version_information == rhs.version_information
            && self.original_destination_connection_id == rhs.original_destination_connection_id
            && self.max_idle_timeout_ms.value == rhs.max_idle_timeout_ms.value
            && self.stateless_reset_token == rhs.stateless_reset_token
            && self.max_udp_payload_size.value == rhs.max_udp_payload_size.value
            && self.initial_max_data.value == rhs.initial_max_data.value
            && self.initial_max_stream_data_bidi_local.value == rhs.initial_max_stream_data_bidi_local.value
            && self.initial_max_stream_data_bidi_remote.value == rhs.initial_max_stream_data_bidi_remote.value
            && self.initial_max_stream_data_uni.value == rhs.initial_max_stream_data_uni.value
            && self.initial_max_streams_bidi.value == rhs.initial_max_streams_bidi.value
            && self.initial_max_streams_uni.value == rhs.initial_max_streams_uni.value
            && self.ack_delay_exponent.value == rhs.ack_delay_exponent.value
            && self.max_ack_delay.value == rhs.max_ack_delay.value
            && self.min_ack_delay_us_draft10 == rhs.min_ack_delay_us_draft10
            && self.disable_active_migration == rhs.disable_active_migration
            && self.active_connection_id_limit.value == rhs.active_connection_id_limit.value
            && self.initial_source_connection_id == rhs.initial_source_connection_id
            && self.retry_source_connection_id == rhs.retry_source_connection_id
            && self.max_datagram_frame_size.value == rhs.max_datagram_frame_size.value
            && self.reliable_stream_reset == rhs.reliable_stream_reset
            && self.scone_supported == rhs.scone_supported
            && self.initial_round_trip_time_us.value == rhs.initial_round_trip_time_us.value
            && self.discard_length == rhs.discard_length
            && self.google_handshake_message == rhs.google_handshake_message
            && self.debugging_sni == rhs.debugging_sni
            && self.google_connection_options == rhs.google_connection_options
            && self.custom_parameters == rhs.custom_parameters
            && self.preferred_address == rhs.preferred_address
    }
}

impl TransportParameters {
    pub(super) fn new(server: bool) -> TransportParameters {
        TransportParameters {
            server,
            max_idle_timeout_ms: IntegerParameter::new(TP_MAX_IDLE_TIMEOUT),
            max_udp_payload_size: IntegerParameter::new_bounded(
                TP_MAX_PACKET_SIZE,
                DEFAULT_MAX_PACKET_SIZE_TRANSPORT_PARAM,
                MIN_MAX_PACKET_SIZE_TRANSPORT_PARAM,
                MAX_VAR_INT,
            ),
            initial_max_data: IntegerParameter::new(TP_INITIAL_MAX_DATA),
            initial_max_stream_data_bidi_local: IntegerParameter::new(TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL),
            initial_max_stream_data_bidi_remote: IntegerParameter::new(TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE),
            initial_max_stream_data_uni: IntegerParameter::new(TP_INITIAL_MAX_STREAM_DATA_UNI),
            initial_max_streams_bidi: IntegerParameter::new(TP_INITIAL_MAX_STREAMS_BIDI),
            initial_max_streams_uni: IntegerParameter::new(TP_INITIAL_MAX_STREAMS_UNI),
            ack_delay_exponent: IntegerParameter::new_bounded(
                TP_ACK_DELAY_EXPONENT,
                DEFAULT_ACK_DELAY_EXPONENT_TRANSPORT_PARAM,
                0,
                MAX_ACK_DELAY_EXPONENT_TRANSPORT_PARAM,
            ),
            max_ack_delay: IntegerParameter::new_bounded(
                TP_MAX_ACK_DELAY,
                DEFAULT_MAX_ACK_DELAY_TRANSPORT_PARAM,
                0,
                MAX_MAX_ACK_DELAY_TRANSPORT_PARAM,
            ),
            active_connection_id_limit: IntegerParameter::new_bounded(
                TP_ACTIVE_CONNECTION_ID_LIMIT,
                DEFAULT_ACTIVE_CONNECTION_ID_LIMIT_TRANSPORT_PARAM,
                MIN_ACTIVE_CONNECTION_ID_LIMIT_TRANSPORT_PARAM,
                MAX_VAR_INT,
            ),
            max_datagram_frame_size: IntegerParameter::new(TP_MAX_DATAGRAM_FRAME_SIZE),
            initial_round_trip_time_us: IntegerParameter::new(TP_INITIAL_ROUND_TRIP_TIME),
            discard_length: -1,
            ..Default::default()
        }
    }

    pub(super) fn are_valid(&self) -> Result<(), QuicError> {
        let fail = |message: &str| Err(QuicError::new(message));
        if !self.server && !self.stateless_reset_token.is_empty() {
            return fail("Client cannot send stateless reset token");
        }
        if !self.server && self.original_destination_connection_id.is_some() {
            return fail("Client cannot send original_destination_connection_id");
        }
        let n = self.stateless_reset_token.len();
        if n != 0 && n != STATELESS_RESET_TOKEN_LENGTH {
            return Err(QuicError::new(format!("Stateless reset token has bad length {n}")));
        }
        if !self.server && self.preferred_address.is_some() {
            return fail("Client cannot send preferred address");
        }
        if !self.server && self.retry_source_connection_id.is_some() {
            return fail("Client cannot send retry_source_connection_id");
        }
        for &id in self.custom_parameters.keys() {
            if transport_parameter_id_is_known(id) {
                return Err(QuicError::new(format!(
                    "Using custom_parameters with known ID {} is not allowed",
                    transport_parameter_id_to_string(id)
                )));
            }
        }
        if self.server && self.google_handshake_message.is_some() {
            return fail("Server cannot send google_handshake_message");
        }
        if self.server && self.debugging_sni.is_some() {
            return fail("Server cannot send debugging_sni");
        }
        if self.server && self.initial_round_trip_time_us.value > 0 {
            return fail("Server cannot send initial round trip time");
        }
        if self
            .min_ack_delay_us_draft10
            .is_some_and(|delay| delay > self.max_ack_delay.value.wrapping_mul(NUM_MICROS_PER_MILLI as u64))
        {
            return fail("min_ack_delay cannot be larger than max_ack_delay");
        }
        if let Some(version_information) = &self.version_information {
            let chosen_version = version_information.chosen_version;
            if chosen_version == 0 {
                return fail("Invalid chosen version");
            }
            if !self.server && !version_information.other_versions.contains(&chosen_version) {
                return fail("Client chosen version not in other versions");
            }
        }
        let ok = self.max_idle_timeout_ms.is_valid()
            && self.max_udp_payload_size.is_valid()
            && self.initial_max_data.is_valid()
            && self.initial_max_stream_data_bidi_local.is_valid()
            && self.initial_max_stream_data_bidi_remote.is_valid()
            && self.initial_max_stream_data_uni.is_valid()
            && self.initial_max_streams_bidi.is_valid()
            && self.initial_max_streams_uni.is_valid()
            && self.ack_delay_exponent.is_valid()
            && self.max_ack_delay.is_valid()
            && self.active_connection_id_limit.is_valid()
            && self.max_datagram_frame_size.is_valid()
            && self.initial_round_trip_time_us.is_valid();
        if !ok {
            return Err(QuicError::new(format!("Invalid transport parameters {self}")));
        }
        Ok(())
    }
}

pub(super) const KNOWN_PARAMETER_IDS: [u64; 27] = [
    TP_ORIGINAL_DESTINATION_CONNECTION_ID,
    TP_MAX_IDLE_TIMEOUT,
    TP_STATELESS_RESET_TOKEN,
    TP_MAX_PACKET_SIZE,
    TP_INITIAL_MAX_DATA,
    TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
    TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
    TP_INITIAL_MAX_STREAM_DATA_UNI,
    TP_INITIAL_MAX_STREAMS_BIDI,
    TP_INITIAL_MAX_STREAMS_UNI,
    TP_ACK_DELAY_EXPONENT,
    TP_MAX_ACK_DELAY,
    TP_MIN_ACK_DELAY_DRAFT10,
    TP_ACTIVE_CONNECTION_ID_LIMIT,
    TP_MAX_DATAGRAM_FRAME_SIZE,
    TP_RELIABLE_STREAM_RESET,
    TP_DISCARD,
    TP_SCONE_SUPPORTED,
    TP_GOOGLE_HANDSHAKE_MESSAGE,
    TP_DEBUGGING_SNI,
    TP_INITIAL_ROUND_TRIP_TIME,
    TP_DISABLE_ACTIVE_MIGRATION,
    TP_PREFERRED_ADDRESS,
    TP_INITIAL_SOURCE_CONNECTION_ID,
    TP_RETRY_SOURCE_CONNECTION_ID,
    TP_GOOGLE_CONNECTION_OPTIONS,
    TP_VERSION_INFORMATION,
];

fn write_string_tlv(writer: &mut QuicDataWriter<'_>, param_id: u64, value: &[u8]) -> bool {
    writer.write_var_int62(param_id) && writer.write_string_piece_var_int62(value)
}

pub(super) fn serialize_transport_parameters(
    r#in: &TransportParameters,
    random: &QuicheRandom,
) -> Result<Vec<u8>, QuicError> {
    r#in.are_valid()?;

    let mut custom_parameters = BTreeMap::new();
    for (&id, value) in &r#in.custom_parameters {
        if id % 31 == 27 {
            return Err(QuicError::new("quic: custom_parameters cannot contain a GREASE ID"));
        }
        custom_parameters.insert(id, value.clone());
    }

    const MAX_GREASE_LENGTH: usize = 16;
    const TYPE_AND_VALUE_LENGTH: usize = 2 * 8;
    const INTEGER_PARAMETER_LENGTH: usize = TYPE_AND_VALUE_LENGTH + 8;
    const STATELESS_RESET_PARAMETER_LENGTH: usize = TYPE_AND_VALUE_LENGTH + 16;
    const CONNECTION_ID_PARAMETER_LENGTH: usize = TYPE_AND_VALUE_LENGTH + 255;
    const PREFERRED_ADDRESS_PARAMETER_LENGTH: usize = TYPE_AND_VALUE_LENGTH + 4 + 2 + 16 + 1 + 255 + 16;
    const KNOWN_TRANSPORT_PARAM_LENGTH: usize = 3 * CONNECTION_ID_PARAMETER_LENGTH
        + 14 * INTEGER_PARAMETER_LENGTH
        + STATELESS_RESET_PARAMETER_LENGTH
        + PREFERRED_ADDRESS_PARAMETER_LENGTH
        + 8 * TYPE_AND_VALUE_LENGTH;
    let mut parameter_ids = KNOWN_PARAMETER_IDS.to_vec();

    let mut max_transport_param_length = KNOWN_TRANSPORT_PARAM_LENGTH;
    if let Some(options) = &r#in.google_connection_options {
        max_transport_param_length += options.len() * 4;
    }
    if let Some(version_information) = &r#in.version_information {
        max_transport_param_length += 4 + (version_information.other_versions.len() + 1) * 4;
    }
    if r#in.discard_length >= 0 {
        max_transport_param_length += r#in.discard_length as usize;
    }
    if let Some(message) = &r#in.google_handshake_message {
        max_transport_param_length += message.len();
    }
    if let Some(sni) = &r#in.debugging_sni {
        max_transport_param_length += sni.len();
    }

    let mut grease_id64 = random.rand_uint64()?;
    grease_id64 %= (1 << 62) - 31;
    let grease_id = (grease_id64 / 31) * 31 + 27;
    let grease_length = random.rand_uint64()? as usize % MAX_GREASE_LENGTH;
    let mut grease_contents = vec![0u8; grease_length];
    random.rand_bytes(&mut grease_contents)?;
    custom_parameters.insert(grease_id, grease_contents);

    // The extra IDs are sorted, which keeps the input to the shuffle
    // reproducible when a test supplies a fixed RNG.
    for (&id, value) in &custom_parameters {
        max_transport_param_length += TYPE_AND_VALUE_LENGTH + value.len();
        parameter_ids.push(id);
    }
    for i in (1..parameter_ids.len()).rev() {
        let j = (random.insecure_rand_uint64() % (i as u64 + 1)) as usize;
        parameter_ids.swap(i, j);
    }

    let mut buffer = vec![0u8; max_transport_param_length];
    let mut writer = QuicDataWriter::new(&mut buffer);
    let w = &mut writer;
    for parameter_id in parameter_ids {
        let ok = match parameter_id {
            TP_ORIGINAL_DESTINATION_CONNECTION_ID => r#in
                .original_destination_connection_id
                .as_ref()
                .is_none_or(|id| write_string_tlv(w, parameter_id, id.data())),
            TP_MAX_IDLE_TIMEOUT => r#in.max_idle_timeout_ms.write(w),
            TP_STATELESS_RESET_TOKEN => {
                r#in.stateless_reset_token.is_empty() || write_string_tlv(w, parameter_id, &r#in.stateless_reset_token)
            }
            TP_MAX_PACKET_SIZE => r#in.max_udp_payload_size.write(w),
            TP_INITIAL_MAX_DATA => r#in.initial_max_data.write(w),
            TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => r#in.initial_max_stream_data_bidi_local.write(w),
            TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => r#in.initial_max_stream_data_bidi_remote.write(w),
            TP_INITIAL_MAX_STREAM_DATA_UNI => r#in.initial_max_stream_data_uni.write(w),
            TP_INITIAL_MAX_STREAMS_BIDI => r#in.initial_max_streams_bidi.write(w),
            TP_INITIAL_MAX_STREAMS_UNI => r#in.initial_max_streams_uni.write(w),
            TP_ACK_DELAY_EXPONENT => r#in.ack_delay_exponent.write(w),
            TP_MAX_ACK_DELAY => r#in.max_ack_delay.write(w),
            TP_MIN_ACK_DELAY_DRAFT10 => {
                r#in.min_ack_delay_us_draft10.is_none_or(|delay| write_integer_tlv(w, parameter_id, delay))
            }
            TP_ACTIVE_CONNECTION_ID_LIMIT => r#in.active_connection_id_limit.write(w),
            TP_MAX_DATAGRAM_FRAME_SIZE => r#in.max_datagram_frame_size.write(w),
            TP_DISCARD => {
                r#in.discard_length < 0
                    || write_string_tlv(w, parameter_id, &vec![0u8; r#in.discard_length as usize])
            }
            TP_GOOGLE_HANDSHAKE_MESSAGE => r#in
                .google_handshake_message
                .as_ref()
                .is_none_or(|message| write_string_tlv(w, parameter_id, message)),
            TP_DEBUGGING_SNI => r#in
                .debugging_sni
                .as_ref()
                .is_none_or(|sni| write_string_tlv(w, parameter_id, &obfuscate_sni(sni))),
            TP_INITIAL_ROUND_TRIP_TIME => r#in.initial_round_trip_time_us.write(w),
            TP_DISABLE_ACTIVE_MIGRATION => {
                !r#in.disable_active_migration || w.write_var_int62(parameter_id) && w.write_var_int62(0)
            }
            TP_RELIABLE_STREAM_RESET => {
                !r#in.reliable_stream_reset || w.write_var_int62(parameter_id) && w.write_var_int62(0)
            }
            TP_SCONE_SUPPORTED => !r#in.scone_supported || w.write_var_int62(parameter_id) && w.write_var_int62(0),
            TP_PREFERRED_ADDRESS => r#in.preferred_address.as_ref().is_none_or(|address| {
                let preferred_address_length = (address.ipv4_address.len()
                    + 2
                    + address.ipv6_address.len()
                    + 2
                    + 1
                    + address.connection_id.len()
                    + address.stateless_reset_token.len()) as u64;
                w.write_var_int62(TP_PREFERRED_ADDRESS)
                    && w.write_var_int62(preferred_address_length)
                    && w.write_bytes(&address.ipv4_address)
                    && w.write_uint16(address.ipv4_port)
                    && w.write_bytes(&address.ipv6_address)
                    && w.write_uint16(address.ipv6_port)
                    && w.write_length_prefixed_connection_id(&address.connection_id)
                    && w.write_bytes(&address.stateless_reset_token)
            }),
            TP_INITIAL_SOURCE_CONNECTION_ID => r#in
                .initial_source_connection_id
                .as_ref()
                .is_none_or(|id| write_string_tlv(w, parameter_id, id.data())),
            TP_RETRY_SOURCE_CONNECTION_ID => r#in
                .retry_source_connection_id
                .as_ref()
                .is_none_or(|id| write_string_tlv(w, parameter_id, id.data())),
            TP_GOOGLE_CONNECTION_OPTIONS => r#in.google_connection_options.as_ref().is_none_or(|options| {
                let connection_options_length = options.len() as u64 * 4;
                w.write_var_int62(TP_GOOGLE_CONNECTION_OPTIONS)
                    && w.write_var_int62(connection_options_length)
                    && options.iter().all(|&connection_option| w.write_tag(connection_option))
            }),
            TP_VERSION_INFORMATION => match &r#in.version_information {
                None => true,
                Some(version_information) => {
                    let mut other_versions = version_information.other_versions.clone();
                    let grease_index =
                        (random.insecure_rand_uint64() % (other_versions.len() as u64 + 1)) as usize;
                    let version_label =
                        create_random_version_label_for_negotiation(&mut **random.secure.borrow_mut())?;
                    other_versions.insert(grease_index, version_label);
                    let version_information_length = 4 + 4 * other_versions.len() as u64;
                    w.write_var_int62(TP_VERSION_INFORMATION)
                        && w.write_var_int62(version_information_length)
                        && w.write_uint32(version_information.chosen_version)
                        && other_versions.iter().all(|&version_label| w.write_uint32(version_label))
                }
            },
            _ => write_string_tlv(w, parameter_id, &custom_parameters[&parameter_id]),
        };
        if !ok {
            return Err(QuicError::new(format!(
                "quic: failed to write {}",
                transport_parameter_id_to_string(parameter_id)
            )));
        }
    }
    let length = writer.length();
    buffer.truncate(length);
    Ok(buffer)
}

/// ParseTransportParameters decodes a wire image sent by the specified peer.
pub fn parse_transport_parameters(r#in: &[u8], server: bool) -> Result<TransportParameters, QuicError> {
    let fail = |message: &str| Err(QuicError::new(message));
    let mut out = TransportParameters::new(server);
    let mut reader = QuicDataReader::new(r#in);
    while !reader.is_done_reading() {
        let mut param_id = 0;
        if !reader.read_var_int62(&mut param_id) {
            return fail("Failed to parse transport parameter ID");
        }
        let mut value: &[u8] = &[];
        if !reader.read_string_piece_var_int62(&mut value) {
            return Err(QuicError::new(format!(
                "Failed to read length and value of transport parameter {}",
                transport_parameter_id_to_string(param_id)
            )));
        }
        let mut value_reader = QuicDataReader::new(value);
        let r = &mut value_reader;
        match param_id {
            TP_ORIGINAL_DESTINATION_CONNECTION_ID => read_connection_id_parameter(
                r,
                "original_destination_connection_id",
                &mut out.original_destination_connection_id,
            )?,
            TP_MAX_IDLE_TIMEOUT => out.max_idle_timeout_ms.read(r)?,
            TP_STATELESS_RESET_TOKEN => {
                if !out.stateless_reset_token.is_empty() {
                    return fail("Received a second stateless_reset_token");
                }
                let stateless_reset_token = r.read_remaining_payload();
                if stateless_reset_token.len() != STATELESS_RESET_TOKEN_LENGTH {
                    return Err(QuicError::new(format!(
                        "Received stateless_reset_token of invalid length {}",
                        stateless_reset_token.len()
                    )));
                }
                out.stateless_reset_token = stateless_reset_token.to_vec();
            }
            TP_MAX_PACKET_SIZE => out.max_udp_payload_size.read(r)?,
            TP_INITIAL_MAX_DATA => out.initial_max_data.read(r)?,
            TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => out.initial_max_stream_data_bidi_local.read(r)?,
            TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => out.initial_max_stream_data_bidi_remote.read(r)?,
            TP_INITIAL_MAX_STREAM_DATA_UNI => out.initial_max_stream_data_uni.read(r)?,
            TP_INITIAL_MAX_STREAMS_BIDI => out.initial_max_streams_bidi.read(r)?,
            TP_INITIAL_MAX_STREAMS_UNI => out.initial_max_streams_uni.read(r)?,
            TP_ACK_DELAY_EXPONENT => out.ack_delay_exponent.read(r)?,
            TP_MAX_ACK_DELAY => out.max_ack_delay.read(r)?,
            TP_DISABLE_ACTIVE_MIGRATION => {
                if out.disable_active_migration {
                    return fail("Received a second disable_active_migration");
                }
                out.disable_active_migration = true;
            }
            TP_PREFERRED_ADDRESS => {
                let mut preferred_address = PreferredAddress::default();
                if !r.read_bytes(&mut preferred_address.ipv4_address)
                    || !r.read_uint16(&mut preferred_address.ipv4_port)
                    || !r.read_bytes(&mut preferred_address.ipv6_address)
                    || !r.read_uint16(&mut preferred_address.ipv6_port)
                    || !r.read_length_prefixed_connection_id(&mut preferred_address.connection_id)
                    || !r.read_bytes(&mut preferred_address.stateless_reset_token)
                {
                    return fail("Failed to read preferred_address");
                }
                if !is_connection_id_valid_for_version(
                    &preferred_address.connection_id,
                    SUPPORTED_QUIC_VERSION_FOR_PROXYING,
                ) {
                    return Err(QuicError::new(format!(
                        "Received invalid preferred_address connection ID {preferred_address}"
                    )));
                }
                out.preferred_address = Some(preferred_address);
            }
            TP_ACTIVE_CONNECTION_ID_LIMIT => out.active_connection_id_limit.read(r)?,
            TP_INITIAL_SOURCE_CONNECTION_ID => read_connection_id_parameter(
                r,
                "initial_source_connection_id",
                &mut out.initial_source_connection_id,
            )?,
            TP_RETRY_SOURCE_CONNECTION_ID => {
                read_connection_id_parameter(r, "retry_source_connection_id", &mut out.retry_source_connection_id)?
            }
            TP_MAX_DATAGRAM_FRAME_SIZE => out.max_datagram_frame_size.read(r)?,
            TP_DISCARD => out.discard_length = r.read_remaining_payload().len() as i32,
            TP_GOOGLE_HANDSHAKE_MESSAGE => {
                if out.google_handshake_message.is_some() {
                    return fail("Received a second google_handshake_message");
                }
                out.google_handshake_message = Some(r.read_remaining_payload().to_vec());
            }
            TP_DEBUGGING_SNI => {
                if out.debugging_sni.is_some() {
                    return fail("Received a second debugging_sni");
                }
                out.debugging_sni = Some(obfuscate_sni(r.read_remaining_payload()));
            }
            TP_INITIAL_ROUND_TRIP_TIME => out.initial_round_trip_time_us.read(r)?,
            TP_RELIABLE_STREAM_RESET => {
                if out.reliable_stream_reset {
                    return fail("Received a second reliable_stream_reset");
                }
                out.reliable_stream_reset = true;
            }
            TP_SCONE_SUPPORTED => {
                if out.scone_supported {
                    return fail("Received a second scone_supported");
                }
                out.scone_supported = true;
            }
            TP_GOOGLE_CONNECTION_OPTIONS => {
                if out.google_connection_options.is_some() {
                    return fail("Received a second google_connection_options");
                }
                let mut options = Vec::with_capacity(r.bytes_remaining() / 4);
                while !r.is_done_reading() {
                    let mut connection_option = 0;
                    if !r.read_tag(&mut connection_option) {
                        return fail("Failed to read a google_connection_options");
                    }
                    options.push(connection_option);
                }
                out.google_connection_options = Some(options);
            }
            TP_VERSION_INFORMATION => {
                if out.version_information.is_some() {
                    return fail("Received a second version_information");
                }
                let mut version_information = VersionInformation::default();
                if !r.read_uint32(&mut version_information.chosen_version) {
                    return fail("Failed to read chosen version");
                }
                while !r.is_done_reading() {
                    let mut other_version = 0;
                    if !r.read_uint32(&mut other_version) {
                        return fail("Failed to parse other version");
                    }
                    version_information.other_versions.push(other_version);
                }
                out.version_information = Some(version_information);
            }
            TP_MIN_ACK_DELAY_DRAFT10 => {
                if out.min_ack_delay_us_draft10.is_some() {
                    return fail("Received a second min_ack_delay_us_draft10");
                }
                let mut delay_value = 0;
                read_integer_value(r, TP_MIN_ACK_DELAY_DRAFT10, &mut delay_value)?;
                out.min_ack_delay_us_draft10 = Some(delay_value);
            }
            _ => {
                if out.custom_parameters.contains_key(&param_id) {
                    return Err(QuicError::new(format!(
                        "Received a second unknown parameter{}",
                        transport_parameter_id_to_string(param_id)
                    )));
                }
                out.custom_parameters.insert(param_id, r.read_remaining_payload().to_vec());
            }
        }
        if !value_reader.is_done_reading() {
            return Err(QuicError::new(format!(
                "Received unexpected {} bytes after parsing {}",
                value_reader.bytes_remaining(),
                transport_parameter_id_to_string(param_id)
            )));
        }
    }
    out.are_valid()?;
    Ok(out)
}

/// The three connection ID parameters are parsed in the same way.
fn read_connection_id_parameter(
    value_reader: &mut QuicDataReader<'_>,
    name: &str,
    out: &mut Option<ConnectionID>,
) -> Result<(), QuicError> {
    if out.is_some() {
        return Err(QuicError::new(format!("Received a second {name}")));
    }
    let connection_id_length = value_reader.bytes_remaining();
    if !is_connection_id_length_valid_for_version(connection_id_length, SUPPORTED_QUIC_VERSION_FOR_PROXYING) {
        return Err(QuicError::new(format!("Received {name} of invalid length {connection_id_length}")));
    }
    let mut connection_id = ConnectionID::default();
    if !value_reader.read_connection_id(&mut connection_id, connection_id_length as u8) {
        return Err(QuicError::new(format!("Failed to read {name}")));
    }
    *out = Some(connection_id);
    Ok(())
}

pub(super) fn degrease_transport_parameters(parameters: &mut TransportParameters) {
    parameters.custom_parameters.retain(|id, _| id % 31 != 27);
    if let Some(v) = &mut parameters.version_information {
        v.other_versions.retain(|version| version & RESERVED_VERSION_MASK != RESERVED_VERSION_BITS);
    }
}
