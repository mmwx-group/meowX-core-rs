// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_utils.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) fn retransmission_type_to_packet_state(typ: TransmissionType) -> SentPacketState {
    match typ {
        TransmissionType::AllZeroRTTRetransmission => SentPacketState::Unackable,
        TransmissionType::HandshakeRetransmission => SentPacketState::HandshakeRetransmitted,
        TransmissionType::LossRetransmission => SentPacketState::PacketLost,
        TransmissionType::PtoRetransmission => SentPacketState::PtoRetransmitted,
        TransmissionType::PathRetransmission => SentPacketState::NotContributingRTT,
        TransmissionType::AllInitialRetransmission => SentPacketState::Unackable,
        TransmissionType::NotRetransmission => SentPacketState::Unackable,
    }
}

pub(super) fn is_ackable(state: SentPacketState) -> bool {
    state != SentPacketState::NeverSent && state != SentPacketState::PacketAcked && state != SentPacketState::Unackable
}

/// Internal frame types are the on-wire IETF codes. All four ACK wire
/// types represent the same QUICHE ACK_FRAME. STOP_WAITING and legacy
/// MTU_DISCOVERY are not sent on this connection.
pub(super) fn is_retransmittable_frame(frame_type: u64) -> bool {
    !matches!(
        frame_type,
        F_ACK
            | F_ACK_ECN
            | F_ACK_RECEIVE_TIMESTAMPS
            | F_ACK_RECEIVE_TIMESTAMPS_ECN
            | F_PADDING
            | F_PATH_CHALLENGE
            | F_PATH_RESPONSE
            | F_IMMEDIATE_ACK
    )
}

pub(super) fn is_handshake_frame(frame: &QuicFrame) -> bool {
    frame.typ == F_CRYPTO
}

// Stream IDs below use IETF QUIC from the client's perspective.
pub(super) fn is_client_initiated_stream_id(id: u32) -> bool {
    if id == INVALID_STREAM_ID {
        return false;
    }
    id % 2 == 0
}

pub(super) fn is_server_initiated_stream_id(id: u32) -> bool {
    if id == INVALID_STREAM_ID {
        return false;
    }
    id % 2 != 0
}

pub(super) fn is_outgoing_stream_id(id: u32) -> bool {
    !is_server_initiated_stream_id(id)
}

pub(super) fn is_bidirectional_stream_id(id: u32) -> bool {
    id % 4 < 2
}

pub(super) fn get_stream_type(id: u32, peer_initiated: bool) -> StreamType {
    if is_bidirectional_stream_id(id) {
        return StreamType::Bidirectional;
    }
    if peer_initiated {
        return StreamType::ReadUnidirectional;
    }
    StreamType::WriteUnidirectional
}

pub(super) fn is_connection_id_length_valid_for_version(
    connection_id_length: usize,
    transport_version: ParsedQuicVersion,
) -> bool {
    if connection_id_length > 255 {
        return false;
    }
    if transport_version == VERSION_UNSUPPORTED || transport_version == VERSION_RESERVED_FOR_NEGOTIATION {
        return true;
    }
    if !transport_version.is_ietf_quic() {
        return connection_id_length == DEFAULT_CONNECTION_ID_LENGTH;
    }
    connection_id_length <= MAX_CONNECTION_ID_LENGTH
}

pub(super) fn is_connection_id_valid_for_version(id: &ConnectionID, transport_version: ParsedQuicVersion) -> bool {
    is_connection_id_length_valid_for_version(id.len(), transport_version)
}

pub(super) fn get_packet_number_space(level: EncryptionLevel) -> PacketNumberSpace {
    match level {
        EncryptionLevel::Initial => PacketNumberSpace::InitialData,
        EncryptionLevel::Handshake => PacketNumberSpace::HandshakeData,
        EncryptionLevel::EarlyData | EncryptionLevel::Application => PacketNumberSpace::ApplicationData,
        EncryptionLevel::LevelCount => PacketNumberSpace::SpaceCount,
    }
}

pub(super) fn get_encryption_level_to_send_ack_of_space(space: PacketNumberSpace) -> EncryptionLevel {
    match space {
        PacketNumberSpace::InitialData => EncryptionLevel::Initial,
        PacketNumberSpace::HandshakeData => EncryptionLevel::Handshake,
        PacketNumberSpace::ApplicationData => EncryptionLevel::Application,
        PacketNumberSpace::SpaceCount => EncryptionLevel::LevelCount,
    }
}
