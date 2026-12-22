// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_packets.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) const DEFAULT_LONG_HEADER_LENGTH_LENGTH: u8 = 2;

pub(super) fn get_included_connection_id_length(id: &ConnectionID, included: ConnectionIDIncluded) -> usize {
    if included == ConnectionIDIncluded::ConnectionIDPresent {
        return id.len();
    }
    0
}

/// The proxy is always the client. The server sends its own connection ID as
/// source, and the client's as destination.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct PacketHeader {
    pub(super) destination_connection_id: ConnectionID,
    pub(super) possible_stateless_reset_token: [u8; STATELESS_RESET_TOKEN_LENGTH],
    pub(super) packet_number: u64,
    pub(super) packet_number_length: u8,
    pub(super) form: PacketHeaderFormat,
    pub(super) type_byte: u8,
    pub(super) destination_connection_id_included: ConnectionIDIncluded,
    pub(super) source_connection_id_included: ConnectionIDIncluded,
    pub(super) version_flag: bool,
    pub(super) has_possible_stateless_reset_token: bool,
    pub(super) spin_bit: bool,
    pub(super) version: ParsedQuicVersion,
    pub(super) source_connection_id: ConnectionID,
    pub(super) remaining_packet_length: u64,
    pub(super) retry_token: Vec<u8>,
    pub(super) long_packet_type: QuicLongHeaderType,
    pub(super) length_length: u8,
    pub(super) retry_token_length_length: u8,
}

impl PacketHeader {
    pub(super) fn new() -> PacketHeader {
        PacketHeader {
            packet_number: NO_PACKET_NUMBER,
            packet_number_length: 4,
            form: PacketHeaderFormat::GoogleQuicQ043Packet,
            destination_connection_id_included: ConnectionIDIncluded::ConnectionIDPresent,
            source_connection_id_included: ConnectionIDIncluded::ConnectionIDAbsent,
            version: VERSION_UNSUPPORTED,
            long_packet_type: QuicLongHeaderType::InitialPacket,
            ..Default::default()
        }
    }

    pub(super) fn get_server_connection_id_as_recipient(&self) -> &ConnectionID {
        &self.source_connection_id
    }

    pub(super) fn get_client_connection_id_as_recipient(&self) -> &ConnectionID {
        &self.destination_connection_id
    }

    pub(super) fn get_included_destination_connection_id_length(&self) -> usize {
        get_included_connection_id_length(&self.destination_connection_id, self.destination_connection_id_included)
    }

    pub(super) fn get_included_source_connection_id_length(&self) -> usize {
        get_included_connection_id_length(&self.source_connection_id, self.source_connection_id_included)
    }

    pub(super) fn get_packet_header_size(&self) -> usize {
        get_packet_header_size(
            self.get_included_destination_connection_id_length(),
            self.get_included_source_connection_id_length(),
            self.version_flag,
            self.packet_number_length,
            self.retry_token_length_length,
            self.retry_token.len(),
            self.length_length,
        )
    }
}

pub(super) fn get_packet_header_size(
    destination_connection_id_length: usize,
    source_connection_id_length: usize,
    include_version: bool,
    packet_number_length: u8,
    retry_token_length_length: u8,
    retry_token_length: usize,
    length_length: u8,
) -> usize {
    if include_version {
        let mut size = PACKET_HEADER_TYPE_SIZE
            + CONNECTION_ID_LENGTH_SIZE
            + destination_connection_id_length
            + source_connection_id_length
            + packet_number_length as usize
            + QUIC_VERSION_SIZE;
        size += CONNECTION_ID_LENGTH_SIZE;
        size += retry_token_length_length as usize + retry_token_length + length_length as usize;
        return size;
    }
    PACKET_HEADER_TYPE_SIZE + destination_connection_id_length + packet_number_length as usize
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct VersionNegotiationPacket {
    pub(super) connection_id: ConnectionID,
    pub(super) versions: Vec<ParsedQuicVersion>,
}

/// SerializedPacket owns its datagram buffer, which moves on to the coalesced
/// packet, the queue of buffered packets or the writer. encrypted_length stays
/// behind for the accounting that follows. Only the retransmittable frame
/// offsets transfer to the unacked packet map.
#[derive(Clone, Debug, Default)]
pub(super) struct SerializedPacket {
    pub(super) encrypted_buffer: Vec<u8>,
    /// Zero until the packet has been serialized.
    pub(super) encrypted_length: usize,
    pub(super) retransmittable_frames: Vec<FrameRecord>,
    /// Only Initial packets need full non-retransmittable frames for
    /// serialization a second time during datagram coalescing.
    pub(super) nonretransmittable_frames: Vec<QuicFrame<'static>>,
    pub(super) has_crypto_handshake: bool,
    pub(super) packet_number: u64,
    pub(super) packet_number_length: u8,
    pub(super) encryption_level: EncryptionLevel,
    pub(super) has_ack: bool,
    pub(super) has_ack_ecn: bool,
    pub(super) transmission_type: TransmissionType,
    pub(super) largest_acked: u64,
    pub(super) has_ack_frequency: bool,
    pub(super) has_datagram: bool,
    pub(super) fate: SerializedPacketFate,
    pub(super) bytes_not_retransmitted: u64,
}

impl SerializedPacket {
    /// The IETF client does not write STOP_WAITING. The buffer carries its
    /// length, including the AEAD tag.
    pub(super) fn new(number: u64, packet_number_length: u8, encrypted: Vec<u8>, has_ack: bool) -> SerializedPacket {
        SerializedPacket {
            encrypted_length: encrypted.len(),
            encrypted_buffer: encrypted,
            retransmittable_frames: Vec::new(),
            nonretransmittable_frames: Vec::new(),
            has_crypto_handshake: false,
            packet_number: number,
            packet_number_length,
            encryption_level: EncryptionLevel::Initial,
            has_ack,
            has_ack_ecn: false,
            transmission_type: TransmissionType::NotRetransmission,
            largest_acked: NO_PACKET_NUMBER,
            has_ack_frequency: false,
            has_datagram: false,
            fate: SerializedPacketFate::SendToWriter,
            bytes_not_retransmitted: 0,
        }
    }
}

/// Coalescing calls CopySerializedPacket with copy_buffer=false. Preserve
/// the Initial header and frame values, including a private ACK snapshot,
/// while retaining the encrypted buffer only for its length. `frames` keeps
/// the retransmittable ones; the others are in `nonretransmittable_frames`.
pub(super) fn copy_serialized_packet(packet: &PacketBuilder) -> PacketBuilder {
    let mut c = packet.clone();
    c.frames.retain(|frame| is_retransmittable_frame(frame.typ));
    c.delegate = None;
    c
}
