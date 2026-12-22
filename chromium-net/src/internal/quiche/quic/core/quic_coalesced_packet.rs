// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_coalesced_packet.cc and quic_packet_creator.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// Each connected socket has one path, fixed ECN and a fixed flow label.
/// A datagram can contain one packet per encryption level. An Initial must
/// retain its frame list so that it can absorb padding at flush time.
///
/// Go writes the packets into a buffer borrowed from the socket writer. Here
/// each packet owns its ciphertext and moves it onwards.
#[derive(Default)]
pub(super) struct CoalescedPacket {
    pub(super) length: u16,
    pub(super) limit: u16,
    pub(super) encrypted_buffers: [Vec<u8>; LEVEL_COUNT],
    pub(super) transmission_types: [TransmissionType; LEVEL_COUNT],
    pub(super) initial_packet: Option<Box<PacketBuilder>>,

    pub(super) minimum: usize,
    /// The sealed datagram when the handshake has ended and no coalescing is
    /// needed. It goes to the writer when the flusher ends.
    pub(super) direct: Option<Vec<u8>>,
}

impl CoalescedPacket {
    /// SetSoftMaxPacketLength uses the previous packet header. After an
    /// encryption-level change a shorter header may still fit. Without a
    /// soft limit, STREAM data uses the full packet size.
    pub(super) fn packet_length_limit(&self, creator: &PacketCreator, level: EncryptionLevel) -> Option<usize> {
        let remaining = (self.limit - self.length) as usize;
        if remaining >= self.minimum || level == EncryptionLevel::Initial || level == EncryptionLevel::Handshake
        {
            return Some(remaining);
        }
        let n = creator.packet_number_length.get();
        let header = creator.fill_packet_header(level, n);
        if creator.framer.get_max_plaintext_size(remaining)
            < header.get_packet_header_size() + min_plaintext_packet_size(n)
        {
            return None;
        }
        Some(self.limit as usize)
    }

    /// SetSoftMaxPacketLength latches the previous upper bound only when
    /// another packet can fit. The builder is recreated at each level.
    pub(super) fn has_soft_max_packet_length(&self) -> bool {
        self.minimum != 0 && (self.limit - self.length) as usize >= self.minimum
    }

    pub(super) fn maybe_coalesce_packet(&mut self, packet: &PacketBuilder, current_max_packet_length: u16) -> bool {
        let encrypted = &packet.encrypted_buffer;
        if encrypted.is_empty() {
            return true;
        }
        let level = packet.encryption_level;
        if !encryption_level_is_valid(level) {
            return false;
        }
        // A connected UDP socket fixes both addresses, ECN and the flow label.
        if self.length == 0 {
            self.limit = current_max_packet_length;
        } else {
            if self.limit > current_max_packet_length {
                return false;
            }
            if self.limit < current_max_packet_length {
                self.limit = current_max_packet_length;
            }
            if self.contains_packet_of_encryption_level(level) {
                return false;
            }
        }
        // Promote before adding two QuicPacketLength values, as C++ does.
        if self.length as usize + encrypted.len() > self.limit as usize {
            return false;
        }
        self.length += encrypted.len() as u16;
        self.transmission_types[level.idx()] = packet.transmission_type;
        // SetSoftMaxPacketLength runs before changing encryption level.
        self.minimum = packet.header.get_packet_header_size()
            + AUTH_TAG_SIZE
            + min_plaintext_packet_size(packet.header.packet_number_length);
        if level == EncryptionLevel::Initial {
            self.initial_packet = Some(Box::new(copy_serialized_packet(packet)));
            return true;
        }
        // CopyEncryptedBuffers writes in encryption-level order, which can
        // differ from the order in which the packets were serialized.
        self.encrypted_buffers[level.idx()] = encrypted.clone();
        true
    }

    pub(super) fn clear(&mut self) {
        *self = CoalescedPacket::default();
    }

    pub(super) fn neuter_initial_packet(&mut self) {
        let Some(initial_packet) = &self.initial_packet else {
            return;
        };
        let length = initial_packet.encrypted_buffer.len();
        if (self.length as usize) < length {
            self.clear();
            return;
        }
        self.length -= length as u16;
        if self.length == 0 {
            self.clear();
            return;
        }
        self.transmission_types[EncryptionLevel::Initial.idx()] = TransmissionType::NotRetransmission;
        self.initial_packet = None;
    }

    /// Appends the packets to `dst` while the datagram stays within `limit`.
    pub(super) fn copy_encrypted_buffers(&self, dst: &mut Vec<u8>, limit: usize) -> bool {
        for packet in &self.encrypted_buffers {
            if packet.is_empty() {
                continue;
            }
            if dst.len() + packet.len() > limit {
                return false;
            }
            dst.extend_from_slice(packet);
        }
        true
    }

    pub(super) fn contains_packet_of_encryption_level(&self, level: EncryptionLevel) -> bool {
        !self.encrypted_buffers[level.idx()].is_empty()
            || level == EncryptionLevel::Initial && self.initial_packet.is_some()
    }

    pub(super) fn transmission_type_of_packet(&self, level: EncryptionLevel) -> TransmissionType {
        if !self.contains_packet_of_encryption_level(level) {
            return TransmissionType::NotRetransmission;
        }
        self.transmission_types[level.idx()]
    }
}
