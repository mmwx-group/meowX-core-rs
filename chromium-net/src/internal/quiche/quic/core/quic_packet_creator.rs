// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_packet_creator.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, Ref, RefCell, RefMut};
use std::ops::{Deref, DerefMut};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::TimeTicks;
use crate::internal::quiche::common;

pub(super) fn encryption_level_to_long_header_type(level: EncryptionLevel) -> QuicLongHeaderType {
    match level {
        EncryptionLevel::Initial => QuicLongHeaderType::InitialPacket,
        EncryptionLevel::Handshake => QuicLongHeaderType::HandshakePacket,
        EncryptionLevel::EarlyData => QuicLongHeaderType::ZeroRTTProtected,
        EncryptionLevel::Application => QuicLongHeaderType::InvalidPacketType,
        _ => QuicLongHeaderType::InvalidPacketType,
    }
}

/// QUICHE uses a single, monotonically increasing sending packet number.
/// Acknowledgement, loss and decryption have three separate spaces.
pub(super) struct PacketCreator {
    pub(super) framer: Rc<QuicFramer>,
    pub(super) random: Rc<QuicheRandom>,
    pub(super) max_packet_length: Cell<u64>,
    pub(super) next_max_packet_length: Cell<u64>,
    pub(super) max_plaintext_size: Cell<usize>,
    pub(super) server_id: RefCell<ConnectionID>,
    pub(super) client_id: RefCell<ConnectionID>,

    /// The sequence fields of packet_ survive a move of the current packet.
    pub(super) packet_number: Cell<u64>,
    pub(super) packet_number_length: Cell<u8>,
    pub(super) packet: CurrentPacket,
    pub(super) token: RefCell<Vec<u8>>,
    pub(super) flusher_attached: Cell<bool>,
    pub(super) max_datagram_frame_size: Cell<u64>,
}

/// The stream scheduler suspends ConsumeData between individual UDP writes.
/// As in QuicPacketCreator, size counts plaintext bytes and limit is the
/// maximum ciphertext size. Only a successful write sets encrypted_buffer.
///
/// Its methods never call the connection. Those that can flush the live
/// packet, or ask whether it may be written, are on CurrentPacket. A builder
/// without a framer is the zero value of Go: no packet has been started.
#[derive(Clone, Default)]
pub(super) struct PacketBuilder {
    pub(super) framer: Option<Rc<QuicFramer>>,
    pub(super) random: Option<Rc<QuicheRandom>>,
    pub(super) limit: usize,
    pub(super) max_plaintext_size: usize,
    pub(super) frames: Vec<QuicFrame<'static>>,
    pub(super) size: usize,
    pub(super) packet: SerializedPacket,
    pub(super) pending_padding_bytes: u64,
    pub(super) needs_full_padding: bool,
    pub(super) next_transmission_type: TransmissionType,
    pub(super) latched_hard_max_packet_length: u64,

    pub(super) header: PacketHeader,
    pub(super) fast_path: bool,
    pub(super) err: Option<QuicError>,

    /// Only the live packet can flush itself through the connection. Copies
    /// used for serialization (including a rebuilt Initial) have no delegate.
    pub(super) delegate: Option<Weak<QuicConnection>>,
    pub(super) now: TimeTicks,
}

impl Deref for PacketBuilder {
    type Target = SerializedPacket;
    fn deref(&self) -> &SerializedPacket {
        &self.packet
    }
}

impl DerefMut for PacketBuilder {
    fn deref_mut(&mut self) -> &mut SerializedPacket {
        &mut self.packet
    }
}

/// The creator's pending packet. Its callbacks into the connection can flush
/// or replace the packet, so no borrow is held across them.
#[derive(Default)]
pub(super) struct CurrentPacket(RefCell<PacketBuilder>);

/// The outcome of AddFrame. Full stands for the path that calls
/// FlushCurrentPacket before it returns false.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddFrameResult {
    Added,
    Rejected,
    Full,
}

impl PacketCreator {
    pub(super) fn new(random: Rc<QuicheRandom>, framer: Rc<QuicFramer>, server: ConnectionID) -> PacketCreator {
        let p = PacketCreator {
            framer,
            random,
            max_packet_length: Cell::default(),
            next_max_packet_length: Cell::default(),
            max_plaintext_size: Cell::default(),
            server_id: RefCell::new(server),
            client_id: RefCell::default(),
            packet_number: Cell::new(NO_PACKET_NUMBER),
            packet_number_length: Cell::new(1),
            packet: CurrentPacket::default(),
            token: RefCell::default(),
            flusher_attached: Cell::default(),
            max_datagram_frame_size: Cell::default(),
        };
        p.set_max_packet_length(DEFAULT_MAX_PACKET_SIZE);
        p
    }

    pub(super) fn set_encrypter(&self, level: EncryptionLevel, encrypter: Rc<PacketCrypter>) {
        self.framer.set_encrypter(level, encrypter);
        self.max_plaintext_size.set(self.framer.get_max_plaintext_size(self.max_packet_length.get() as usize));
    }

    pub(super) fn start_packet(&self, level: EncryptionLevel, n: u8, limit: usize) -> PacketBuilder {
        let header = self.fill_packet_header(level, n);
        let mut packet = SerializedPacket::new(NO_PACKET_NUMBER, n, Vec::new(), false);
        packet.encryption_level = level;
        let mut max_plaintext_size = self.max_plaintext_size.get();
        if limit != self.max_packet_length.get() as usize {
            max_plaintext_size = self.framer.get_max_plaintext_size(limit);
        }
        PacketBuilder {
            packet,
            header,
            framer: Some(self.framer.clone()),
            random: Some(self.random.clone()),
            limit,
            max_plaintext_size,
            ..Default::default()
        }
    }

    pub(super) fn has_pending_stream_frames_of_stream(&self, id: u32) -> bool {
        self.packet.borrow().retransmittable_frames.iter().any(|frame| frame.typ == F_STREAM && frame.id == id)
    }

    pub(super) fn set_max_packet_length(&self, length: u64) {
        let mut b = self.packet.borrow_mut();
        if !b.can_set_max_packet_length() {
            self.next_max_packet_length.set(length);
            return;
        }
        // QUICHE stores a single active limit. The builder caches it
        // across writes, even before the first frame has been queued.
        let mut current = self.max_packet_length.get();
        if b.framer.is_some() {
            current = b.limit as u64;
        }
        if length == current {
            return;
        }
        let plain = self.framer.get_max_plaintext_size(length as usize);
        if b.framer.is_some() {
            (b.limit, b.max_plaintext_size) = (length as usize, plain);
            // OnSerializedPacket removes a soft limit before calling its
            // delegate. Keep the latched hard limit on the creator.
            if b.latched_hard_max_packet_length != 0 {
                return;
            }
        }
        self.max_packet_length.set(length);
        self.max_plaintext_size.set(plain);
    }

    pub(super) fn set_max_datagram_frame_size(&self, size: u64) {
        // QuicPacketLength is uint16 on every supported target.
        const UPPER_BOUND: u64 = (1 << 16) - 1;
        self.max_datagram_frame_size.set(size.min(UPPER_BOUND));
    }

    /// The flusher already moved the current packet into the argument,
    /// leaving the creator's queue empty before the delegate runs.
    pub(super) fn on_serialized_packet(
        &self,
        delegate: &QuicConnection,
        packet: &mut PacketBuilder,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        if packet.transmission_type == TransmissionType::NotRetransmission {
            packet.bytes_not_retransmitted = 0;
        }
        let result = delegate.on_serialized_packet(packet, now);
        if self.next_max_packet_length.get() != 0 {
            self.set_max_packet_length(self.next_max_packet_length.get());
            self.next_max_packet_length.set(0);
        }
        result
    }

    pub(super) fn has_pending_frames(&self) -> bool {
        !self.packet.borrow().frames.is_empty()
    }

    pub(super) fn update_packet_number_length(&self, least_packet_awaited_by_peer: u64, max_packets_in_flight: u64) {
        if self.has_pending_frames() {
            return;
        }
        let next_packet_number = self.next_sending_packet_number();
        let current_delta = next_packet_number.wrapping_sub(least_packet_awaited_by_peer);
        let delta = max_bytes(current_delta, max_packets_in_flight);
        let packet_number_length = get_min_packet_number_length(delta.wrapping_mul(4));
        if self.packet_number_length.get() == packet_number_length {
            return;
        }
        self.packet_number_length.set(packet_number_length);
    }

    pub(super) fn skip_n_packet_numbers(
        &self,
        count: u64,
        least_packet_awaited_by_peer: u64,
        max_packets_in_flight: u64,
    ) {
        if self.has_pending_frames() {
            return;
        }
        let packet_number = self.packet_number.get();
        if packet_number > packet_number.wrapping_add(count) {
            return;
        }
        self.packet_number.set(packet_number.wrapping_add(count));
        self.update_packet_number_length(least_packet_awaited_by_peer, max_packets_in_flight);
    }

    /// `capacity` is the length of the datagram buffer.
    pub(super) fn serialize_path_challenge_connectivity_probing_packet(
        &self,
        capacity: usize,
        payload: &[u8],
    ) -> Option<SerializedPacket> {
        self.packet.borrow_mut().remove_soft_max_packet_length();
        // This client probes only after application keys are installed.
        let mut h = self.fill_packet_header(EncryptionLevel::Application, self.packet_number_length.get());
        self.assign_packet_number(&mut h);
        if !self.framer.has_encrypter(EncryptionLevel::Application) {
            return None;
        }
        let mut dst = vec![0; capacity];
        let max_plaintext_size = self.framer.get_max_plaintext_size(capacity);
        let length = self.build_padded_path_challenge_packet(&h, &mut dst[..max_plaintext_size], payload);
        self.encrypt_probing_packet(&h, length, dst)
    }

    pub(super) fn encrypt_probing_packet(
        &self,
        h: &PacketHeader,
        length: usize,
        mut dst: Vec<u8>,
    ) -> Option<SerializedPacket> {
        if length == 0 {
            return None;
        }
        let encrypted = self.framer.encrypt_in_place(
            EncryptionLevel::Application,
            h.packet_number,
            h.get_packet_header_size(),
            length,
            &mut dst,
        )?;
        dst.truncate(encrypted);
        let mut packet = SerializedPacket::new(h.packet_number, h.packet_number_length, dst, false);
        packet.encryption_level = EncryptionLevel::Application;
        packet.transmission_type = TransmissionType::NotRetransmission;
        Some(packet)
    }

    pub(super) fn build_padded_path_challenge_packet(
        &self,
        h: &PacketHeader,
        dst: &mut [u8],
        payload: &[u8],
    ) -> usize {
        let frames = [
            QuicFrame { typ: F_PATH_CHALLENGE, data: payload.into(), ..Default::default() },
            QuicFrame { typ: F_PADDING, value: u64::MAX, ..Default::default() },
        ];
        self.framer.build_data_packet(h, &frames, dst, EncryptionLevel::Application)
    }

    /// `capacity` is the length of the datagram buffer.
    pub(super) fn serialize_coalesced_packet(
        &self,
        c: &CoalescedPacket,
        capacity: usize,
    ) -> Result<Vec<u8>, QuicError> {
        let failed = || {
            Err(new_connection_close_frame(
                Q_FAILED_TO_SERIALIZE_PACKET,
                0,
                "Failed to serialize coalesced packet.",
                0,
            )
            .into())
        };
        if self.has_pending_frames() || c.limit as usize > capacity {
            return failed();
        }
        self.packet.borrow_mut().remove_soft_max_packet_length();
        let limit = c.limit as usize;
        let mut dst = Vec::new();
        if let Some(initial_packet) = &c.initial_packet {
            let padding_size = (c.limit - c.length) as usize;
            let Some(packet) = initial_packet.reserialize_initial_packet_in_coalesced_packet(limit, padding_size)
            else {
                return failed();
            };
            dst = packet;
        }
        if !c.copy_encrypted_buffers(&mut dst, limit) {
            return failed();
        }
        Ok(dst)
    }

    fn get_source_connection_id_included(&self, level: EncryptionLevel) -> ConnectionIDIncluded {
        if has_ietf_long_header(level) {
            return ConnectionIDIncluded::ConnectionIDPresent;
        }
        ConnectionIDIncluded::ConnectionIDAbsent
    }

    fn get_retry_token_length_length(&self, level: EncryptionLevel) -> u8 {
        if has_ietf_long_header(level)
            && encryption_level_to_long_header_type(level) == QuicLongHeaderType::InitialPacket
        {
            return common::get_var_int62_len(self.get_retry_token(level).len() as u64) as u8;
        }
        0
    }

    pub(super) fn get_retry_token(&self, level: EncryptionLevel) -> Vec<u8> {
        if has_ietf_long_header(level)
            && encryption_level_to_long_header_type(level) == QuicLongHeaderType::InitialPacket
        {
            return self.token.borrow().clone();
        }
        Vec::new()
    }

    pub(super) fn set_retry_token(&self, token: &[u8]) {
        *self.token.borrow_mut() = token.to_vec();
    }

    pub(super) fn fill_packet_header(&self, level: EncryptionLevel, n: u8) -> PacketHeader {
        let mut h = PacketHeader::new();
        h.destination_connection_id = self.server_id.borrow().clone();
        h.destination_connection_id_included = ConnectionIDIncluded::ConnectionIDPresent;
        h.source_connection_id = self.client_id.borrow().clone();
        h.source_connection_id_included = self.get_source_connection_id_included(level);
        h.version_flag = include_version_in_header(level);
        // Sizing a packet only needs the number's width. A path probe can
        // advance the counter while frames are queued, so the number itself
        // is assigned by the serializer.
        h.packet_number_length = n;
        h.retry_token_length_length = self.get_retry_token_length_length(level);
        h.retry_token = self.get_retry_token(level);
        h.length_length = get_length_length(level);
        // Spin is disabled by default in this client. Keep form and version for
        // the common packet-header reader and writer.
        if !h.version_flag {
            h.form = PacketHeaderFormat::IetfShortHeaderPacket;
            return h;
        }
        h.form = PacketHeaderFormat::IetfLongHeaderPacket;
        h.version = SUPPORTED_QUIC_VERSION_FOR_PROXYING;
        h.long_packet_type = encryption_level_to_long_header_type(level);
        h
    }

    pub(super) fn set_server_connection_id(&self, server_connection_id: ConnectionID) {
        *self.server_id.borrow_mut() = server_connection_id;
    }

    pub(super) fn next_sending_packet_number(&self) -> u64 {
        if self.packet_number.get() == NO_PACKET_NUMBER {
            return FIRST_SENDING_PACKET_NUMBER;
        }
        self.packet_number.get() + 1
    }

    pub(super) fn has_retry_token(&self) -> bool {
        !self.token.borrow().is_empty()
    }

    /// FillPacketHeader advances the counter once, immediately before serialization.
    pub(super) fn assign_packet_number(&self, h: &mut PacketHeader) -> u64 {
        self.packet_number.set(self.next_sending_packet_number());
        h.packet_number = self.packet_number.get();
        self.packet_number.get()
    }
}

impl PacketBuilder {
    /// The framer of a packet that has been started.
    fn active_framer(&self) -> &QuicFramer {
        self.framer.as_ref().expect("packet has been started")
    }

    pub(super) fn can_set_max_packet_length(&self) -> bool {
        self.frames.is_empty()
    }

    pub(super) fn set_soft_max_packet_length(&mut self, length: usize) -> bool {
        if length > self.limit {
            return false;
        }
        let max_plaintext_size = self.active_framer().get_max_plaintext_size(length);
        if max_plaintext_size
            < self.header.get_packet_header_size() + min_plaintext_packet_size(self.header.packet_number_length)
        {
            self.remove_soft_max_packet_length();
            return false;
        }
        self.latched_hard_max_packet_length = self.limit as u64;
        self.limit = length;
        self.max_plaintext_size = max_plaintext_size;
        true
    }

    pub(super) fn has_room_for_stream_frame(&mut self, id: u32, offset: u64, data_size: u64) -> bool {
        let minimum = get_min_stream_frame_size(id, offset, true, data_size as usize);
        if self.bytes_free() > minimum {
            return true;
        }
        if !self.remove_soft_max_packet_length() {
            return false;
        }
        self.bytes_free() > minimum
    }

    pub(super) fn create_stream_frame(&self, id: u32, data_size: u64, offset: u64, fin: bool) -> QuicFrame<'static> {
        let min_frame_size = get_min_stream_frame_size(id, offset, true, data_size as usize);
        let bytes_consumed = min_bytes((self.bytes_free() - min_frame_size) as u64, data_size);
        let set_fin = fin && bytes_consumed == data_size;
        QuicFrame {
            typ: F_STREAM,
            id,
            offset,
            data_length: bytes_consumed as u16,
            fin: set_fin,
            ..Default::default()
        }
    }

    pub(super) fn create_crypto_frame(&mut self, write_length: u64, offset: u64) -> Option<QuicFrame<'static>> {
        let min_frame_size = get_min_crypto_frame_size(offset, write_length as usize);
        if self.bytes_free() <= min_frame_size
            && (!self.remove_soft_max_packet_length() || self.bytes_free() <= min_frame_size)
        {
            return None;
        }
        let max_write_length = self.bytes_free() - min_frame_size;
        let bytes_consumed = min_bytes(max_write_length as u64, write_length);
        Some(QuicFrame {
            typ: F_CRYPTO,
            level: self.encryption_level,
            offset,
            data_length: bytes_consumed as u16,
            ..Default::default()
        })
    }

    /// `limit` is the space that the coalesced datagram offers.
    pub(super) fn reserialize_initial_packet_in_coalesced_packet(
        &self,
        limit: usize,
        padding_size: usize,
    ) -> Option<Vec<u8>> {
        let packet = SerializedPacket::new(self.packet_number, self.packet_number_length, Vec::new(), false);
        let mut rebuilt = PacketBuilder {
            packet,
            header: self.header.clone(),
            framer: self.framer.clone(),
            random: self.random.clone(),
            limit,
            max_plaintext_size: self.active_framer().get_max_plaintext_size(limit),
            ..Default::default()
        };
        for frame in &self.nonretransmittable_frames {
            if !rebuilt.add_frame(frame, self.transmission_type) {
                return None;
            }
        }
        for frame in &self.frames {
            if !rebuilt.add_frame(frame, self.transmission_type) {
                return None;
            }
        }
        if padding_size > 0
            && !rebuilt.add_frame(
                &QuicFrame { typ: F_PADDING, value: padding_size as u64, ..Default::default() },
                self.transmission_type,
            )
        {
            return None;
        }
        if !rebuilt.serialize_packet(false) {
            return None;
        }
        Some(std::mem::take(&mut rebuilt.encrypted_buffer))
    }

    /// The short tail of a fast-path write also uses the direct writer. Padding
    /// precedes STREAM, so its length field can be omitted.
    fn create_and_serialize_stream_frame(&mut self, mut dst: Vec<u8>) -> bool {
        let framer = self.framer.clone().expect("packet has been started");
        let level = self.encryption_level;
        let frame = self.frames.last().expect("the fast path has one frame").clone();
        let mut w = QuicDataWriter::new(&mut dst);
        let Some(length_offset) = framer.append_ietf_packet_header(&self.header, &mut w) else {
            return false;
        };
        // ConsumeDataFastPath has already reserved the stream range while the
        // writer waited for the output datagram buffer.
        let min_frame_size = get_min_stream_frame_size(frame.id, frame.offset, true, frame.data_length as usize);
        let plaintext_bytes_written = min_frame_size + frame.data_length as usize;
        let minimum = min_plaintext_packet_size(self.packet_number_length);
        let mut needs_padding = plaintext_bytes_written < minimum;
        if needs_padding {
            if !w.write_padding_bytes(minimum - plaintext_bytes_written) {
                return false;
            }
            needs_padding = false;
        }
        let omit_frame_length = !needs_padding;
        if !framer.append_ietf_frame_type(&mut w, &frame, omit_frame_length) {
            return false;
        }
        if !framer.append_ietf_stream_frame(&mut w, &frame, omit_frame_length) {
            return false;
        }
        if !framer.write_ietf_long_header_length(&self.header, &mut w, length_offset, level) {
            return false;
        }
        let length = w.length();
        self.packet.transmission_type = self.next_transmission_type;
        let Some(encrypted) = framer.encrypt_in_place(
            level,
            self.packet_number,
            self.header.get_packet_header_size(),
            length,
            &mut dst,
        ) else {
            return false;
        };
        self.size = 0;
        self.set_encrypted(dst, encrypted);
        self.retransmittable_frames.push(frame.record());
        true
    }

    fn set_encrypted(&mut self, mut dst: Vec<u8>, length: usize) {
        dst.truncate(length);
        self.encrypted_length = length;
        self.encrypted_buffer = dst;
    }

    fn expansion_on_new_frame(&self) -> usize {
        match self.frames.last() {
            None => 0,
            Some(last) => expansion_on_new_frame_with_last_frame(last),
        }
    }

    pub(super) fn bytes_free(&self) -> usize {
        let consumed = self.packet_size() + self.expansion_on_new_frame();
        self.max_plaintext_size - consumed.min(self.max_plaintext_size)
    }

    fn bytes_free_for_padding(&self) -> usize {
        self.max_plaintext_size - self.packet_size().min(self.max_plaintext_size)
    }

    pub(super) fn packet_size(&self) -> usize {
        if self.frames.is_empty() {
            return self.header.get_packet_header_size();
        }
        self.size
    }

    fn maybe_build_data_packet_with_chaos_protection(&self, dst: &mut [u8]) -> usize {
        let framer = self.active_framer();
        if self.encryption_level != EncryptionLevel::Initial || framer.data_producer().is_none() {
            return 0;
        }
        let Some(random) = &self.random else {
            return 0;
        };
        let mut c = ChaosProtector::new(dst.len(), self.encryption_level, framer, random);
        c.build_data_packet(&self.header, &self.frames, dst)
    }

    /// Go passes the output buffer. Here the packet allocates `limit` bytes.
    pub(super) fn serialize_packet(&mut self, allow_padding: bool) -> bool {
        if self.encrypted_length != 0 {
            self.err = Some(
                new_connection_close_frame(
                    Q_FAILED_TO_SERIALIZE_PACKET,
                    0,
                    "Packet's encrypted buffer is not empty before serialization",
                    0,
                )
                .into(),
            );
            return false;
        }
        if self.err.is_some() {
            return false;
        }
        let mut dst = vec![0; self.limit];
        if self.fast_path {
            return self.create_and_serialize_stream_frame(dst);
        }
        if allow_padding {
            self.maybe_add_padding();
        }
        let level = self.encryption_level;
        if !self.active_framer().has_encrypter(level) {
            return false;
        }
        if self.size == 0 || self.size > dst.len() {
            return false;
        }
        let mut length = self.maybe_build_data_packet_with_chaos_protection(&mut dst[..self.size]);
        if length == 0 {
            length =
                self.active_framer().build_data_packet(&self.header, &self.frames, &mut dst[..self.size], level);
        }
        if length == 0 {
            return false;
        }
        let possibly_truncated = self.size == self.max_plaintext_size
            && self.frames.len() == 1
            && is_ietf_ack_frame(self.frames[0].typ);
        if !possibly_truncated && length != self.size {
            return false;
        }
        let Some(encrypted) = self.active_framer().encrypt_in_place(
            level,
            self.packet_number,
            self.header.get_packet_header_size(),
            length,
            &mut dst,
        ) else {
            return false;
        };
        self.size = 0;
        self.set_encrypted(dst, encrypted);
        true
    }

    pub(super) fn set_transmission_type(&mut self, typ: TransmissionType) {
        self.next_transmission_type = typ;
    }

    fn get_serialized_frame_length(&self, frame: &QuicFrame) -> usize {
        let length = self.active_framer().get_serialized_frame_length(
            frame,
            self.bytes_free(),
            self.frames.is_empty(),
            true,
        );
        if length == 0 {
            return 0;
        }
        let frame_bytes =
            self.packet_size() - self.header.get_packet_header_size() + self.expansion_on_new_frame() + length;
        let minimum = min_plaintext_packet_size(self.header.packet_number_length);
        if frame_bytes >= minimum {
            return length;
        }
        if self.bytes_free() < length {
            return 0;
        }
        let free = self.bytes_free() - length;
        let mut extra = 1 + expansion_on_new_frame_with_last_frame(frame);
        if extra < minimum - frame_bytes {
            extra = minimum - frame_bytes;
        }
        if free < extra {
            return 0;
        }
        length
    }

    /// AddFrame for a packet that has no delegate to flush it.
    pub(super) fn add_frame(&mut self, frame: &QuicFrame<'static>, typ: TransmissionType) -> bool {
        self.try_add_frame(frame, typ) == AddFrameResult::Added
    }

    fn try_add_frame(&mut self, frame: &QuicFrame<'static>, typ: TransmissionType) -> AddFrameResult {
        if self.err.is_some() || self.framer.is_none() {
            return AddFrameResult::Rejected;
        }
        // CreateAndSerializeStreamFrame already owns the whole packet.
        if self.fast_path {
            return AddFrameResult::Full;
        }
        if frame.typ == F_STREAM {
            if self.attempting_to_send_unencrypted_stream_data() {
                return AddFrameResult::Rejected;
            }
            if self.maybe_coalesce_stream_frame(frame) {
                return AddFrameResult::Added;
            }
        }
        let mut frame_len = self.get_serialized_frame_length(frame);
        if frame_len == 0 && self.remove_soft_max_packet_length() {
            frame_len = self.get_serialized_frame_length(frame);
        }
        if frame_len == 0 {
            return AddFrameResult::Full;
        }
        if self.frames.is_empty() {
            self.size = self.header.get_packet_header_size();
        }
        self.size += self.expansion_on_new_frame() + frame_len;
        if is_retransmittable_frame(frame.typ) {
            self.retransmittable_frames.push(frame.record());
            self.frames.push(frame.clone());
            if is_handshake_frame(frame) {
                self.has_crypto_handshake = true;
            }
        } else {
            if self.encryption_level == EncryptionLevel::Initial {
                let mut saved = frame.clone();
                if frame.typ == F_PADDING && frame.value == u64::MAX {
                    saved.value = frame_len as u64;
                }
                self.nonretransmittable_frames.push(saved);
            }
            self.frames.push(frame.clone());
        }
        if is_ietf_ack_frame(frame.typ) {
            self.has_ack = true;
            if let Some(ack) = &frame.ack {
                self.largest_acked = largest_acked(ack);
                if ack.ecn_counters.is_some() {
                    self.has_ack_ecn = true;
                }
            }
        } else if frame.typ == F_ACK_FREQUENCY {
            self.has_ack_frequency = true;
        } else if frame.typ == F_EXTENSION_DATAGRAM_V99 || frame.typ == F_EXTENSION_DATAGRAM_NO_LENGTH_V99 {
            self.has_datagram = true;
        }
        if typ == TransmissionType::NotRetransmission {
            self.bytes_not_retransmitted += frame_len as u64;
        } else if is_retransmittable_frame(frame.typ) {
            self.transmission_type = typ;
        }
        AddFrameResult::Added
    }

    fn maybe_add_extra_padding_for_header_protection(&mut self) {
        if self.needs_full_padding {
            return;
        }
        let frame_bytes = self.packet_size() - self.header.get_packet_header_size();
        let minimum = min_plaintext_packet_size(self.packet_number_length);
        if frame_bytes >= minimum {
            return;
        }
        let min_header_protection_padding = (minimum - frame_bytes) as u64;
        if self.pending_padding_bytes < min_header_protection_padding {
            self.pending_padding_bytes = min_header_protection_padding;
        }
    }

    /// HasRoomForStreamFrame and CreateStreamFrame have already reserved a
    /// STREAM header. Merging does not add that reservation to this write.
    fn maybe_coalesce_stream_frame(&mut self, frame: &QuicFrame) -> bool {
        let bytes_free = self.bytes_free();
        let Some(candidate) = self.frames.last_mut() else {
            return false;
        };
        if candidate.typ != F_STREAM {
            return false;
        }
        if candidate.id != frame.id
            || candidate.offset + candidate.data_length as u64 != frame.offset
            || frame.data_length as usize > bytes_free
        {
            return false;
        }
        candidate.data_length += frame.data_length;
        candidate.fin = frame.fin;
        let (length, fin) = (candidate.data_length as u64, candidate.fin);
        let retransmittable = self.packet.retransmittable_frames.last_mut().expect("STREAM is retransmittable");
        retransmittable.length = length;
        retransmittable.fin = fin;
        self.size += frame.data_length as usize;
        true
    }

    pub(super) fn remove_soft_max_packet_length(&mut self) -> bool {
        if self.latched_hard_max_packet_length == 0 {
            return false;
        }
        if !self.can_set_max_packet_length() {
            return false;
        }
        self.limit = self.latched_hard_max_packet_length as usize;
        self.max_plaintext_size = self.active_framer().get_max_plaintext_size(self.limit);
        self.latched_hard_max_packet_length = 0;

        true
    }

    pub(super) fn has_pending_retransmittable_frames(&self) -> bool {
        !self.retransmittable_frames.is_empty()
    }

    fn maybe_add_padding(&mut self) {
        if self.bytes_free_for_padding() == 0 {
            return;
        }
        if self.fate == SerializedPacketFate::CoalescePacket {
            self.needs_full_padding = false;
        }
        self.maybe_add_extra_padding_for_header_protection();
        if !self.needs_full_padding && self.pending_padding_bytes == 0 {
            return;
        }
        // -1 fills the packet.
        let mut padding_bytes = u64::MAX;
        if !self.needs_full_padding {
            padding_bytes = min_bytes(self.pending_padding_bytes, self.bytes_free_for_padding() as u64);
            self.pending_padding_bytes -= padding_bytes;
        }
        if !self.frames.is_empty() {
            if self.needs_full_padding {
                padding_bytes = self.bytes_free_for_padding() as u64;
            }
            let frame = QuicFrame { typ: F_PADDING, value: padding_bytes, ..Default::default() };
            self.frames.insert(0, frame.clone());
            self.size += padding_bytes as usize;
            if self.encryption_level == EncryptionLevel::Initial {
                self.nonretransmittable_frames.push(frame);
            }
            if self.transmission_type == TransmissionType::NotRetransmission {
                self.bytes_not_retransmitted += padding_bytes;
            }
        } else {
            let typ = self.transmission_type;
            self.add_frame(&QuicFrame { typ: F_PADDING, value: padding_bytes, ..Default::default() }, typ);
        }
    }

    fn attempting_to_send_unencrypted_stream_data(&mut self) -> bool {
        if self.encryption_level == EncryptionLevel::EarlyData || self.encryption_level == EncryptionLevel::Application
        {
            return false;
        }
        self.err = Some(
            new_connection_close_frame(
                Q_ATTEMPT_TO_SEND_UNENCRYPTED_STREAM_DATA,
                0,
                format!("Cannot send stream data with level: {}", self.encryption_level),
                0,
            )
            .into(),
        );
        true
    }

    pub(super) fn has_soft_max_packet_length(&self) -> bool {
        self.latched_hard_max_packet_length != 0
    }
}

impl CurrentPacket {
    pub(super) fn new(packet: PacketBuilder) -> CurrentPacket {
        CurrentPacket(RefCell::new(packet))
    }

    pub(super) fn borrow(&self) -> Ref<'_, PacketBuilder> {
        self.0.borrow()
    }

    pub(super) fn borrow_mut(&self) -> RefMut<'_, PacketBuilder> {
        self.0.borrow_mut()
    }

    pub(super) fn set(&self, packet: PacketBuilder) {
        *self.0.borrow_mut() = packet;
    }

    /// Neither usable nor an error: `*p = packetBuilder{}` in Go.
    pub(super) fn is_empty(&self) -> bool {
        self.0.borrow().framer.is_none()
    }

    pub(super) fn error(&self) -> Option<QuicError> {
        self.0.borrow().err.clone()
    }

    fn delegate(&self) -> Option<(Rc<QuicConnection>, TimeTicks)> {
        let p = self.0.borrow();
        Some((p.delegate.as_ref()?.upgrade()?, p.now))
    }

    fn should_generate_packet(&self, retransmittable: bool) -> bool {
        match self.delegate() {
            None => true,
            Some((delegate, now)) => delegate.should_generate_packet(retransmittable, now),
        }
    }

    /// QuicPacketCreator::FlushCurrentPacket transfers the pending packet to
    /// OnSerializedPacket. The next packet starts without the old soft limit.
    pub(super) fn flush_current_packet(&self, conn: &QuicConnection, now: TimeTicks) -> Result<(), QuicError> {
        let mut packet = {
            let mut p = self.0.borrow_mut();
            if let Some(err) = &p.err {
                return Err(err.clone());
            }
            std::mem::take(&mut *p)
        };
        if packet.frames.is_empty() && packet.pending_padding_bytes == 0 {
            return Ok(());
        }
        packet.delegate = None;
        conn.serialize_packet(packet, now)
    }

    pub(super) fn consume_crypto_data_to_fill_current_packet(
        &self,
        write_length: u64,
        offset: u64,
        typ: TransmissionType,
    ) -> u64 {
        let frame = {
            let mut p = self.0.borrow_mut();
            let Some(frame) = p.create_crypto_frame(write_length, offset) else {
                return 0;
            };
            p.needs_full_padding = true;
            frame
        };
        if !self.add_frame(&frame, typ) {
            return 0;
        }
        frame.data_length as u64
    }

    pub(super) fn consume_data_to_fill_current_packet(
        &self,
        id: u32,
        data_size: u64,
        offset: u64,
        fin: bool,
        typ: TransmissionType,
    ) -> (u64, bool) {
        let frame = {
            let mut p = self.0.borrow_mut();
            if !p.has_room_for_stream_frame(id, offset, data_size) {
                return (0, false);
            }
            p.create_stream_frame(id, data_size, offset, fin)
        };
        if !self.add_frame(&frame, typ) {
            return (0, false);
        }
        (frame.data_length as u64, frame.fin)
    }

    pub(super) fn add_padded_saved_frame(&self, frame: &QuicFrame<'static>, typ: TransmissionType) -> bool {
        if self.add_frame(frame, typ) {
            self.0.borrow_mut().needs_full_padding = true;
            return true;
        }
        false
    }

    pub(super) fn consume_retransmittable_control_frame(&self, frame: &QuicFrame<'static>) -> bool {
        self.maybe_bundle_opportunistically();
        if self.has_frames() && self.add_frame(frame, self.next_transmission_type()) {
            return true;
        }
        if frame.typ != F_PING
            && frame.typ != F_CONNECTION_CLOSE
            && frame.typ != F_APPLICATION_CLOSE
            && !self.should_generate_packet(HAS_RETRANSMITTABLE_DATA)
        {
            return false;
        }
        self.add_frame(frame, self.next_transmission_type())
    }

    fn has_frames(&self) -> bool {
        !self.0.borrow().frames.is_empty()
    }

    fn next_transmission_type(&self) -> TransmissionType {
        self.0.borrow().next_transmission_type
    }

    pub(super) fn maybe_bundle_opportunistically(&self) {
        let Some((delegate, now)) = self.delegate() else {
            return;
        };
        if delegate.sending_connection_close.get() {
            return;
        }
        // A nested write may set a different transmission type.
        let typ = self.next_transmission_type();
        delegate.maybe_bundle_opportunistically(self, typ, now);
        self.0.borrow_mut().next_transmission_type = typ;
    }

    /// The connection grants one datagram at a time. When ConsumeData resumes,
    /// keep the fast path until the final short write from this request.
    pub(super) fn consume_data(
        &self,
        id: u32,
        mut write_length: u64,
        offset: u64,
        mut fin: bool,
        fast: &Cell<bool>,
    ) -> (u64, bool) {
        if self.next_transmission_type() == TransmissionType::NotRetransmission {
            let producer = self.0.borrow().active_framer().data_producer();
            if let Some(producer) = producer {
                let send_window = producer.get_flow_control_send_window_size(id);
                if write_length > send_window {
                    write_length = send_window;
                    fin = false;
                }
            }
        }
        if !self.0.borrow_mut().has_room_for_stream_frame(id, offset, write_length) {
            return (0, false);
        }
        if !fin && write_length == 0 {
            return (0, false);
        }
        if self.has_frames() || self.0.borrow().has_soft_max_packet_length() {
            fast.set(false);
        } else if write_length > MAX_OUTGOING_PACKET_SIZE as u64 {
            fast.set(true);
        }
        if fast.get() {
            return self.consume_data_fast_path(id, write_length, offset, fin);
        }
        if !self.should_generate_packet(HAS_RETRANSMITTABLE_DATA) {
            return (0, false);
        }
        self.consume_data_to_fill_current_packet(id, write_length, offset, fin, self.next_transmission_type())
    }

    fn consume_data_fast_path(&self, id: u32, write_length: u64, offset: u64, fin: bool) -> (u64, bool) {
        if self.0.borrow_mut().attempting_to_send_unencrypted_stream_data() {
            return (0, false);
        }
        if !self.should_generate_packet(HAS_RETRANSMITTABLE_DATA) {
            return (0, false);
        }
        let mut p = self.0.borrow_mut();
        let frame = p.create_stream_frame(id, write_length, offset, fin);
        if frame.data_length == 0 {
            return (0, false);
        }
        let consumed = (frame.data_length as u64, frame.fin);
        p.fast_path = true;
        p.size = p.header.get_packet_header_size()
            + get_min_stream_frame_size(id, offset, true, write_length as usize)
            + frame.data_length as usize;
        p.frames.push(frame);
        consumed
    }

    fn generate_remaining_crypto_frames(&self, write_length: u64, offset: u64, mut total_bytes_consumed: u64) -> u64 {
        // Yield at FlushCurrentPacket. The substream retains the cursor until
        // the writer permits the next packet of this encryption level.
        if total_bytes_consumed < write_length && self.should_generate_packet(HAS_RETRANSMITTABLE_DATA) {
            let n = self.consume_crypto_data_to_fill_current_packet(
                write_length - total_bytes_consumed,
                offset + total_bytes_consumed,
                self.next_transmission_type(),
            );
            if n == 0 {
                return 0;
            }
            total_bytes_consumed += n;
        }
        total_bytes_consumed
    }

    pub(super) fn multi_packet_chaos_protect(&self, write_length: usize, offset: u64) -> Option<Interval> {
        {
            let p = self.0.borrow();
            if p.encryption_level != EncryptionLevel::Initial
                || p.active_framer().data_producer().is_none()
                || p.random.is_none()
                || offset != 0
                || write_length == 0
            {
                return None;
            }
        }
        if !self.should_generate_packet(HAS_RETRANSMITTABLE_DATA) {
            return None;
        }
        let (first_frame, last_frame, total_bytes_consumed, last_offset, typ) = {
            let mut p = self.0.borrow_mut();
            let min_crypto_frame_size = get_min_crypto_frame_size(offset + write_length as u64 - 1, write_length);
            if p.bytes_free() < 2 * min_crypto_frame_size {
                return None;
            }
            let max_crypto_data_length_first_packet = p.bytes_free() - 2 * min_crypto_frame_size;
            let max_plaintext_size = p.max_plaintext_size;
            if max_plaintext_size < p.header.get_packet_header_size() + min_crypto_frame_size {
                return None;
            }
            let max_crypto_data_length_other_packets =
                max_plaintext_size - p.header.get_packet_header_size() - min_crypto_frame_size;
            if write_length <= max_crypto_data_length_first_packet {
                return None;
            }
            if max_crypto_data_length_other_packets < max_crypto_data_length_first_packet
                || max_crypto_data_length_other_packets == 0
            {
                return None;
            }
            let first_packet_occupied_space =
                max_crypto_data_length_other_packets - max_crypto_data_length_first_packet;
            let num_packets = (write_length + first_packet_occupied_space + max_crypto_data_length_other_packets - 1)
                / max_crypto_data_length_other_packets;
            let data_in_other_packets =
                (write_length + first_packet_occupied_space + num_packets - 1) / num_packets;
            if data_in_other_packets < first_packet_occupied_space {
                return None;
            }
            let data_in_first_packet = data_in_other_packets - first_packet_occupied_space;
            const MIN_FIRST_FRAME_LENGTH: usize = 55;
            const FIRST_FRAME_LENGTH_RANDOM: u64 = 32;
            let random = p.random.clone()?;
            let first_frame_length =
                MIN_FIRST_FRAME_LENGTH + (random.insecure_rand_uint64() % FIRST_FRAME_LENGTH_RANDOM) as usize;
            if write_length <= first_frame_length {
                return None;
            }
            if data_in_first_packet <= first_frame_length {
                return None;
            }
            let last_frame_length = data_in_first_packet - first_frame_length;
            let first_frame = p.create_crypto_frame(first_frame_length as u64, offset)?;
            let total_bytes_consumed = first_frame_length as u64;
            let last_offset = offset + (write_length - last_frame_length) as u64;
            let last_frame = p.create_crypto_frame(last_frame_length as u64, last_offset)?;
            (first_frame, last_frame, total_bytes_consumed, last_offset, p.next_transmission_type)
        };
        if !self.add_frame(&first_frame, typ) {
            return None;
        }
        if !self.add_frame(&last_frame, self.next_transmission_type()) {
            return None;
        }
        self.0.borrow_mut().needs_full_padding = true;
        // FlushCurrentPacket yields to the writer. GenerateRemainingCryptoFrames
        // resumes at the unsent middle of the original range.
        Some(Interval::new(offset + total_bytes_consumed, last_offset))
    }

    /// Returns totalBytesConsumed and tailLength. At a packet boundary the
    /// former can include a frame from the end of the input. Report that length
    /// separately for retransmission accounting.
    pub(super) fn consume_crypto_data(
        &self,
        flusher: Option<&ScopedPacketFlusher>,
        substream: &CryptoSubstream,
        write_length: u64,
        offset: u64,
    ) -> (u64, u64) {
        let (mut total_bytes_consumed, mut tail_length) = (0, 0);
        let mut p = self;
        let (level, typ) = {
            let b = p.borrow();
            (b.encryption_level, b.next_transmission_type)
        };
        p.maybe_bundle_opportunistically();
        if p.error().is_some() || p.is_empty() {
            return (0, 0);
        }
        if p.borrow().has_pending_retransmittable_frames() && level != EncryptionLevel::Initial {
            let Some(flusher) = flusher else {
                return (0, 0);
            };
            if !flusher.flush_current_packet() {
                return (0, 0);
            }
            let Some(next) = flusher.packet_at_level(level) else {
                return (0, 0);
            };
            p = next;
            p.borrow_mut().set_transmission_type(typ);
        }

        let middle = substream.middle.get();
        if typ == TransmissionType::NotRetransmission && !middle.empty() {
            let start = middle.lo;
            let consumed = p.generate_remaining_crypto_frames(middle.hi, 0, start);
            if consumed > start {
                substream.middle.set(Interval::new(consumed, middle.hi));
                total_bytes_consumed = consumed - start;
            }
        } else if let Some(middle) = p.multi_packet_chaos_protect(write_length as usize, offset) {
            // For a retransmission the pending interval set retains the middle.
            // Only a new ClientHello needs a separate continuation cursor.
            if typ == TransmissionType::NotRetransmission {
                substream.middle.set(middle);
            }
            tail_length = offset + write_length - middle.hi;
            total_bytes_consumed = write_length - middle.length();
        } else {
            total_bytes_consumed = p.generate_remaining_crypto_frames(write_length, offset, 0);
        }
        // A standalone builder transfers its packet to the caller. A live
        // creator flushes at each split and after non-Initial CRYPTO data.
        if let Some(flusher) = flusher {
            if level != EncryptionLevel::Initial || total_bytes_consumed < write_length {
                flusher.flush_current_packet();
            }
        }
        (total_bytes_consumed, tail_length)
    }

    pub(super) fn flush_ack_frame(&self, frame: &QuicFrame<'static>) -> bool {
        if frame.ack.as_ref().map_or(true, |ack| ack.packets.empty()) {
            return false;
        }
        if self.has_frames() && self.add_frame(frame, self.next_transmission_type()) {
            return true;
        }
        if !self.should_generate_packet(NO_RETRANSMITTABLE_DATA) {
            return false;
        }
        self.add_frame(frame, self.next_transmission_type())
    }

    /// FlushCurrentPacket clears the queued frames but keeps the creator's
    /// encryption level and transmission type for a retry of the same frame.
    fn flush_for_retry(&self) {
        if !self.has_frames() {
            return;
        }
        let Some((conn, now)) = self.delegate() else {
            return;
        };
        let (level, typ) = {
            let p = self.0.borrow();
            (p.encryption_level, p.next_transmission_type)
        };
        if let Err(err) = self.flush_current_packet(&conn, now) {
            self.0.borrow_mut().err = Some(err);
            return;
        }
        let (mut packet, _) = conn.start_packet(level, conn.max_packet_length());
        packet.delegate = Some(Rc::downgrade(&conn));
        packet.now = now;
        packet.next_transmission_type = typ;
        self.set(packet);
    }

    pub(super) fn add_frame(&self, frame: &QuicFrame<'static>, typ: TransmissionType) -> bool {
        let result = self.0.borrow_mut().try_add_frame(frame, typ);
        if result == AddFrameResult::Full {
            self.flush_for_retry();
        }
        result == AddFrameResult::Added
    }

    pub(super) fn add_path_response_frame(&self, data_buffer: &[u8]) -> bool {
        let frame = QuicFrame { typ: F_PATH_RESPONSE, data: data_buffer.to_vec().into(), ..Default::default() };
        self.add_padded_frame_with_retry(&frame)
    }

    pub(super) fn add_padded_frame_with_retry(&self, frame: &QuicFrame<'static>) -> bool {
        if self.has_frames() && self.add_padded_saved_frame(frame, TransmissionType::NotRetransmission) {
            return true;
        }
        if !self.should_generate_packet(NO_RETRANSMITTABLE_DATA) {
            return false;
        }
        self.add_padded_saved_frame(frame, TransmissionType::NotRetransmission)
    }
}

pub(super) fn expansion_on_new_frame_with_last_frame(last: &QuicFrame) -> usize {
    if last.typ == F_EXTENSION_DATAGRAM_V99 || last.typ == F_EXTENSION_DATAGRAM_NO_LENGTH_V99 {
        return common::get_var_int62_len(last.data.len() as u64) as usize;
    }
    if last.typ != F_STREAM {
        return 0;
    }
    common::get_var_int62_len(last.data_length as u64) as usize
}

fn get_length_length(level: EncryptionLevel) -> u8 {
    if has_ietf_long_header(level) {
        let typ = encryption_level_to_long_header_type(level);
        if typ == QuicLongHeaderType::InitialPacket
            || typ == QuicLongHeaderType::ZeroRTTProtected
            || typ == QuicLongHeaderType::HandshakePacket
        {
            return DEFAULT_LONG_HEADER_LENGTH_LENGTH as u8;
        }
    }
    0
}

pub(super) fn include_version_in_header(level: EncryptionLevel) -> bool {
    level < EncryptionLevel::Application
}

fn has_ietf_long_header(level: EncryptionLevel) -> bool {
    level < EncryptionLevel::Application
}

/// The client writes packet numbers of at most four bytes.
pub(super) fn min_plaintext_packet_size(pn_length: u8) -> usize {
    4 - pn_length as usize
}
