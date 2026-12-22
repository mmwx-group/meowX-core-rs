// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::TimeDelta;

pub(super) type VisitorResult = Result<(), QuicError>;

/// ACK ranges are delivered while reading a frame. The connection validates
/// the largest acknowledged packet before the framer reads the block count.
pub(super) trait QuicFramerVisitor {
    fn on_stream_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_crypto_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_ack_frame_start(&self, largest_acked: u64, ack_delay_time: TimeDelta) -> VisitorResult;
    fn on_ack_range(&self, start: u64, end: u64) -> bool;
    fn on_ack_frame_end(&self, start: u64, counts: Option<EcnCounts>) -> VisitorResult;
    fn on_padding_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_ping_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_rst_stream_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_connection_close_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_stop_sending_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_path_challenge_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_path_response_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_window_update_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_blocked_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_new_connection_id_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_retire_connection_id_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_new_token_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_datagram_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_handshake_done_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_ack_frequency_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_immediate_ack_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_max_streams_frame(&self, frame: &QuicFrame) -> VisitorResult;
    fn on_streams_blocked_frame(&self, frame: &QuicFrame) -> VisitorResult;
}

/// The methods and fields of *quicConnection that Go's framer uses directly.
/// They belong to QuicFramerVisitorInterface in C++.
pub(super) trait QuicFramerConnection: QuicFramerVisitor {
    fn on_error(&self, framer: &QuicFramer) -> VisitorResult;
    fn on_packet(&self);
    fn on_unauthenticated_public_header(&self, header: &PacketHeader) -> bool;
    fn on_unauthenticated_header(&self) -> VisitorResult;
    fn on_authenticated_ietf_stateless_reset_packet(&self) -> VisitorResult;
    fn on_undecryptable_packet(&self, packet: &[u8], level: EncryptionLevel, has_key: bool) -> VisitorResult;
    fn on_decrypted_packet(&self, level: EncryptionLevel);
    fn on_packet_header(&self, header: &PacketHeader) -> bool;
    fn on_packet_complete(&self) -> VisitorResult;
    fn on_coalesced_packet(&self, packet: &[u8]);
    fn on_version_negotiation_packet(&self, packet: &VersionNegotiationPacket) -> VisitorResult;
    fn on_retry_packet(
        &self,
        new_connection_id: &ConnectionID,
        retry_token: &[u8],
        retry_integrity_tag: &[u8],
        retry_without_tag: &[u8],
    ) -> VisitorResult;
    fn is_valid_stateless_reset_token(&self, token: &[u8]) -> bool;
    fn advance_keys_and_create_current_one_rtt_decrypter(&self) -> Option<Rc<PacketCrypter>>;
    fn create_current_one_rtt_encrypter(&self) -> Option<Rc<PacketCrypter>>;
    fn on_key_update(&self);
    fn on_decrypted_first_packet_in_key_phase(&self);
    /// lastReceivedPacketInfo.decryptedLevel
    fn last_decrypted_level(&self) -> EncryptionLevel;
    /// conn.err
    fn connection_error(&self) -> Option<QuicError>;
}

/// QuicStreamFrameDataProducer, implemented by the session.
pub(super) trait StreamFrameDataProducer {
    fn write_stream_data(
        &self,
        id: u32,
        offset: u64,
        data_length: u64,
        writer: &mut QuicDataWriter,
    ) -> WriteStreamDataResult;
    fn write_crypto_data(
        &self,
        level: EncryptionLevel,
        offset: u64,
        data_length: u64,
        writer: &mut QuicDataWriter,
    ) -> bool;
    fn get_flow_control_send_window_size(&self, id: u32) -> u64;
}

#[derive(Clone)]
pub(super) struct QuicFramer {
    pub(super) detailed_error: RefCell<Cow<'static, str>>,
    pub(super) visitor: RefCell<Option<Weak<dyn QuicFramerConnection>>>,
    pub(super) error_code: Cell<QuicErrorCode>,
    pub(super) largest_decrypted_packet_numbers: [Cell<u64>; SPACE_COUNT],
    pub(super) version: ParsedQuicVersion,
    pub(super) decrypter: [RefCell<Option<Rc<PacketCrypter>>>; LEVEL_COUNT],
    pub(super) encrypter: [RefCell<Option<Rc<PacketCrypter>>>; LEVEL_COUNT],

    pub(super) support_key_update_for_connection: Cell<bool>,
    pub(super) current_key_phase_bit: Cell<bool>,
    pub(super) key_update_performed: Cell<bool>,
    pub(super) current_key_phase_first_received_packet_number: Cell<u64>,
    pub(super) potential_peer_key_update_attempt_count: Cell<u64>,
    pub(super) previous_decrypter: RefCell<Option<Rc<PacketCrypter>>>,
    pub(super) next_decrypter: RefCell<Option<Rc<PacketCrypter>>>,

    pub(super) data_producer: RefCell<Option<Weak<dyn StreamFrameDataProducer>>>,
    pub(super) is_processing_packet: Cell<bool>,
    pub(super) expected_client_connection_id_length: Cell<u8>,
    pub(super) drop_incoming_retry_packets: Cell<bool>,
    pub(super) last_written_packet_number_length: Cell<usize>,
    pub(super) peer_ack_delay_exponent: Cell<u32>,
    pub(super) local_ack_delay_exponent: Cell<u32>,
    pub(super) current_frame_type: Cell<u64>,
    pub(super) previous_frame_type: Cell<u64>,
}

impl QuicFramer {
    pub(super) fn new() -> QuicFramer {
        QuicFramer {
            detailed_error: RefCell::new(Cow::Borrowed("")),
            visitor: RefCell::new(None),
            error_code: Cell::new(Q_NO_ERROR),
            largest_decrypted_packet_numbers: std::array::from_fn(|_| Cell::new(NO_PACKET_NUMBER)),
            version: SUPPORTED_QUIC_VERSION_FOR_PROXYING,
            decrypter: Default::default(),
            encrypter: Default::default(),
            support_key_update_for_connection: Cell::new(false),
            current_key_phase_bit: Cell::new(false),
            key_update_performed: Cell::new(false),
            current_key_phase_first_received_packet_number: Cell::new(NO_PACKET_NUMBER),
            potential_peer_key_update_attempt_count: Cell::new(0),
            previous_decrypter: RefCell::new(None),
            next_decrypter: RefCell::new(None),
            data_producer: RefCell::new(None),
            is_processing_packet: Cell::new(false),
            expected_client_connection_id_length: Cell::new(0),
            drop_incoming_retry_packets: Cell::new(false),
            last_written_packet_number_length: Cell::new(0),
            peer_ack_delay_exponent: Cell::new(DEFAULT_ACK_DELAY_EXPONENT),
            local_ack_delay_exponent: Cell::new(DEFAULT_ACK_DELAY_EXPONENT),
            current_frame_type: Cell::new(0),
            previous_frame_type: Cell::new(0),
        }
    }

    /// Replaces the framer of a closed connection. A caller can still hold it,
    /// so the keys and the callbacks are released in place.
    pub(super) fn discard(&self) {
        self.assign(QuicFramer::new());
    }

    /// `*framer = value` in Go. The version never changes.
    pub(super) fn assign(&self, value: QuicFramer) {
        let QuicFramer {
            detailed_error,
            visitor,
            error_code,
            largest_decrypted_packet_numbers,
            version: _,
            decrypter,
            encrypter,
            support_key_update_for_connection,
            current_key_phase_bit,
            key_update_performed,
            current_key_phase_first_received_packet_number,
            potential_peer_key_update_attempt_count,
            previous_decrypter,
            next_decrypter,
            data_producer,
            is_processing_packet,
            expected_client_connection_id_length,
            drop_incoming_retry_packets,
            last_written_packet_number_length,
            peer_ack_delay_exponent,
            local_ack_delay_exponent,
            current_frame_type,
            previous_frame_type,
        } = value;
        self.detailed_error.swap(&detailed_error);
        self.visitor.swap(&visitor);
        self.error_code.swap(&error_code);
        for (current, new) in self.largest_decrypted_packet_numbers.iter().zip(&largest_decrypted_packet_numbers) {
            current.swap(new);
        }
        for (current, new) in self.decrypter.iter().zip(&decrypter) {
            current.swap(new);
        }
        for (current, new) in self.encrypter.iter().zip(&encrypter) {
            current.swap(new);
        }
        self.support_key_update_for_connection.swap(&support_key_update_for_connection);
        self.current_key_phase_bit.swap(&current_key_phase_bit);
        self.key_update_performed.swap(&key_update_performed);
        self.current_key_phase_first_received_packet_number.swap(&current_key_phase_first_received_packet_number);
        self.potential_peer_key_update_attempt_count.swap(&potential_peer_key_update_attempt_count);
        self.previous_decrypter.swap(&previous_decrypter);
        self.next_decrypter.swap(&next_decrypter);
        self.data_producer.swap(&data_producer);
        self.is_processing_packet.swap(&is_processing_packet);
        self.expected_client_connection_id_length.swap(&expected_client_connection_id_length);
        self.drop_incoming_retry_packets.swap(&drop_incoming_retry_packets);
        self.last_written_packet_number_length.swap(&last_written_packet_number_length);
        self.peer_ack_delay_exponent.swap(&peer_ack_delay_exponent);
        self.local_ack_delay_exponent.swap(&local_ack_delay_exponent);
        self.current_frame_type.swap(&current_frame_type);
        self.previous_frame_type.swap(&previous_frame_type);
    }

    pub(super) fn set_detailed_error(&self, detail: impl Into<Cow<'static, str>>) {
        *self.detailed_error.borrow_mut() = detail.into();
    }

    pub(super) fn detailed_error(&self) -> String {
        self.detailed_error.borrow().to_string()
    }

    pub(super) fn visitor(&self) -> Option<Rc<dyn QuicFramerConnection>> {
        self.visitor.borrow().as_ref().and_then(Weak::upgrade)
    }

    pub(super) fn data_producer(&self) -> Option<Rc<dyn StreamFrameDataProducer>> {
        self.data_producer.borrow().as_ref().and_then(Weak::upgrade)
    }

    pub(super) fn encrypter(&self, level: EncryptionLevel) -> Option<Rc<PacketCrypter>> {
        self.encrypter[level.idx()].borrow().clone()
    }

    pub(super) fn decrypter(&self, level: EncryptionLevel) -> Option<Rc<PacketCrypter>> {
        self.decrypter[level.idx()].borrow().clone()
    }

    pub(super) fn has_encrypter(&self, level: EncryptionLevel) -> bool {
        self.encrypter[level.idx()].borrow().is_some()
    }

    pub(super) fn has_decrypter(&self, level: EncryptionLevel) -> bool {
        self.decrypter[level.idx()].borrow().is_some()
    }

    pub(super) fn has_an_encrypter_for_space(&self, space: PacketNumberSpace) -> bool {
        match space {
            PacketNumberSpace::InitialData => self.has_encrypter(EncryptionLevel::Initial),
            PacketNumberSpace::HandshakeData => self.has_encrypter(EncryptionLevel::Handshake),
            PacketNumberSpace::ApplicationData => {
                self.has_encrypter(EncryptionLevel::EarlyData) || self.has_encrypter(EncryptionLevel::Application)
            }
            PacketNumberSpace::SpaceCount => false,
        }
    }

    pub(super) fn get_encryption_level_to_send_application_data(&self) -> EncryptionLevel {
        if !self.has_an_encrypter_for_space(PacketNumberSpace::ApplicationData) {
            return EncryptionLevel::LevelCount;
        }
        if self.has_encrypter(EncryptionLevel::Application) {
            return EncryptionLevel::Application;
        }
        EncryptionLevel::EarlyData
    }

    pub(super) fn process_packet(&self, packet: &[u8]) -> Result<bool, QuicError> {
        self.is_processing_packet.set(true);
        let processed = self.process_packet_internal(packet);
        self.is_processing_packet.set(false);
        processed
    }

    fn process_packet_internal(&self, packet: &[u8]) -> Result<bool, QuicError> {
        let visitor = self.visitor().expect("a framer only processes packets for its connection");
        let mut reader = QuicDataReader::new(packet);
        visitor.on_packet();

        let mut header = PacketHeader::new();
        if !self.process_ietf_packet_header(&mut reader, &mut header) {
            self.raise_error(Q_INVALID_PACKET_HEADER)?;
            return Ok(false);
        }
        if !visitor.on_unauthenticated_public_header(&header) {
            return Ok(true);
        }
        if is_version_negotiation(&header) {
            return self.process_version_negotiation_packet(&mut reader, &header, &*visitor);
        }
        if header.version_flag && header.version != self.version {
            self.set_detailed_error("Client received unexpected version.");
            self.raise_error(Q_PACKET_WRONG_VERSION)?;
            return Ok(false);
        }

        if header.long_packet_type == QuicLongHeaderType::RetryPacket {
            self.process_retry_packet(&mut reader, &header, &*visitor)
        } else if packet.len() <= MAX_INCOMING_PACKET_SIZE {
            let mut buffer = [0u8; MAX_INCOMING_PACKET_SIZE];
            self.process_ietf_data_packet(&mut reader, &mut header, packet, &mut buffer, &*visitor)
        } else {
            let mut large_buffer = vec![0u8; packet.len()];
            self.process_ietf_data_packet(&mut reader, &mut header, packet, &mut large_buffer, &*visitor)
        }
    }

    fn process_ietf_data_packet(
        &self,
        encrypted_reader: &mut QuicDataReader,
        header: &mut PacketHeader,
        packet: &[u8],
        decrypted_buffer: &mut [u8],
        visitor: &dyn QuicFramerConnection,
    ) -> Result<bool, QuicError> {
        header.length_length = 0;
        header.remaining_packet_length = 0;
        if header.form == PacketHeaderFormat::IetfShortHeaderPacket {
            let remaining = encrypted_reader.peek_remaining_payload();
            if remaining.len() >= header.possible_stateless_reset_token.len() {
                header.has_possible_stateless_reset_token = true;
                let start = remaining.len() - header.possible_stateless_reset_token.len();
                header.possible_stateless_reset_token.copy_from_slice(&remaining[start..]);
            }
        }
        if !self.maybe_process_ietf_length(encrypted_reader, header, visitor) {
            self.raise_error(Q_INVALID_PACKET_HEADER)?;
            return Ok(false);
        }

        // This client always uses IETF packet number spaces.
        let pn_space = header.get_packet_number_space();
        if pn_space == PacketNumberSpace::SpaceCount {
            self.raise_error(Q_INVALID_PACKET_HEADER)?;
            return Ok(false);
        }
        let base_packet_number = self.largest_decrypted_packet_numbers[pn_space.idx()].get();
        let mut full_packet_number = 0u64;
        let expected_decryption_level = header.get_encryption_level();
        let mut associated_data_length = 0;
        let mut hp_removal_failed = false;
        let decrypter = self.decrypter(expected_decryption_level);
        match &decrypter {
            None => hp_removal_failed = true,
            Some(decrypter) => {
                match remove_header_protection(
                    encrypted_reader,
                    header,
                    base_packet_number,
                    decrypter,
                    &mut full_packet_number,
                    decrypted_buffer,
                ) {
                    Some(length) => associated_data_length = length,
                    None => hp_removal_failed = true,
                }
            }
        }
        if hp_removal_failed || !is_valid_full_packet_number(full_packet_number, self.version) {
            if self.is_ietf_stateless_reset_packet(header, visitor) {
                visitor.on_authenticated_ietf_stateless_reset_packet()?;
                return Ok(true);
            }
            if hp_removal_failed {
                visitor.on_undecryptable_packet(
                    encrypted_reader.full_payload(),
                    expected_decryption_level,
                    decrypter.is_some(),
                )?;
                let missing_key = if decrypter.is_none() { " (missing key)" } else { "" };
                self.set_detailed_error(format!(
                    "Unable to decrypt {expected_decryption_level} header protection{missing_key}."
                ));
                self.raise_error(Q_DECRYPTION_FAILURE)?;
                return Ok(false);
            }
            self.set_detailed_error("packet numbers cannot be 0.");
            self.raise_error(Q_INVALID_PACKET_HEADER)?;
            return Ok(false);
        }
        header.packet_number = full_packet_number;
        if let Err(err) = visitor.on_unauthenticated_header() {
            self.set_detailed_error("Visitor asked to stop processing of unauthenticated header.");
            return Err(err);
        }
        let encrypted = encrypted_reader.read_remaining_payload();
        let (associated_data, payload_buffer) = decrypted_buffer.split_at_mut(associated_data_length);
        let decrypted = self.decrypt_payload(encrypted, associated_data, header, payload_buffer, visitor)?;
        let Some(decrypted_length) = decrypted else {
            if self.is_ietf_stateless_reset_packet(header, visitor) {
                visitor.on_authenticated_ietf_stateless_reset_packet()?;
                return Ok(true);
            }
            visitor.on_undecryptable_packet(
                encrypted_reader.full_payload(),
                expected_decryption_level,
                decrypter.is_some(),
            )?;
            self.set_detailed_error(format!(
                "Unable to decrypt {} payload with reconstructed packet number {} (largest decrypted was {}).",
                expected_decryption_level,
                packet_number_to_string(header.packet_number),
                packet_number_to_string(base_packet_number)
            ));
            self.raise_error(Q_DECRYPTION_FAILURE)?;
            return Ok(false);
        };
        if packet.len() > MAX_INCOMING_PACKET_SIZE {
            self.set_detailed_error("Packet too large.");
            self.raise_error(Q_PACKET_TOO_LARGE)?;
            return Ok(false);
        }
        let mut reader = QuicDataReader::new(&payload_buffer[..decrypted_length]);
        let decrypted_level = visitor.last_decrypted_level();
        let largest = &self.largest_decrypted_packet_numbers[get_packet_number_space(decrypted_level).idx()];
        let mut number = largest.get();
        update_max_packet_number(&mut number, header.packet_number);
        largest.set(number);
        if !visitor.on_packet_header(header) {
            return Ok(true);
        }
        self.current_frame_type.set(0);
        self.previous_frame_type.set(0);
        let result = self.process_ietf_frame_data(&mut reader, header, decrypted_level, visitor);
        self.current_frame_type.set(0);
        self.previous_frame_type.set(0);
        match result {
            Ok(()) | Err(QuicError::StopPacketProcessing) => {}
            Err(err) => return Err(err),
        }
        visitor.on_packet_complete()?;
        Ok(true)
    }

    pub(super) fn is_ietf_stateless_reset_packet(&self, header: &PacketHeader, visitor: &dyn QuicFramerConnection) -> bool {
        header.form == PacketHeaderFormat::IetfShortHeaderPacket
            && header.has_possible_stateless_reset_token
            && visitor.is_valid_stateless_reset_token(&header.possible_stateless_reset_token)
    }

    /// Ok means that the visitor keeps the connection open, or that there is
    /// no visitor.
    pub(super) fn raise_error(&self, code: QuicErrorCode) -> VisitorResult {
        self.error_code.set(code);
        if let Some(visitor) = self.visitor() {
            return visitor.on_error(self);
        }
        Ok(())
    }
}
