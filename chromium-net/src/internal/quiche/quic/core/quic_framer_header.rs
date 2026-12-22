// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) fn delta(a: u64, b: u64) -> u64 {
    a.abs_diff(b)
}

pub(super) fn closest_to(target: u64, a: u64, b: u64) -> u64 {
    if delta(target, a) < delta(target, b) {
        return a;
    }
    b
}

/// QUICHE compares all three packet-number epochs. In particular equality
/// with the midpoint is resolved in favour of the second argument.
pub(super) fn calculate_packet_number_from_wire(n: usize, base: u64, number: u64) -> u64 {
    if base == NO_PACKET_NUMBER {
        return number;
    }
    let epoch_delta = 1u64 << (8 * n);
    let next_packet_number = base.wrapping_add(1);
    let epoch = base & !(epoch_delta - 1);
    let (prev_epoch, next_epoch) = (epoch.wrapping_sub(epoch_delta), epoch.wrapping_add(epoch_delta));
    closest_to(
        next_packet_number,
        epoch.wrapping_add(number),
        closest_to(next_packet_number, prev_epoch.wrapping_add(number), next_epoch.wrapping_add(number)),
    )
}

impl PacketHeader {
    /// quic_framer.cc GetPacketNumberSpace and GetEncryptionLevel dispatch on
    /// header.form. Only the IETF short and long forms reach this framer.
    pub(super) fn get_packet_number_space(&self) -> PacketNumberSpace {
        match self.form {
            PacketHeaderFormat::GoogleQuicQ043Packet => {}
            PacketHeaderFormat::IetfShortHeaderPacket => return PacketNumberSpace::ApplicationData,
            PacketHeaderFormat::IetfLongHeaderPacket => match self.long_packet_type {
                QuicLongHeaderType::InitialPacket => return PacketNumberSpace::InitialData,
                QuicLongHeaderType::HandshakePacket => return PacketNumberSpace::HandshakeData,
                QuicLongHeaderType::ZeroRTTProtected => return PacketNumberSpace::ApplicationData,
                QuicLongHeaderType::VersionNegotiation
                | QuicLongHeaderType::RetryPacket
                | QuicLongHeaderType::InvalidPacketType => {}
            },
        }
        PacketNumberSpace::SpaceCount
    }

    pub(super) fn get_encryption_level(&self) -> EncryptionLevel {
        match self.form {
            PacketHeaderFormat::GoogleQuicQ043Packet => {}
            PacketHeaderFormat::IetfShortHeaderPacket => return EncryptionLevel::Application,
            PacketHeaderFormat::IetfLongHeaderPacket => match self.long_packet_type {
                QuicLongHeaderType::InitialPacket => return EncryptionLevel::Initial,
                QuicLongHeaderType::HandshakePacket => return EncryptionLevel::Handshake,
                QuicLongHeaderType::ZeroRTTProtected => return EncryptionLevel::EarlyData,
                QuicLongHeaderType::VersionNegotiation
                | QuicLongHeaderType::RetryPacket
                | QuicLongHeaderType::InvalidPacketType => {}
            },
        }
        EncryptionLevel::LevelCount
    }
}

pub(super) fn get_ietf_packet_header_format(type_byte: u8) -> PacketHeaderFormat {
    if type_byte & FLAG_LONG_HEADER != 0 {
        return PacketHeaderFormat::IetfLongHeaderPacket;
    }
    PacketHeaderFormat::IetfShortHeaderPacket
}

pub(super) fn is_long_header(type_byte: u8) -> bool {
    type_byte & FLAG_LONG_HEADER != 0
}

pub(super) fn get_min_packet_number_length(number: u64) -> u8 {
    match number {
        n if n < 1 << 8 => 1,
        n if n < 1 << 16 => 2,
        n if n < 1 << 32 => 4,
        _ => 6,
    }
}

pub(super) const HP_SAMPLE_LEN: usize = 16;

pub(super) const PROX_VERSION_LABEL: u32 = 0x50524f58;

pub(super) fn packet_is_ietf_quic(
    reader: &QuicDataReader,
    parsed_version: ParsedQuicVersion,
    version_label: u32,
    first_byte: u8,
) -> bool {
    if parsed_version.is_known() {
        return parsed_version.is_ietf_quic();
    }
    if quic_version_label_uses4_bit_connection_id_length(version_label) {
        return false;
    }
    if reader.is_done_reading() {
        return true;
    }
    let connection_id_length_byte = reader.peek_byte();
    if first_byte == 0xc0
        && connection_id_length_byte & 0x0f == 0
        && connection_id_length_byte >= 0x50
        && version_label == 0xcabadaba
    {
        return false;
    }
    if connection_id_length_byte & 0x0f == 0
        && connection_id_length_byte >= 0x20
        && version_label == PROX_VERSION_LABEL
    {
        return false;
    }
    true
}

pub(super) fn get_long_header_type(first: u8, version: ParsedQuicVersion) -> QuicLongHeaderType {
    use QuicLongHeaderType::*;
    match ((first & 0x30) >> 4, version.uses_v2_packet_types()) {
        (0, true) => RetryPacket,
        (0, false) => InitialPacket,
        (1, true) => InitialPacket,
        (1, false) => ZeroRTTProtected,
        (2, true) => ZeroRTTProtected,
        (2, false) => HandshakePacket,
        (3, true) => HandshakePacket,
        (3, false) => RetryPacket,
        _ => InvalidPacketType,
    }
}

pub(super) fn get_long_header_packet_number_length(first: u8) -> u8 {
    (first & 3) + 1
}

pub(super) const CONNECTION_ID_LENGTH_ADJUSTMENT: u8 = 3;
pub(super) const DESTINATION_CONNECTION_ID_LENGTH_MASK: u8 = 0xf0;
pub(super) const SOURCE_CONNECTION_ID_LENGTH_MASK: u8 = 0x0f;

/// An empty string means success, as in Go.
pub(super) fn parse_long_header_connection_ids<'a>(
    r: &mut QuicDataReader<'a>,
    has_length_prefix: bool,
    version_label: u32,
    destination: &mut &'a [u8],
    source: &mut &'a [u8],
) -> &'static str {
    if has_length_prefix {
        if !r.read_string_piece8(destination) {
            return "Unable to read destination connection ID.";
        }
        if !r.read_string_piece8(source) {
            if version_label == PROX_VERSION_LABEL {
                return "";
            }
            return "Unable to read source connection ID.";
        }
    } else {
        let mut lengths = 0u8;
        if !r.read_uint8(&mut lengths) {
            return "Unable to read connection ID lengths.";
        }
        let mut dcil = (lengths & DESTINATION_CONNECTION_ID_LENGTH_MASK) >> 4;
        if dcil != 0 {
            dcil += CONNECTION_ID_LENGTH_ADJUSTMENT;
        }
        let mut scil = lengths & SOURCE_CONNECTION_ID_LENGTH_MASK;
        if scil != 0 {
            scil += CONNECTION_ID_LENGTH_ADJUSTMENT;
        }
        if !r.read_string_piece(destination, dcil as u64) {
            return "Unable to read destination connection ID.";
        }
        if !r.read_string_piece(source, scil as u64) {
            return "Unable to read source connection ID.";
        }
    }
    ""
}

pub(super) fn process_version_label(r: &mut QuicDataReader, label: &mut u32) -> bool {
    r.read_uint32(label)
}

/// Only the IETF path is used. Connection IDs borrow the packet bytes until
/// ProcessIetfPacketHeader has accepted the public header.
pub(super) fn parse_public_header<'a>(
    r: &mut QuicDataReader<'a>,
    expected_length: u8,
    h: &mut PacketHeader,
    destination: &mut &'a [u8],
    source: &mut &'a [u8],
) -> &'static str {
    h.version_flag = false;
    let mut version_label = 0u32;
    h.version = VERSION_UNSUPPORTED;
    *source = &[];
    h.long_packet_type = QuicLongHeaderType::InvalidPacketType;
    h.retry_token_length_length = 0;
    h.retry_token = Vec::new();
    if !r.read_uint8(&mut h.type_byte) {
        return "Unable to read first byte.";
    }
    h.form = get_ietf_packet_header_format(h.type_byte);
    if h.form == PacketHeaderFormat::IetfShortHeaderPacket {
        if !r.read_string_piece(destination, expected_length as u64) {
            return "Unable to read destination connection ID.";
        }
        return "";
    }
    h.version_flag = true;
    if !process_version_label(r, &mut version_label) {
        return "Unable to read protocol version.";
    }
    if version_label == 0 {
        h.long_packet_type = QuicLongHeaderType::VersionNegotiation;
    }
    h.version = parse_quic_version_label(version_label);
    let has_length_prefix = packet_is_ietf_quic(r, h.version, version_label, h.type_byte);
    let detail = parse_long_header_connection_ids(r, has_length_prefix, version_label, destination, source);
    if !detail.is_empty() {
        return detail;
    }
    if !h.version.is_known() {
        return "";
    }
    h.long_packet_type = get_long_header_type(h.type_byte, h.version);
    match h.long_packet_type {
        QuicLongHeaderType::InvalidPacketType => return "Unable to parse long packet type.",
        QuicLongHeaderType::InitialPacket => {
            if !h.version.is_ietf_quic() {
                return "";
            }
        }
        _ => return "",
    }
    h.retry_token_length_length = r.peek_var_int62_length() as u8;
    let mut token_length = 0u64;
    if !r.read_var_int62(&mut token_length) {
        h.retry_token_length_length = 0;
        return "Unable to read retry token length.";
    }
    let mut retry_token: &[u8] = &[];
    if !r.read_string_piece(&mut retry_token, token_length) {
        return "Unable to read retry token.";
    }
    h.retry_token = retry_token.to_vec();
    ""
}

pub(super) fn is_version_negotiation(header: &PacketHeader) -> bool {
    header.form == PacketHeaderFormat::IetfLongHeaderPacket
        && header.long_packet_type == QuicLongHeaderType::VersionNegotiation
}

pub(super) fn packet_number_length_to_on_wire_value(length: u8) -> u8 {
    length - 1
}

pub(super) fn long_header_type_to_on_wire_value(typ: QuicLongHeaderType, version: ParsedQuicVersion) -> u8 {
    let v2 = version.uses_v2_packet_types();
    match typ {
        QuicLongHeaderType::InitialPacket => (v2 as u8) << 4,
        QuicLongHeaderType::ZeroRTTProtected => (1 + v2 as u8) << 4,
        QuicLongHeaderType::HandshakePacket => (2 + v2 as u8) << 4,
        QuicLongHeaderType::RetryPacket => {
            if v2 {
                return 0;
            }
            3 << 4
        }
        QuicLongHeaderType::VersionNegotiation => 0xf0,
        QuicLongHeaderType::InvalidPacketType => 0xff,
    }
}

/// This client always uses the length-prefixed IETF format for long headers.
pub(super) fn append_ietf_connection_ids(
    version_flag: bool,
    destination: &ConnectionID,
    source: &ConnectionID,
    w: &mut QuicDataWriter,
) -> bool {
    if !version_flag {
        return w.write_connection_id(destination);
    }
    w.write_length_prefixed_connection_id(destination) && w.write_length_prefixed_connection_id(source)
}

pub(super) fn is_valid_packet_number_length(length: u8) -> bool {
    matches!(length, 1 | 2 | 4 | 6 | 8)
}

pub(super) fn is_valid_full_packet_number(pn: u64, version: ParsedQuicVersion) -> bool {
    pn > 0 || version.is_ietf_quic()
}

pub(super) fn append_packet_number(n: u8, number: u64, w: &mut QuicDataWriter) -> bool {
    if !is_valid_packet_number_length(n) {
        return false;
    }
    w.write_bytes_to_uint64(n as usize, number)
}

pub(super) fn process_and_calculate_packet_number(
    r: &mut QuicDataReader,
    n: usize,
    base: u64,
    number: &mut u64,
) -> bool {
    let mut wire = 0u64;
    if !r.read_bytes_to_uint64(n, &mut wire) {
        return false;
    }
    *number = calculate_packet_number_from_wire(n, base, wire);
    true
}

/// Associated data is unmasked in separate storage. A queued packet can be
/// retried with a new decrypter without undoing any changes to the ciphertext.
/// Returns the length of the associated data at the start of `scratch`.
pub(super) fn remove_header_protection(
    r: &mut QuicDataReader,
    h: &mut PacketHeader,
    base: u64,
    c: &PacketCrypter,
    full_packet_number: &mut u64,
    scratch: &mut [u8],
) -> Option<usize> {
    let mut sample_reader = QuicDataReader::new(r.peek_remaining_payload());
    let mut pn: &[u8] = &[];
    if !sample_reader.read_string_piece(&mut pn, 4) {
        return None;
    }
    let mask = c.read_header_protection_mask(&mut sample_reader)?;
    let mut mask_reader = QuicDataReader::new(&mask);
    let bitmask = if is_long_header(h.type_byte) { 0x0f } else { 0x1fu8 };
    let mut mask_byte = 0u8;
    if !mask_reader.read_uint8(&mut mask_byte) {
        return None;
    }
    h.type_byte ^= mask_byte & bitmask;
    h.packet_number_length = (h.type_byte & 3) + 1;
    let mut pn_buffer = [0u8; 4];
    let mut pn_writer = QuicDataWriter::new(&mut pn_buffer);
    for _ in 0..h.packet_number_length {
        let (mut protected_byte, mut pn_mask_byte) = (0u8, 0u8);
        if !mask_reader.read_uint8(&mut pn_mask_byte)
            || !r.read_uint8(&mut protected_byte)
            || !pn_writer.write_uint8(protected_byte ^ pn_mask_byte)
        {
            return None;
        }
    }
    let mut pn_reader = QuicDataReader::new(pn_writer.data());
    if !process_and_calculate_packet_number(
        &mut pn_reader,
        h.packet_number_length as usize,
        base,
        full_packet_number,
    ) {
        return None;
    }
    let ad_len = h.get_packet_header_size();
    if ad_len != r.pos() || ad_len > scratch.len() {
        return None;
    }
    let ad = &mut scratch[..ad_len];
    ad.copy_from_slice(r.previously_read_payload());
    let mut ad_writer = QuicDataWriter::new(ad);
    if !ad_writer.write_uint8(h.type_byte) {
        return None;
    }
    let skip = ad_writer.remaining() - h.packet_number_length as usize;
    if !ad_writer.seek(skip) || !ad_writer.write_bytes(pn_writer.data()) {
        return None;
    }
    Some(ad_len)
}

impl QuicFramer {
    fn validate_received_connection_ids(&self, h: &PacketHeader) -> bool {
        // The framer validates against its active version even when the long
        // header advertises a different version or a reserved label.
        let skip_server_connection_id_validation = h.form == PacketHeaderFormat::IetfShortHeaderPacket;
        if !skip_server_connection_id_validation
            && !is_connection_id_valid_for_version(h.get_server_connection_id_as_recipient(), self.version)
        {
            self.set_detailed_error("Received server connection ID with invalid length.");
            return false;
        }
        if self.version.is_ietf_quic()
            && !is_connection_id_valid_for_version(h.get_client_connection_id_as_recipient(), self.version)
        {
            self.set_detailed_error("Received client connection ID with invalid length.");
            return false;
        }
        true
    }

    pub(super) fn process_ietf_packet_header(&self, r: &mut QuicDataReader, h: &mut PacketHeader) -> bool {
        *h = PacketHeader::new();
        let (mut destination, mut source): (&[u8], &[u8]) = (&[], &[]);
        let detail = parse_public_header(
            r,
            self.expected_client_connection_id_length.get(),
            h,
            &mut destination,
            &mut source,
        );
        if !detail.is_empty() {
            self.set_detailed_error(detail);
            return false;
        }
        h.destination_connection_id = ConnectionID::new(destination);
        h.source_connection_id = ConnectionID::new(source);
        h.destination_connection_id_included = ConnectionIDIncluded::ConnectionIDPresent;
        h.source_connection_id_included = if h.version_flag {
            ConnectionIDIncluded::ConnectionIDPresent
        } else {
            ConnectionIDIncluded::ConnectionIDAbsent
        };
        if !self.validate_received_connection_ids(h) {
            return false;
        }
        if h.version_flag
            && h.long_packet_type != QuicLongHeaderType::VersionNegotiation
            && h.type_byte & FLAG_FIXED_BIT == 0
        {
            self.set_detailed_error("Fixed bit is 0 in long header.");
            return false;
        }
        if !h.version_flag && h.type_byte & FLAG_FIXED_BIT == 0 {
            self.set_detailed_error("Fixed bit is 0 in short header.");
            return false;
        }
        if !h.version_flag {
            h.spin_bit = h.type_byte & FLAG_SPIN_BIT != 0;
            return true;
        }
        if h.long_packet_type == QuicLongHeaderType::RetryPacket {
            return true;
        }
        if h.version.is_known() && !h.version.is_ietf_quic() {
            h.packet_number_length = get_long_header_packet_number_length(h.type_byte);
        }
        true
    }

    fn maybe_process_coalesced_packet(
        &self,
        r: &QuicDataReader,
        remaining_bytes_length: u64,
        h: &PacketHeader,
        visitor: &dyn QuicFramerConnection,
    ) {
        if h.remaining_packet_length >= remaining_bytes_length {
            return;
        }
        let remaining = r.peek_remaining_payload();
        let data = &remaining[h.remaining_packet_length as usize..];
        let mut reader = QuicDataReader::new(data);
        let mut other = PacketHeader::new();
        if !self.process_ietf_packet_header(&mut reader, &mut other) {
            return;
        }
        if other.destination_connection_id != h.destination_connection_id {
            return;
        }
        visitor.on_coalesced_packet(data);
    }

    pub(super) fn maybe_process_ietf_length(
        &self,
        r: &mut QuicDataReader,
        h: &mut PacketHeader,
        visitor: &dyn QuicFramerConnection,
    ) -> bool {
        if !h.version.is_ietf_quic()
            || h.form != PacketHeaderFormat::IetfLongHeaderPacket
            || !matches!(
                h.long_packet_type,
                QuicLongHeaderType::InitialPacket
                    | QuicLongHeaderType::HandshakePacket
                    | QuicLongHeaderType::ZeroRTTProtected
            )
        {
            return true;
        }
        h.length_length = r.peek_var_int62_length() as u8;
        if !r.read_var_int62(&mut h.remaining_packet_length) {
            self.set_detailed_error("Unable to read long header payload length.");
            return false;
        }
        let remaining_bytes_length = r.bytes_remaining() as u64;
        if h.remaining_packet_length > remaining_bytes_length {
            self.set_detailed_error("Long header payload length longer than packet.");
            return false;
        }
        self.maybe_process_coalesced_packet(r, remaining_bytes_length, h, visitor);
        if !r.truncate_remaining(h.remaining_packet_length as usize) {
            self.set_detailed_error("Length TruncateRemaining failed.");
            return false;
        }
        true
    }

    pub(super) fn process_version_negotiation_packet(
        &self,
        r: &mut QuicDataReader,
        header: &PacketHeader,
        visitor: &dyn QuicFramerConnection,
    ) -> Result<bool, QuicError> {
        let mut packet = VersionNegotiationPacket {
            connection_id: header.get_server_connection_id_as_recipient().clone(),
            versions: Vec::new(),
        };
        loop {
            let mut version_label = 0u32;
            if !process_version_label(r, &mut version_label) {
                self.set_detailed_error("Unable to read supported version in negotiation.");
                self.raise_error(Q_INVALID_VERSION_NEGOTIATION_PACKET)?;
                return Ok(false);
            }
            let parsed_version = parse_quic_version_label(version_label);
            if parsed_version != VERSION_UNSUPPORTED {
                packet.versions.push(parsed_version);
            }
            if r.is_done_reading() {
                break;
            }
        }
        visitor.on_version_negotiation_packet(&packet)?;
        Ok(true)
    }

    pub(super) fn process_retry_packet(
        &self,
        r: &mut QuicDataReader,
        header: &PacketHeader,
        visitor: &dyn QuicFramerConnection,
    ) -> Result<bool, QuicError> {
        if self.drop_incoming_retry_packets.get() {
            return Ok(true);
        }
        let remaining = r.bytes_remaining();
        if remaining <= RETRY_INTEGRITY_TAG_LENGTH {
            self.set_detailed_error("Retry packet too short to parse integrity tag.");
            return Ok(false);
        }
        let retry_token_length = remaining - RETRY_INTEGRITY_TAG_LENGTH;
        let mut retry_token: &[u8] = &[];
        if !r.read_string_piece(&mut retry_token, retry_token_length as u64) {
            self.set_detailed_error("Failed to read retry token.");
            return Ok(false);
        }
        let retry_without_tag = r.previously_read_payload();
        let integrity_tag = r.read_remaining_payload();
        visitor.on_retry_packet(&header.source_connection_id, retry_token, integrity_tag, retry_without_tag)?;
        Ok(true)
    }

    fn append_ietf_header_type_byte(&self, h: &PacketHeader, w: &mut QuicDataWriter) -> bool {
        let mut first;
        if h.version_flag {
            first = FLAG_LONG_HEADER
                | FLAG_FIXED_BIT
                | long_header_type_to_on_wire_value(h.long_packet_type, self.version)
                | packet_number_length_to_on_wire_value(h.packet_number_length);
        } else {
            first = FLAG_FIXED_BIT;
            if self.current_key_phase_bit.get() {
                first |= FLAG_KEY_PHASE_BIT;
            }
            if h.spin_bit {
                first |= FLAG_SPIN_BIT;
            }
            first |= packet_number_length_to_on_wire_value(h.packet_number_length);
        }
        w.write_uint8(first)
    }

    /// Returns the offset of the length field.
    pub(super) fn append_ietf_packet_header(&self, h: &PacketHeader, w: &mut QuicDataWriter) -> Option<usize> {
        if !self.append_ietf_header_type_byte(h, w) {
            return None;
        }
        if h.version_flag && !w.write_uint32(create_quic_version_label(self.version)) {
            return None;
        }
        let empty = ConnectionID::default();
        let (mut destination, mut source) = (&empty, &empty);
        if h.destination_connection_id_included != ConnectionIDIncluded::ConnectionIDAbsent {
            destination = &h.destination_connection_id;
        }
        if h.source_connection_id_included != ConnectionIDIncluded::ConnectionIDAbsent {
            source = &h.source_connection_id;
        }
        if !append_ietf_connection_ids(h.version_flag, destination, source, w) {
            return None;
        }
        let mut length_offset = 0;
        if h.version_flag {
            if h.long_packet_type == QuicLongHeaderType::InitialPacket {
                if !w.write_var_int62_with_forced_length(
                    h.retry_token.len() as u64,
                    h.retry_token_length_length as usize,
                ) {
                    return None;
                }
                if !h.retry_token.is_empty() && !w.write_bytes(&h.retry_token) {
                    return None;
                }
            }
            length_offset = w.length();
            w.write_var_int62(256);
        }
        if !append_packet_number(h.packet_number_length, h.packet_number, w) {
            return None;
        }
        self.last_written_packet_number_length.set(h.packet_number_length as usize);
        Some(length_offset)
    }

    pub(super) fn write_ietf_long_header_length(
        &self,
        h: &PacketHeader,
        w: &mut QuicDataWriter,
        offset: usize,
        level: EncryptionLevel,
    ) -> bool {
        if !self.version.is_ietf_quic() || !h.version_flag || offset == 0 {
            return true;
        }
        let length_length = DEFAULT_LONG_HEADER_LENGTH_LENGTH as usize;
        if w.length() < offset || w.length() - offset < length_length {
            self.set_detailed_error("Invalid length_field_offset.");
            return false;
        }
        let n = self.get_ciphertext_size(level, w.length() - offset - length_length);
        let end = w.length();
        let mut length_writer = QuicDataWriter::new(&mut w.buffer()[offset..end]);
        if !length_writer.write_var_int62_with_forced_length(n as u64, length_length) {
            self.set_detailed_error("Failed to overwrite long header length.");
            return false;
        }
        true
    }

    /// BuildDataPacket writes an unprotected header and plaintext frames.
    /// Zero means failure.
    pub(super) fn build_data_packet(
        &self,
        h: &PacketHeader,
        frames: &[QuicFrame],
        dst: &mut [u8],
        level: EncryptionLevel,
    ) -> usize {
        let mut w = QuicDataWriter::new(dst);
        let Some(length_offset) = self.append_ietf_packet_header(h, &mut w) else {
            return 0;
        };
        if self.append_ietf_frames(frames, &mut w) == 0 {
            return 0;
        }
        if !self.write_ietf_long_header_length(h, &mut w, length_offset, level) {
            return 0;
        }
        w.length()
    }

    pub(super) fn get_max_plaintext_size(&self, ciphertext_size: usize) -> usize {
        let mut min_plaintext_size = ciphertext_size;
        for encrypter in &self.encrypter {
            if let Some(c) = &*encrypter.borrow() {
                min_plaintext_size = min_plaintext_size.min(c.max_plaintext_size(ciphertext_size));
            }
        }
        min_plaintext_size
    }

    pub(super) fn get_ciphertext_size(&self, level: EncryptionLevel, plaintext_size: usize) -> usize {
        self.encrypter(level).map_or(plaintext_size, |c| c.ciphertext_size(plaintext_size))
    }

    /// Encrypts `dst[ad_len..total_len]` and protects the header. Returns the
    /// length of the packet at the start of `dst`.
    pub(super) fn encrypt_in_place(
        &self,
        level: EncryptionLevel,
        packet_number: u64,
        ad_len: usize,
        total_len: usize,
        dst: &mut [u8],
    ) -> Option<usize> {
        let packet_length = self.encrypter(level).and_then(|c| {
            if ad_len > total_len || total_len > dst.len() {
                return None;
            }
            let (associated_data, inout) = dst.split_at_mut(ad_len);
            let n = c.encrypt_packet(packet_number, associated_data, inout, total_len - ad_len)?;
            let packet = &mut dst[..ad_len + n];
            if self.version.is_ietf_quic() && !self.apply_header_protection(level, packet, ad_len) {
                return None;
            }
            Some(ad_len + n)
        });
        if packet_length.is_none() {
            let _ = self.raise_error(Q_ENCRYPTION_FAILURE);
        }
        packet_length
    }

    pub(super) fn apply_header_protection(&self, level: EncryptionLevel, data: &mut [u8], ad_len: usize) -> bool {
        let pn_length = self.last_written_packet_number_length.get();
        if ad_len < pn_length || ad_len > data.len() {
            return false;
        }
        let pn_offset = ad_len - pn_length;
        let Some(sample) = data.get(pn_offset + 4..pn_offset + 4 + HP_SAMPLE_LEN) else {
            return false;
        };
        let Some(c) = self.encrypter(level) else {
            return false;
        };
        let Some(mask) = c.generate_header_protection_mask(sample) else {
            return false;
        };
        let mut bitmask = 0x1fu8;
        let type_byte = data[0];
        if is_long_header(type_byte) {
            bitmask = 0x0f;
            if get_long_header_type(type_byte, self.version) == QuicLongHeaderType::InvalidPacketType {
                return false;
            }
        }
        data[0] = type_byte ^ (mask[0] & bitmask);
        if pn_offset < 1 || pn_length + 1 > mask.len() {
            return false;
        }
        for i in 0..pn_length {
            data[pn_offset + i] ^= mask[1 + i];
        }
        true
    }
}
