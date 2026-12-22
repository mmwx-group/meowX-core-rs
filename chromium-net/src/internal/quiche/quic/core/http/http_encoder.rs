// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/http_encoder.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::io::{self, Read};

use super::*;
use crate::internal::quiche::common::{get_var_int62_len, DataWriter};

pub(super) fn write_frame_header(length: u64, frame_type: FrameType, writer: &mut DataWriter<'_>) -> bool {
    writer.write_var_int62(frame_type.0) && writer.write_var_int62(length)
}

fn get_total_length(payload_length: usize, frame_type: FrameType) -> usize {
    get_var_int62_len(payload_length as u64) + get_var_int62_len(frame_type.0) + payload_length
}

/// Serializes into a frame of exactly `length` bytes. As with Go's nil, the
/// result is empty when a field cannot be represented.
fn serialize(length: usize, write: impl FnOnce(&mut DataWriter<'_>) -> bool) -> Vec<u8> {
    let mut frame = vec![0u8; length];
    let mut writer = DataWriter::new(&mut frame);
    if write(&mut writer) {
        frame
    } else {
        Vec::new()
    }
}

pub fn data_frame_header_length(payload_length: u64) -> usize {
    get_var_int62_len(payload_length) + get_var_int62_len(FrameType::DATA.0)
}

pub fn serialize_data_frame_header(payload_length: u64) -> Vec<u8> {
    serialize(data_frame_header_length(payload_length), |writer| {
        write_frame_header(payload_length, FrameType::DATA, writer)
    })
}

pub fn serialize_headers_frame_header(payload_length: u64) -> Vec<u8> {
    let header_length = get_var_int62_len(payload_length) + get_var_int62_len(FrameType::HEADERS.0);
    serialize(header_length, |writer| write_frame_header(payload_length, FrameType::HEADERS, writer))
}

pub fn serialize_settings_frame(settings: &SettingsFrame) -> Vec<u8> {
    let mut payload_length = 0;
    for (&id, &value) in settings {
        payload_length += get_var_int62_len(id);
        payload_length += get_var_int62_len(value);
    }
    serialize(get_total_length(payload_length, FrameType::SETTINGS), |writer| {
        write_frame_header(payload_length as u64, FrameType::SETTINGS, writer)
            && settings.iter().all(|(&id, &value)| writer.write_var_int62(id) && writer.write_var_int62(value))
    })
}

pub fn serialize_go_away_frame(go_away: GoAwayFrame) -> Vec<u8> {
    let payload_length = get_var_int62_len(go_away.id);
    serialize(get_total_length(payload_length, FrameType::GO_AWAY), |writer| {
        write_frame_header(payload_length as u64, FrameType::GO_AWAY, writer) && writer.write_var_int62(go_away.id)
    })
}

pub fn serialize_priority_update_frame(priority_update: &PriorityUpdateFrame) -> Vec<u8> {
    let payload_length =
        get_var_int62_len(priority_update.prioritized_element_id) + priority_update.priority_field_value.len();
    serialize(get_total_length(payload_length, FrameType::PRIORITY_UPDATE_REQUEST_STREAM), |writer| {
        write_frame_header(payload_length as u64, FrameType::PRIORITY_UPDATE_REQUEST_STREAM, writer)
            && writer.write_var_int62(priority_update.prioritized_element_id)
            && writer.write_bytes(&priority_update.priority_field_value)
    })
}

pub fn serialize_accept_ch_frame(accept_ch: &AcceptCHFrame) -> Vec<u8> {
    let mut payload_length = 0;
    for entry in &accept_ch.entries {
        payload_length += get_var_int62_len(entry.origin.len() as u64);
        payload_length += entry.origin.len();
        payload_length += get_var_int62_len(entry.value.len() as u64);
        payload_length += entry.value.len();
    }
    serialize(get_total_length(payload_length, FrameType::ACCEPT_CH), |writer| {
        write_frame_header(payload_length as u64, FrameType::ACCEPT_CH, writer)
            && accept_ch.entries.iter().all(|entry| {
                writer.write_string_piece_var_int62(&entry.origin) && writer.write_string_piece_var_int62(&entry.value)
            })
    })
}

pub fn serialize_origin_frame(origin: &OriginFrame) -> Vec<u8> {
    const LENGTH_FIELD_OVERHEAD: usize = 2;
    let mut payload_length = 0;
    for entry in &origin.origins {
        payload_length += LENGTH_FIELD_OVERHEAD + entry.len();
    }
    serialize(get_total_length(payload_length, FrameType::ORIGIN), |writer| {
        write_frame_header(payload_length as u64, FrameType::ORIGIN, writer)
            && origin.origins.iter().all(|entry| writer.write_string_piece16(entry))
    })
}

/// QuicRandom::RandBytes writes directly into a uint32_t. The reference
/// AArch64 and x86 clients interpret those four bytes as little-endian.
pub(super) fn random_uint32(random: &mut dyn Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    random.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

pub fn serialize_greasing_frame(random: Option<&mut dyn Read>) -> io::Result<Vec<u8>> {
    let frame_type;
    let payload_length;
    let mut payload;
    match random {
        None => {
            frame_type = 0x40;
            payload_length = 1;
            payload = b"a".to_vec();
        }
        Some(random) => {
            let result = random_uint32(random)?;
            frame_type = 0x1f * result as u64 + 0x21;
            payload_length = (result % 4) as u64;
            payload = vec![0u8; payload_length as usize];
            if payload_length > 0 {
                random.read_exact(&mut payload)?;
            }
        }
    }
    let total_length = get_var_int62_len(frame_type) + get_var_int62_len(payload_length) + payload_length as usize;
    Ok(serialize(total_length, |writer| {
        let mut success = writer.write_var_int62(frame_type) && writer.write_var_int62(payload_length);
        if payload_length > 0 {
            success = writer.write_bytes(&payload) && success;
        }
        success
    }))
}

pub fn serialize_web_transport_stream_frame_header(session_id: u64) -> Vec<u8> {
    let stream_type = FrameType::WEB_TRANSPORT_STREAM.0;
    let header_length = get_var_int62_len(stream_type) + get_var_int62_len(session_id);
    serialize(header_length, |writer| {
        let success = writer.write_var_int62(stream_type) && writer.write_var_int62(session_id);
        success && writer.remaining() == 0
    })
}

pub fn serialize_metadata_frame_header(payload_length: u64) -> Vec<u8> {
    let header_length = get_var_int62_len(payload_length) + get_var_int62_len(FrameType::METADATA.0);
    serialize(header_length, |writer| write_frame_header(payload_length, FrameType::METADATA, writer))
}
