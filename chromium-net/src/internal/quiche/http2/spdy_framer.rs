// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/spdy_framer.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::http2::decoder::{
    FrameType, DEFAULT_HEADER_TABLE_SIZE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED,
    FLAG_PRIORITY, FRAME_HEADER_SIZE, STREAM_ID_MASK,
};
use crate::internal::quiche::http2::hpack::HpackEncoder;

pub(super) fn pack_stream_dependency_values(exclusive: bool, parent_stream_id: u32) -> u32 {
    let parent = parent_stream_id & STREAM_ID_MASK;
    let mut e_bit: u32 = 0;
    if exclusive {
        e_bit = 0x80000000;
    }
    parent | e_bit
}

pub(super) const NO_FLAGS: u8 = 0;
pub(super) const PAD_LENGTH_FIELD_SIZE: usize = 1;
pub(super) const ONE_SETTING_PARAMETER_SIZE: usize = 6;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CompressionOption {
    #[default]
    EnableCompression = 0,
    DisableCompression = 1,
    DisableHuffman = 2,
}

/// `Framer::default()` is the Go zero value: compression enabled, the HPACK
/// encoder created on first use.
#[derive(Default)]
pub struct Framer {
    pub(super) hpack_encoder: Option<HpackEncoder>,
    pub(super) compression_option: CompressionOption,
}

pub(super) fn write_payload_with_continuation(
    builder: &mut FrameBuilder,
    hpack_encoding: &[u8],
    stream_id: u32,
    frame_type: FrameType,
    padding_payload_len: i32,
) -> bool {
    let mut end_flag: u8 = 0;
    let mut flags: u8 = 0;
    if frame_type == FrameType::HEADERS {
        end_flag = FLAG_END_HEADERS;
    } else if frame_type == FrameType::PUSH_PROMISE {
        end_flag = FLAG_END_HEADERS;
    }

    // kHttp2MaxControlFrameSendSize - builder->length() - padding_payload_len
    // is unsigned arithmetic in C++ and may wrap.
    let mut first_payload_size = MAX_CONTROL_FRAME_SEND_SIZE
        .wrapping_sub(builder.total_length())
        .wrapping_sub(padding_payload_len as usize);
    if first_payload_size > hpack_encoding.len() {
        first_payload_size = hpack_encoding.len();
    }
    let mut bytes_remaining = hpack_encoding.len() - first_payload_size;
    let mut ret = builder.write_bytes(&hpack_encoding[..hpack_encoding.len() - bytes_remaining]);
    if padding_payload_len > 0 {
        let padding = vec![0u8; padding_payload_len as usize];
        ret = builder.write_bytes(&padding) && ret;
    }
    while bytes_remaining > 0 && ret {
        let mut bytes_to_write = bytes_remaining;
        if bytes_to_write > MAX_CONTROL_FRAME_SEND_SIZE - CONTINUATION_FRAME_MINIMUM_SIZE {
            bytes_to_write = MAX_CONTROL_FRAME_SEND_SIZE - CONTINUATION_FRAME_MINIMUM_SIZE;
        }
        if bytes_remaining == bytes_to_write {
            flags |= end_flag;
        }
        ret = builder.begin_new_frame_with_length(
            FrameType::CONTINUATION,
            flags,
            stream_id,
            bytes_to_write,
        ) && ret;
        let start = hpack_encoding.len() - bytes_remaining;
        ret = builder.write_bytes(&hpack_encoding[start..start + bytes_to_write]) && ret;
        bytes_remaining -= bytes_to_write;
    }
    ret
}

/// Returns (flags, size_with_padding).
pub(super) fn serialize_data_builder_helper(data_ir: &DataIR) -> (u8, usize) {
    let mut flags: u8 = 0;
    let mut num_padding_fields = 0usize;
    if data_ir.fin {
        flags = FLAG_END_STREAM;
    }
    if data_ir.padded {
        flags |= FLAG_PADDED;
        num_padding_fields += 1;
    }
    let size_with_padding = (num_padding_fields + data_ir.data.len())
        .wrapping_add(data_ir.padding_payload_len as usize)
        .wrapping_add(DATA_FRAME_MINIMUM_SIZE);
    (flags, size_with_padding)
}

/// Returns (flags, size).
pub(super) fn serialize_settings_builder_helper(
    settings: &SettingsIR,
    values: &SettingsMap,
) -> (u8, usize) {
    let mut flags: u8 = 0;
    if settings.is_ack {
        flags |= FLAG_ACK;
    }
    let size = SETTINGS_FRAME_MINIMUM_SIZE + values.len() * ONE_SETTING_PARAMETER_SIZE;
    (flags, size)
}

impl Framer {
    pub fn new(option: CompressionOption) -> Framer {
        Framer {
            hpack_encoder: None,
            compression_option: option,
        }
    }

    pub fn serialize_data(&self, data_ir: &DataIR) -> Vec<u8> {
        let (flags, size_with_padding) = serialize_data_builder_helper(data_ir);
        let mut builder = FrameBuilder::new(size_with_padding);
        builder.begin_new_frame(FrameType::DATA, flags, data_ir.stream_id);
        if data_ir.padded {
            builder.write_uint8((data_ir.padding_payload_len & 0xff) as u8);
        }
        builder.write_bytes(&data_ir.data);
        if data_ir.padding_payload_len > 0 {
            let padding = vec![0u8; data_ir.padding_payload_len as usize];
            builder.write_bytes(&padding);
        }
        builder.take()
    }

    pub fn serialize_rst_stream(&self, rst_stream: &RstStreamIR) -> Vec<u8> {
        let expected_length = RST_STREAM_FRAME_SIZE;
        let mut builder = FrameBuilder::new(expected_length);
        builder.begin_new_frame(FrameType::RST_STREAM, 0, rst_stream.stream_id);
        builder.write_uint32(rst_stream.error_code.0);
        builder.take()
    }

    pub fn serialize_settings(&self, settings: &SettingsIR) -> Vec<u8> {
        let values = &settings.values;
        let (flags, size) = serialize_settings_builder_helper(settings, values);
        let mut builder = FrameBuilder::new(size);
        builder.begin_new_frame(FrameType::SETTINGS, flags, 0);
        if settings.is_ack {
            return builder.take();
        }
        for it in values.in_order() {
            let setting_id = it.parameter.0 as i32;
            builder.write_uint16(setting_id as u16);
            builder.write_uint32(it.value);
        }
        builder.take()
    }

    pub fn serialize_ping(&self, ping: &PingIR) -> Vec<u8> {
        let mut builder = FrameBuilder::new(PING_FRAME_SIZE);
        let mut flags: u8 = 0;
        if ping.is_ack {
            flags |= FLAG_ACK;
        }
        builder.begin_new_frame(FrameType::PING, flags, 0);
        builder.write_uint64(ping.id);
        builder.take()
    }

    pub fn serialize_go_away(&self, goaway: &GoAwayIR) -> Vec<u8> {
        let mut expected_length = GO_AWAY_FRAME_MINIMUM_SIZE;
        expected_length += goaway.description.len();
        let mut builder = FrameBuilder::new(expected_length);
        builder.begin_new_frame(FrameType::GO_AWAY, 0, 0);
        builder.write_uint32(goaway.last_good_stream_id);
        builder.write_uint32(goaway.error_code.0);
        if !goaway.description.is_empty() {
            builder.write_bytes(&goaway.description);
        }
        builder.take()
    }

    /// Returns (flags, size, hpack_encoding, weight, length_field).
    pub(super) fn serialize_headers_builder_helper(
        &mut self,
        headers: &HeadersIR,
    ) -> (u8, usize, Vec<u8>, i32, usize) {
        let mut flags: u8 = 0;
        let mut weight: i32 = 0;
        let mut length_field: usize = 0;
        if headers.fin {
            flags |= FLAG_END_STREAM;
        }
        flags |= FLAG_END_HEADERS;
        if headers.has_priority {
            flags |= FLAG_PRIORITY;
        }
        if headers.padded {
            flags |= FLAG_PADDED;
        }

        let mut size = HEADERS_FRAME_MINIMUM_SIZE;
        if headers.padded {
            size += PAD_LENGTH_FIELD_SIZE;
            size = size.wrapping_add(headers.padding_payload_len as usize);
        }
        if headers.has_priority {
            weight = clamp_http2_weight(headers.weight);
            size += 5;
        }

        let hpack_encoding = self
            .hpack_encoder()
            .encode_header_block(&headers.header_block);
        size += hpack_encoding.len();
        if size > MAX_CONTROL_FRAME_SEND_SIZE {
            size += get_number_required_continuation_frames(size) * CONTINUATION_FRAME_MINIMUM_SIZE;
            flags &= !FLAG_END_HEADERS;
        }

        if headers.padded {
            length_field += PAD_LENGTH_FIELD_SIZE;
        }
        if headers.has_priority {
            length_field += 4; // Dependency.
            length_field += 1; // Weight.
        }
        length_field = length_field.wrapping_add(headers.padding_payload_len as usize);
        length_field += hpack_encoding.len();
        if length_field > MAX_CONTROL_FRAME_SEND_SIZE - FRAME_HEADER_SIZE {
            length_field = MAX_CONTROL_FRAME_SEND_SIZE - FRAME_HEADER_SIZE;
        }
        (flags, size, hpack_encoding, weight, length_field)
    }

    pub fn serialize_headers(&mut self, headers: &HeadersIR) -> Vec<u8> {
        let (flags, size, hpack_encoding, weight, length_field) =
            self.serialize_headers_builder_helper(headers);
        let mut builder = FrameBuilder::new(size);
        builder.begin_new_frame_with_length(
            FrameType::HEADERS,
            flags,
            headers.stream_id,
            length_field,
        );
        let mut padding_payload_len: i32 = 0;
        if headers.padded {
            builder.write_uint8(headers.padding_payload_len as u8);
            padding_payload_len = headers.padding_payload_len;
        }
        if headers.has_priority {
            builder.write_uint32(pack_stream_dependency_values(
                headers.exclusive,
                headers.parent_stream_id,
            ));
            builder.write_uint8((weight - 1) as u8);
        }
        write_payload_with_continuation(
            &mut builder,
            &hpack_encoding,
            headers.stream_id,
            FrameType::HEADERS,
            padding_payload_len,
        );
        // SpdySession::OnSendCompressedFrame only reports UMA statistics.
        builder.take()
    }

    pub fn serialize_window_update(&self, window_update: &WindowUpdateIR) -> Vec<u8> {
        let mut builder = FrameBuilder::new(WINDOW_UPDATE_FRAME_SIZE);
        builder.begin_new_frame(FrameType::WINDOW_UPDATE, NO_FLAGS, window_update.stream_id);
        builder.write_uint32(window_update.delta as u32);
        builder.take()
    }

    pub fn serialize_priority(&self, priority: &PriorityIR) -> Vec<u8> {
        let mut builder = FrameBuilder::new(PRIORITY_FRAME_SIZE);
        builder.begin_new_frame(FrameType::PRIORITY, NO_FLAGS, priority.stream_id);
        builder.write_uint32(pack_stream_dependency_values(
            priority.exclusive,
            priority.parent_stream_id,
        ));
        builder.write_uint8(priority.weight.wrapping_sub(1) as u8);
        builder.take()
    }

    pub fn serialize_priority_update(&self, priority_update: &PriorityUpdateIR) -> Vec<u8> {
        let total_size =
            PRIORITY_UPDATE_FRAME_MINIMUM_SIZE + priority_update.priority_field_value.len();
        let mut builder = FrameBuilder::new(total_size);
        builder.begin_new_frame(
            FrameType::PRIORITY_UPDATE,
            NO_FLAGS,
            priority_update.stream_id,
        );
        builder.write_uint32(priority_update.prioritized_stream_id);
        builder.write_bytes(&priority_update.priority_field_value);
        builder.take()
    }

    pub fn serialize_unknown(&self, unknown: &UnknownIR) -> Vec<u8> {
        let total_size = FRAME_HEADER_SIZE + unknown.payload.len();
        let mut builder = FrameBuilder::new(total_size);
        builder.begin_new_unchecked_frame(
            unknown.r#type.0,
            unknown.flags,
            unknown.stream_id,
            unknown.length,
        );
        builder.write_bytes(&unknown.payload);
        builder.take()
    }
}

pub(super) struct FrameSerializationVisitor<'a> {
    pub(super) framer: &'a mut Framer,
    pub(super) frame: Vec<u8>,
}

impl<'a> FrameSerializationVisitor<'a> {
    pub(super) fn new(framer: &'a mut Framer) -> FrameSerializationVisitor<'a> {
        FrameSerializationVisitor {
            framer,
            frame: Vec::new(),
        }
    }

    pub(super) fn release_serialized_frame(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.frame)
    }
}

impl FrameVisitor for FrameSerializationVisitor<'_> {
    fn visit_data(&mut self, data: &DataIR) {
        self.frame = self.framer.serialize_data(data);
    }

    fn visit_rst_stream(&mut self, rst_stream: &RstStreamIR) {
        self.frame = self.framer.serialize_rst_stream(rst_stream);
    }

    fn visit_settings(&mut self, settings: &SettingsIR) {
        self.frame = self.framer.serialize_settings(settings);
    }

    fn visit_ping(&mut self, ping: &PingIR) {
        self.frame = self.framer.serialize_ping(ping);
    }

    fn visit_go_away(&mut self, goaway: &GoAwayIR) {
        self.frame = self.framer.serialize_go_away(goaway);
    }

    fn visit_headers(&mut self, headers: &HeadersIR) {
        self.frame = self.framer.serialize_headers(headers);
    }

    fn visit_window_update(&mut self, window_update: &WindowUpdateIR) {
        self.frame = self.framer.serialize_window_update(window_update);
    }

    fn visit_priority(&mut self, priority: &PriorityIR) {
        self.frame = self.framer.serialize_priority(priority);
    }

    fn visit_priority_update(&mut self, priority_update: &PriorityUpdateIR) {
        self.frame = self.framer.serialize_priority_update(priority_update);
    }

    fn visit_unknown(&mut self, unknown: &UnknownIR) {
        self.frame = self.framer.serialize_unknown(unknown);
    }
}

impl Framer {
    pub fn serialize_frame(&mut self, frame: &dyn FrameIR) -> Vec<u8> {
        let mut visitor = FrameSerializationVisitor::new(self);
        frame.visit(&mut visitor);
        visitor.release_serialized_frame()
    }

    pub fn hpack_encoder(&mut self) -> &mut HpackEncoder {
        if self.hpack_encoder.is_none() {
            let mut hpack_encoder = HpackEncoder::new();
            match self.compression_option {
                CompressionOption::DisableCompression => hpack_encoder.disable_compression(),
                CompressionOption::DisableHuffman => hpack_encoder.disable_huffman(),
                CompressionOption::EnableCompression => {}
            }
            self.hpack_encoder = Some(hpack_encoder);
        }
        self.hpack_encoder.as_mut().unwrap()
    }

    pub fn update_header_encoder_table_size(&mut self, value: u32) {
        self.hpack_encoder()
            .apply_header_table_size_setting(value as u64);
    }

    pub fn header_encoder_table_size(&self) -> u64 {
        match &self.hpack_encoder {
            None => DEFAULT_HEADER_TABLE_SIZE as u64,
            Some(hpack_encoder) => hpack_encoder.current_header_table_size_setting(),
        }
    }
}
