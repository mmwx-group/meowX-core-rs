// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/spdy_protocol.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::collections::BTreeMap;

use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, SettingFields, SettingsParameter, DEFAULT_MAX_FRAME_SIZE,
    FRAME_HEADER_SIZE,
};

pub const SESSION_FLOW_CONTROL_STREAM_ID: u32 = 0;

pub const ACCEPT_CH: FrameType = FrameType(0x89);
pub const ENABLE_CONNECT_PROTOCOL: SettingsParameter = SettingsParameter(8);
pub const DEPRECATE_HTTP2_PRIORITIES: SettingsParameter = SettingsParameter(9);
pub const EXPERIMENT_SCHEDULER: SettingsParameter = SettingsParameter(0xff45);
pub const CONNECTION_HEADER_PREFIX: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// SettingsMap is std::map<SpdySettingsId, uint32_t>: iteration is in
/// ascending identifier order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsMap(pub BTreeMap<SettingsParameter, u32>);

pub const HTTP2_AUTHORITY_HEADER: &[u8] = b":authority";
pub const HTTP2_METHOD_HEADER: &[u8] = b":method";
pub const HTTP2_PATH_HEADER: &[u8] = b":path";
pub const HTTP2_SCHEME_HEADER: &[u8] = b":scheme";
pub const HTTP2_STATUS_HEADER: &[u8] = b":status";

impl SettingsMap {
    pub fn new() -> SettingsMap {
        SettingsMap::default()
    }

    /// in_order returns the settings in std::map iteration order.
    pub fn in_order(&self) -> Vec<SettingFields> {
        let mut v = Vec::with_capacity(self.0.len());
        for (p, n) in &self.0 {
            v.push(SettingFields {
                parameter: *p,
                value: *n,
            });
        }
        v
    }
}

impl std::ops::Deref for SettingsMap {
    type Target = BTreeMap<SettingsParameter, u32>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for SettingsMap {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl FromIterator<(SettingsParameter, u32)> for SettingsMap {
    fn from_iter<I: IntoIterator<Item = (SettingsParameter, u32)>>(iter: I) -> SettingsMap {
        SettingsMap(iter.into_iter().collect())
    }
}

pub(super) const LENGTH_MASK: usize = 0xffffff;
pub(super) const V3_LOWEST_PRIORITY: u8 = 7;
pub(super) const HTTP2_MIN_STREAM_WEIGHT: i32 = 1;
pub(super) const HTTP2_MAX_STREAM_WEIGHT: i32 = 256;
pub(super) const HTTP2_DEFAULT_STREAM_WEIGHT: i32 = 16;

pub const MAX_CONTROL_FRAME_SEND_SIZE: usize = DEFAULT_MAX_FRAME_SIZE as usize - 1;
pub const DATA_FRAME_MINIMUM_SIZE: usize = FRAME_HEADER_SIZE;
pub(super) const HEADERS_FRAME_MINIMUM_SIZE: usize = FRAME_HEADER_SIZE;
pub(super) const PRIORITY_FRAME_SIZE: usize = FRAME_HEADER_SIZE + 5;
pub const RST_STREAM_FRAME_SIZE: usize = FRAME_HEADER_SIZE + 4;
pub(super) const SETTINGS_FRAME_MINIMUM_SIZE: usize = FRAME_HEADER_SIZE;
pub(super) const PING_FRAME_SIZE: usize = FRAME_HEADER_SIZE + 8;
pub(super) const GO_AWAY_FRAME_MINIMUM_SIZE: usize = FRAME_HEADER_SIZE + 8;
pub(super) const WINDOW_UPDATE_FRAME_SIZE: usize = FRAME_HEADER_SIZE + 4;
pub(super) const CONTINUATION_FRAME_MINIMUM_SIZE: usize = FRAME_HEADER_SIZE;
pub(super) const PRIORITY_UPDATE_FRAME_MINIMUM_SIZE: usize = FRAME_HEADER_SIZE + 4;

pub(super) fn clamp_spdy3_priority(priority: u8) -> u8 {
    if priority > V3_LOWEST_PRIORITY {
        return V3_LOWEST_PRIORITY;
    }
    priority
}

pub(super) fn clamp_http2_weight(weight: i32) -> i32 {
    if weight < HTTP2_MIN_STREAM_WEIGHT {
        return HTTP2_MIN_STREAM_WEIGHT;
    }
    if weight > HTTP2_MAX_STREAM_WEIGHT {
        return HTTP2_MAX_STREAM_WEIGHT;
    }
    weight
}

pub fn spdy3_priority_to_http2_weight(priority: u8) -> i32 {
    let priority = clamp_spdy3_priority(priority);
    const STEPS: f32 = 255.9_f32 / 7.0;
    (STEPS * (7.0 - priority as f32)) as i32 + 1
}

pub fn http2_weight_to_spdy3_priority(weight: i32) -> u8 {
    let weight = clamp_http2_weight(weight);
    const STEPS: f32 = 255.9_f32 / 7.0;
    (7.0 - (weight - 1) as f32 / STEPS) as u8
}

pub(super) fn parse_frame_type(frame_type_field: u8) -> FrameType {
    FrameType(frame_type_field)
}

pub(super) fn serialize_frame_type(frame_type: FrameType) -> u8 {
    frame_type.0
}

pub fn is_valid_http2_frame_stream_id(
    current_frame_stream_id: u32,
    frame_type_field: FrameType,
) -> bool {
    if current_frame_stream_id == 0 {
        match frame_type_field {
            FrameType::DATA
            | FrameType::HEADERS
            | FrameType::PRIORITY
            | FrameType::RST_STREAM
            | FrameType::CONTINUATION
            | FrameType::PUSH_PROMISE => false,
            _ => true,
        }
    } else {
        match frame_type_field {
            FrameType::GO_AWAY | FrameType::SETTINGS | FrameType::PING => false,
            _ => true,
        }
    }
}

/// SpdyKnownSettingsId: a settings identifier this implementation knows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct KnownSettingsID(pub u16);

pub(super) fn parse_settings_id(
    wire_setting_id: SettingsParameter,
    setting_id: &mut KnownSettingsID,
) -> bool {
    if wire_setting_id != EXPERIMENT_SCHEDULER
        && (wire_setting_id < SettingsParameter::HEADER_TABLE_SIZE
            || wire_setting_id > DEPRECATE_HTTP2_PRIORITIES)
    {
        return false;
    }
    *setting_id = KnownSettingsID(wire_setting_id.0);
    match SettingsParameter(setting_id.0) {
        SettingsParameter::HEADER_TABLE_SIZE
        | SettingsParameter::ENABLE_PUSH
        | SettingsParameter::MAX_CONCURRENT_STREAMS
        | SettingsParameter::INITIAL_WINDOW_SIZE
        | SettingsParameter::MAX_FRAME_SIZE
        | SettingsParameter::MAX_HEADER_LIST_SIZE
        | ENABLE_CONNECT_PROTOCOL
        | DEPRECATE_HTTP2_PRIORITIES
        | EXPERIMENT_SCHEDULER => true,
        _ => false,
    }
}

pub fn parse_error_code(wire_error_code: ErrorCode) -> ErrorCode {
    if wire_error_code > ErrorCode::HTTP11_REQUIRED {
        return ErrorCode::INTERNAL_ERROR;
    }
    wire_error_code
}

pub(super) fn get_number_required_continuation_frames(size: usize) -> usize {
    // size_t arithmetic in C++: a size not above the limit wraps instead of
    // trapping. The only caller passes a larger size.
    let overflow = size.wrapping_sub(MAX_CONTROL_FRAME_SEND_SIZE);
    let payload_size = MAX_CONTROL_FRAME_SEND_SIZE - CONTINUATION_FRAME_MINIMUM_SIZE;
    overflow.wrapping_sub(1) / payload_size + 1
}

/// FrameIR and FrameVisitor expose the outgoing frame types used by the
/// client. A serialized frame owns its bytes, including CONTINUATIONs.
pub trait FrameIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor);
}

#[derive(Clone, Debug, Default)]
pub struct DataIR {
    pub stream_id: u32,
    pub fin: bool,
    pub data: Vec<u8>,
    pub(super) padded: bool,
    pub(super) padding_payload_len: i32,
}

impl DataIR {
    /// BufferedSpdyFramer passes a string_view. SpdyDataIR's template constructor
    /// copies that view into the string owned by the frame.
    pub fn new(stream_id: u32, data: &[u8]) -> DataIR {
        DataIR {
            stream_id,
            fin: false,
            data: data.to_vec(),
            padded: false,
            padding_payload_len: 0,
        }
    }

    pub fn set_padding_len(&mut self, padding_len: i32) {
        self.padded = true;
        self.padding_payload_len = padding_len.wrapping_sub(1);
    }
}

impl FrameIR for DataIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_data(self);
    }
}

#[derive(Clone, Debug, Default)]
pub struct RstStreamIR {
    pub stream_id: u32,
    pub error_code: ErrorCode,
}

impl RstStreamIR {
    pub fn new(stream_id: u32, error_code: ErrorCode) -> RstStreamIR {
        let mut rst_stream = RstStreamIR {
            stream_id,
            error_code: ErrorCode::default(),
        };
        rst_stream.error_code = error_code;
        rst_stream
    }
}

impl FrameIR for RstStreamIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_rst_stream(self);
    }
}

#[derive(Clone, Debug, Default)]
pub struct SettingsIR {
    pub values: SettingsMap,
    pub is_ack: bool,
}

impl SettingsIR {
    pub fn new() -> SettingsIR {
        SettingsIR {
            values: SettingsMap::new(),
            is_ack: false,
        }
    }

    pub fn add_setting(&mut self, id: SettingsParameter, value: i32) {
        self.values.insert(id, value as u32);
    }
}

impl FrameIR for SettingsIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_settings(self);
    }
}

#[derive(Clone, Debug, Default)]
pub struct PingIR {
    pub id: u64,
    pub is_ack: bool,
}

impl PingIR {
    pub fn new(id: u64) -> PingIR {
        PingIR { id, is_ack: false }
    }
}

impl FrameIR for PingIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_ping(self);
    }
}

#[derive(Clone, Debug, Default)]
pub struct GoAwayIR {
    pub last_good_stream_id: u32,
    pub error_code: ErrorCode,
    pub description: Vec<u8>,
}

impl GoAwayIR {
    pub fn new(last_good_stream_id: u32, error_code: ErrorCode, description: &[u8]) -> GoAwayIR {
        let mut goaway = GoAwayIR {
            last_good_stream_id: 0,
            error_code: ErrorCode::default(),
            description: description.to_vec(),
        };
        goaway.last_good_stream_id = last_good_stream_id;
        goaway.error_code = error_code;
        goaway
    }
}

impl FrameIR for GoAwayIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_go_away(self);
    }
}

#[derive(Clone, Debug)]
pub struct HeadersIR {
    pub stream_id: u32,
    pub fin: bool,
    pub header_block: HttpHeaderBlock,
    pub has_priority: bool,
    pub weight: i32,
    pub parent_stream_id: u32,
    pub exclusive: bool,
    pub(super) padded: bool,
    pub(super) padding_payload_len: i32,
}

impl HeadersIR {
    /// The frame owns its header block (SpdyHeadersIR takes it by value).
    pub fn new(stream_id: u32, header_block: HttpHeaderBlock) -> HeadersIR {
        HeadersIR {
            stream_id,
            fin: false,
            header_block,
            has_priority: false,
            weight: HTTP2_DEFAULT_STREAM_WEIGHT,
            parent_stream_id: 0,
            exclusive: false,
            padded: false,
            padding_payload_len: 0,
        }
    }

    pub fn set_padding_len(&mut self, padding_len: i32) {
        self.padded = true;
        self.padding_payload_len = padding_len.wrapping_sub(1);
    }
}

impl FrameIR for HeadersIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_headers(self);
    }
}

#[derive(Clone, Debug, Default)]
pub struct WindowUpdateIR {
    pub stream_id: u32,
    pub delta: i32,
}

impl WindowUpdateIR {
    pub fn new(stream_id: u32, delta: i32) -> WindowUpdateIR {
        let mut window_update = WindowUpdateIR {
            stream_id,
            delta: 0,
        };
        window_update.delta = delta;
        window_update
    }
}

impl FrameIR for WindowUpdateIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_window_update(self);
    }
}

#[derive(Clone, Debug, Default)]
pub struct PriorityIR {
    pub stream_id: u32,
    pub parent_stream_id: u32,
    pub weight: i32,
    pub exclusive: bool,
}

impl PriorityIR {
    pub fn new(stream_id: u32, parent_stream_id: u32, weight: i32, exclusive: bool) -> PriorityIR {
        PriorityIR {
            stream_id,
            parent_stream_id,
            weight,
            exclusive,
        }
    }
}

impl FrameIR for PriorityIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_priority(self);
    }
}

#[derive(Clone, Debug, Default)]
pub struct PriorityUpdateIR {
    pub stream_id: u32,
    pub prioritized_stream_id: u32,
    pub priority_field_value: Vec<u8>,
}

impl PriorityUpdateIR {
    pub fn new(
        stream_id: u32,
        prioritized_stream_id: u32,
        priority_field_value: &[u8],
    ) -> PriorityUpdateIR {
        PriorityUpdateIR {
            stream_id,
            prioritized_stream_id,
            priority_field_value: priority_field_value.to_vec(),
        }
    }
}

impl FrameIR for PriorityUpdateIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_priority_update(self);
    }
}

#[derive(Clone, Debug, Default)]
pub struct UnknownIR {
    pub stream_id: u32,
    pub r#type: FrameType,
    pub flags: u8,
    pub(super) length: usize,
    pub(super) payload: Vec<u8>,
}

impl UnknownIR {
    pub fn new(stream_id: u32, frame_type: FrameType, flags: u8, payload: &[u8]) -> UnknownIR {
        UnknownIR {
            stream_id,
            r#type: frame_type,
            flags,
            length: payload.len(),
            payload: payload.to_vec(),
        }
    }
}

impl FrameIR for UnknownIR {
    fn visit(&self, visitor: &mut dyn FrameVisitor) {
        visitor.visit_unknown(self);
    }
}

pub trait FrameVisitor {
    fn visit_rst_stream(&mut self, rst_stream: &RstStreamIR);
    fn visit_settings(&mut self, settings: &SettingsIR);
    fn visit_ping(&mut self, ping: &PingIR);
    fn visit_go_away(&mut self, goaway: &GoAwayIR);
    fn visit_headers(&mut self, headers: &HeadersIR);
    fn visit_window_update(&mut self, window_update: &WindowUpdateIR);
    fn visit_priority(&mut self, priority: &PriorityIR);
    fn visit_data(&mut self, data: &DataIR);
    fn visit_priority_update(&mut self, priority_update: &PriorityUpdateIR);
    fn visit_unknown(&mut self, unknown: &UnknownIR);
}
