// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/http2_structures.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

pub const FRAME_HEADER_SIZE: usize = 9;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameHeader {
    pub payload_length: u32, // 24 bits on the wire.
    pub stream_id: u32,
    pub r#type: FrameType,
    pub flags: u8,
}

impl FrameHeader {
    pub(super) fn retain_flags(&mut self, valid_flags: u8) {
        self.flags &= valid_flags;
    }
    pub fn has_any_flags(&self, flag_mask: u8) -> bool {
        self.flags & flag_mask != 0
    }
    pub fn is_end_stream(&self) -> bool {
        self.flags & FLAG_END_STREAM != 0
    }
    pub fn is_ack(&self) -> bool {
        self.flags & FLAG_ACK != 0
    }
    pub fn is_end_headers(&self) -> bool {
        self.flags & FLAG_END_HEADERS != 0
    }
    pub fn is_padded(&self) -> bool {
        self.flags & FLAG_PADDED != 0
    }
    pub fn has_priority(&self) -> bool {
        self.flags & FLAG_PRIORITY != 0
    }

    pub fn is_probable_http_response(&self) -> bool {
        self.payload_length == 0x485454 && // "HTT"
            self.r#type == FrameType(b'P') && self.flags == b'/'
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PriorityFields {
    pub stream_dependency: u32,
    pub weight: u32,
    pub is_exclusive: bool,
}

impl PriorityFields {
    pub(super) fn encoded_size(&self) -> usize {
        5
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RstStreamFields {
    pub error_code: ErrorCode,
}

impl RstStreamFields {
    pub(super) fn encoded_size(&self) -> usize {
        4
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingFields {
    pub parameter: SettingsParameter,
    pub value: u32,
}

impl SettingFields {
    pub(super) fn encoded_size(&self) -> usize {
        6
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushPromiseFields {
    pub promised_stream_id: u32,
}

impl PushPromiseFields {
    pub(super) fn encoded_size(&self) -> usize {
        4
    }
}

/// Http2PingFields::opaque_bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PingFields(pub [u8; 8]);

impl PingFields {
    pub(super) fn encoded_size(&self) -> usize {
        8
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GoAwayFields {
    pub last_stream_id: u32,
    pub error_code: ErrorCode,
}

impl GoAwayFields {
    pub(super) fn encoded_size(&self) -> usize {
        8
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowUpdateFields {
    pub window_size_increment: u32,
}

impl WindowUpdateFields {
    pub(super) fn encoded_size(&self) -> usize {
        4
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PriorityUpdateFields {
    pub prioritized_stream_id: u32,
}

impl PriorityUpdateFields {
    pub(super) fn encoded_size(&self) -> usize {
        4
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AltSvcFields {
    pub origin_length: u16,
}

impl AltSvcFields {
    pub(super) fn encoded_size(&self) -> usize {
        2
    }
}
