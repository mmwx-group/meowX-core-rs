// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/http2_constants.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::collections::HashSet;
use std::sync::OnceLock;

use crate::internal::quiche::common::StringPieceCaseHash;

/// Http2FrameType. Open: unknown frame types reach the decoder.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FrameType(pub u8);

impl FrameType {
    pub const DATA: FrameType = FrameType(0);
    pub const HEADERS: FrameType = FrameType(1);
    pub const PRIORITY: FrameType = FrameType(2);
    pub const RST_STREAM: FrameType = FrameType(3);
    pub const SETTINGS: FrameType = FrameType(4);
    pub const PUSH_PROMISE: FrameType = FrameType(5);
    pub const PING: FrameType = FrameType(6);
    pub const GO_AWAY: FrameType = FrameType(7);
    pub const WINDOW_UPDATE: FrameType = FrameType(8);
    pub const CONTINUATION: FrameType = FrameType(9);
    pub const ALT_SVC: FrameType = FrameType(10);
    pub const PRIORITY_UPDATE: FrameType = FrameType(16);

    pub fn supported(self) -> bool {
        self <= FrameType::ALT_SVC || self == FrameType::PRIORITY_UPDATE
    }
}

pub const FLAG_END_STREAM: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x01;
pub const FLAG_END_HEADERS: u8 = 0x04;
pub const FLAG_PADDED: u8 = 0x08;
pub const FLAG_PRIORITY: u8 = 0x20;

/// Http2ErrorCode. Open: peers may send codes outside the registry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ErrorCode(pub u32);

impl ErrorCode {
    pub const NO_ERROR: ErrorCode = ErrorCode(0);
    pub const PROTOCOL_ERROR: ErrorCode = ErrorCode(1);
    pub const INTERNAL_ERROR: ErrorCode = ErrorCode(2);
    pub const FLOW_CONTROL_ERROR: ErrorCode = ErrorCode(3);
    pub const SETTINGS_TIMEOUT: ErrorCode = ErrorCode(4);
    pub const STREAM_CLOSED: ErrorCode = ErrorCode(5);
    pub const FRAME_SIZE_ERROR: ErrorCode = ErrorCode(6);
    pub const REFUSED_STREAM: ErrorCode = ErrorCode(7);
    pub const CANCEL: ErrorCode = ErrorCode(8);
    pub const COMPRESSION_ERROR: ErrorCode = ErrorCode(9);
    pub const CONNECT_ERROR: ErrorCode = ErrorCode(10);
    pub const ENHANCE_YOUR_CALM: ErrorCode = ErrorCode(11);
    pub const INADEQUATE_SECURITY: ErrorCode = ErrorCode(12);
    pub const HTTP11_REQUIRED: ErrorCode = ErrorCode(13);

    pub fn supported(self) -> bool {
        self <= ErrorCode::HTTP11_REQUIRED
    }
}

/// Http2SettingsParameter. Open: unknown identifiers are delivered as received.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SettingsParameter(pub u16);

impl SettingsParameter {
    pub const HEADER_TABLE_SIZE: SettingsParameter = SettingsParameter(1);
    pub const ENABLE_PUSH: SettingsParameter = SettingsParameter(2);
    pub const MAX_CONCURRENT_STREAMS: SettingsParameter = SettingsParameter(3);
    pub const INITIAL_WINDOW_SIZE: SettingsParameter = SettingsParameter(4);
    pub const MAX_FRAME_SIZE: SettingsParameter = SettingsParameter(5);
    pub const MAX_HEADER_LIST_SIZE: SettingsParameter = SettingsParameter(6);
}

pub const STREAM_ID_MASK: u32 = 0x7fffffff;
pub const DEFAULT_HEADER_TABLE_SIZE: u32 = 4096;
pub const DEFAULT_ENABLE_PUSH: bool = true;
pub const DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65535;
pub const MAXIMUM_WINDOW_SIZE: u32 = 0x7fffffff;
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16384;
pub const MINIMUM_MAX_FRAME_SIZE: u32 = 16384;
pub const MAXIMUM_MAX_FRAME_SIZE: u32 = (1 << 24) - 1;

/// InvalidHeaderSet uses QUICHE's case-insensitive key comparison.
pub struct InvalidHeaderSet {
    names: HashSet<Vec<u8>>,
}

impl InvalidHeaderSet {
    pub fn contains(&self, name: &[u8]) -> bool {
        let hash = StringPieceCaseHash;
        self.names.contains(&hash.key(name))
    }
}

const HTTP2_INVALID_HEADER_NAMES: [&str; 6] =
    ["connection", "host", "keep-alive", "proxy-connection", "transfer-encoding", ""];

static INVALID_HEADER_SET: OnceLock<InvalidHeaderSet> = OnceLock::new();

pub fn get_invalid_http2_header_set() -> &'static InvalidHeaderSet {
    INVALID_HEADER_SET.get_or_init(|| {
        let mut names = HashSet::with_capacity(HTTP2_INVALID_HEADER_NAMES.len());
        let hash = StringPieceCaseHash;
        for name in HTTP2_INVALID_HEADER_NAMES {
            names.insert(hash.key(name.as_bytes()));
        }
        InvalidHeaderSet { names }
    })
}
