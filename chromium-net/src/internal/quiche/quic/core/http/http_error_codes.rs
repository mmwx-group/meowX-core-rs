// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_error_codes.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::fmt;

/// The visitor reports internal QuicErrorCode values. The transport maps
/// them to the appropriate IETF application or transport error code.
pub use super::super::qpack::ErrorCode;

pub const NO_ERROR: ErrorCode = ErrorCode(0);
pub const INTERNAL_ERROR: ErrorCode = ErrorCode(1);
pub const INVALID_STREAM_ID: ErrorCode = ErrorCode(0x11);
pub const HANDSHAKE_FAILED: ErrorCode = ErrorCode(0x1c);
pub const INVALID_HEADERS_STREAM_DATA: ErrorCode = ErrorCode(0x38);
pub const HTTP_DECODER_ERROR: ErrorCode = ErrorCode(0x78);
pub const QPACK_DECOMPRESSION_FAILED: ErrorCode = ErrorCode(0x7e);
pub const HTTP_FRAME_TOO_LARGE: ErrorCode = ErrorCode(0x83);
pub const HTTP_FRAME_ERROR: ErrorCode = ErrorCode(0x84);
pub const HTTP_FRAME_UNEXPECTED_ON_SPDY_STREAM: ErrorCode = ErrorCode(0x85);
pub const HTTP_FRAME_UNEXPECTED_ON_CONTROL_STREAM: ErrorCode = ErrorCode(0x86);
pub const HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM: ErrorCode = ErrorCode(0x97);
pub const HTTP_INVALID_FRAME_SEQUENCE_ON_CONTROL_STREAM: ErrorCode = ErrorCode(0x98);
pub const HTTP_DUPLICATE_UNIDIRECTIONAL_STREAM: ErrorCode = ErrorCode(0x99);
pub const HTTP_SERVER_INITIATED_BIDIRECTIONAL_STREAM: ErrorCode = ErrorCode(0x9a);
pub const HTTP_STREAM_WRONG_DIRECTION: ErrorCode = ErrorCode(0x9b);
pub const HTTP_CLOSED_CRITICAL_STREAM: ErrorCode = ErrorCode(0x9c);
pub const HTTP_MISSING_SETTINGS_FRAME: ErrorCode = ErrorCode(0x9d);
pub const HTTP_DUPLICATE_SETTING_IDENTIFIER: ErrorCode = ErrorCode(0x9e);
pub const HTTP_INVALID_MAX_PUSH_ID: ErrorCode = ErrorCode(0x9f);
pub const HTTP_STREAM_LIMIT_TOO_LOW: ErrorCode = ErrorCode(0xa0);
pub const HTTP_ZERO_RTT_RESUMPTION_SETTINGS_MISMATCH: ErrorCode = ErrorCode(0xa4);
pub const HTTP_ZERO_RTT_REJECTION_SETTINGS_MISMATCH: ErrorCode = ErrorCode(0xa5);
pub const HTTP_GO_AWAY_INVALID_STREAM_ID: ErrorCode = ErrorCode(0xa6);
pub const HTTP_GO_AWAY_ID_LARGER_THAN_PREVIOUS: ErrorCode = ErrorCode(0xa7);
pub const HTTP_RECEIVE_SPDY_SETTING: ErrorCode = ErrorCode(0xa9);
pub const HTTP_RECEIVE_SPDY_FRAME: ErrorCode = ErrorCode(0xab);
pub const INVALID_PRIORITY_UPDATE: ErrorCode = ErrorCode(0xc1);
pub const HTTP_RECEIVE_SERVER_PUSH: ErrorCode = ErrorCode(0xcd);
pub const HTTP_INVALID_SETTING_VALUE: ErrorCode = ErrorCode(0xcf);

/// ProtocolError carries the internal QuicErrorCode. The transport converts
/// this to the selected QUIC or HTTP/3 connection close frame on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub detail: String,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

// These are IETF application codes for STOP_SENDING and RESET_STREAM.
pub const STREAM_NO_ERROR: u64 = 0x100;
pub const BAD_APPLICATION_PAYLOAD: u64 = 0x101;
pub const STREAM_CREATION_ERROR: u64 = 0x103;
pub const HEADERS_TOO_LARGE: u64 = 0x107;
pub const STREAM_REQUEST_REJECTED: u64 = 0x10b;
pub const STREAM_CANCELLED: u64 = 0x10c;
pub const STREAM_REQUEST_INCOMPLETE: u64 = 0x10d;
