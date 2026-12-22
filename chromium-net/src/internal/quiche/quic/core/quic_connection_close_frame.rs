// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/frames/quic_connection_close_frame.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// ConnectionError describes a transport or HTTP/3 close. Keeping the raw
/// code allows the caller to distinguish TLS alerts from application failures.
/// The reason phrase may come from the peer, so it is kept as bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionError {
    pub application: bool,
    pub code: u64,
    pub(super) internal: QuicErrorCode,
    pub reason: Vec<u8>,
    pub frame_type: u64,
    pub remote: bool,
    pub(super) cause: Option<QuicError>,
}

/// Only IETF QUIC reaches this constructor. The error doubles as the close
/// frame so the packet loop can serialize it after a callback returns.
pub(super) fn new_connection_close_frame(
    error_code: QuicErrorCode,
    ietf_error: u64,
    error_phrase: impl Into<Vec<u8>>,
    frame_type: u64,
) -> ConnectionError {
    let mut frame = ConnectionError { internal: error_code, reason: error_phrase.into(), ..Default::default() };
    let mapping = quic_error_code_to_transport_error_code(error_code);
    if ietf_error != 0 {
        frame.code = ietf_error;
    } else {
        frame.code = mapping.error_code;
    }
    if mapping.is_transport_close {
        frame.frame_type = frame_type;
        return frame;
    }
    frame.application = true;
    frame.frame_type = 0;
    frame
}

/// QUICConnectionCancelled is used when the Chromium session pool is destroyed.
pub const QUIC_CONNECTION_CANCELLED: u32 = Q_CONNECTION_CANCELLED.0;

/// QUICProofInvalid is the QUICHE code inspected by QuicSessionAttempt.
pub const QUIC_PROOF_INVALID: u32 = Q_PROOF_INVALID.0;

impl ConnectionError {
    /// new maps a QUICHE code from an application callback.
    pub fn new(code: u32, reason: impl Into<Vec<u8>>) -> ConnectionError {
        new_connection_close_frame(QuicErrorCode(code), 0, reason, 0)
    }

    /// internal_code returns the QUICHE error, before conversion to a wire code.
    pub fn internal_code(&self) -> u32 {
        self.internal.0
    }

    /// Unwrap in Go.
    pub fn cause(&self) -> Option<&QuicError> {
        self.cause.as_ref()
    }

    pub fn timeout(&self) -> bool {
        matches!(self.internal, Q_NETWORK_IDLE_TIMEOUT | Q_SILENT_IDLE_TIMEOUT | Q_HANDSHAKE_TIMEOUT)
    }
}

impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let who = if self.remote { "peer" } else { "local" };
        let layer = if self.application { "application" } else { "transport" };
        write!(f, "quic: {} {} error {:#x}: {}", who, layer, self.code, String::from_utf8_lossy(&self.reason))
    }
}
