// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_error_codes.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct QuicErrorCode(pub(super) u32);
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct ResetErrorCode(pub(super) u32);

/// quic_error_tables.rs contains the cases from QuicErrorCodeToString,
/// QuicErrorCodeToTransportErrorCode and the reset-stream converters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct QuicErrorMapping {
    pub(super) is_transport_close: bool,
    pub(super) error_code: u64,
    pub(super) name: &'static str,
}

pub(super) fn quic_error_code_to_string(code: QuicErrorCode) -> &'static str {
    match QUIC_ERROR_MAPPINGS.get(code.0 as usize) {
        Some(mapping) if !mapping.name.is_empty() => mapping.name,
        _ => "INVALID_ERROR_CODE",
    }
}

pub(super) fn quic_error_code_to_transport_error_code(code: QuicErrorCode) -> QuicErrorMapping {
    match QUIC_ERROR_MAPPINGS.get(code.0 as usize) {
        Some(mapping) if !mapping.name.is_empty() => *mapping,
        _ => QuicErrorMapping { is_transport_close: true, error_code: 1, name: "INVALID_ERROR_CODE" },
    }
}

pub(super) fn rst_stream_error_code_to_ietf_reset_stream_error_code(code: ResetErrorCode) -> u64 {
    QUIC_RESET_TO_IETF.get(code.0 as usize).copied().unwrap_or(0x102)
}

/// QuicResetStreamError preserves both representations. Several internal
/// errors share the same IETF code, and unknown peer codes must round-trip.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ResetStreamError {
    pub(super) internal: ResetErrorCode,
    pub(super) ietf_application_code: u64,
}

pub(super) fn reset_error_from_internal(code: ResetErrorCode) -> ResetStreamError {
    ResetStreamError {
        internal: code,
        ietf_application_code: rst_stream_error_code_to_ietf_reset_stream_error_code(code),
    }
}

pub(super) fn reset_error_from_ietf(code: u64) -> ResetStreamError {
    ResetStreamError { internal: ietf_reset_stream_error_code_to_rst_stream_error_code(code), ietf_application_code: code }
}

pub(super) fn no_reset_error() -> ResetStreamError {
    reset_error_from_internal(R_STREAM_NO_ERROR)
}

impl ResetStreamError {
    pub(super) fn ok(&self) -> bool {
        self.internal == R_STREAM_NO_ERROR
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamError {
    pub id: u64,
    pub code: u64,
    pub remote: bool,
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let who = if self.remote { "peer" } else { "local" };
        write!(f, "quic: {} stream {} reset {:#x}", who, self.id, self.code)
    }
}
