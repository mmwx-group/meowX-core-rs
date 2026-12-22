// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::common;

pub(super) const MAX_ERROR_STRING_LENGTH: usize = 256;

pub(super) fn truncate_error_string(error_string: &[u8]) -> &[u8] {
    if error_string.len() <= MAX_ERROR_STRING_LENGTH {
        return error_string;
    }
    &error_string[..MAX_ERROR_STRING_LENGTH]
}

pub(super) fn truncated_error_string_size(error_string: &[u8]) -> usize {
    if error_string.len() < MAX_ERROR_STRING_LENGTH {
        return error_string.len();
    }
    MAX_ERROR_STRING_LENGTH
}

pub(super) fn generate_error_string(initial_error_string: &[u8], error_code: QuicErrorCode) -> Vec<u8> {
    if error_code == Q_IETF_GQUIC_ERROR_MISSING {
        return initial_error_string.to_vec();
    }
    let mut s = error_code.0.to_string().into_bytes();
    s.push(b':');
    s.extend_from_slice(initial_error_string);
    s
}

pub(super) fn maybe_extract_quic_error_code(frame: &mut ConnectionError) {
    // Only the first field of StrSplit is parsed. Preserve every subsequent
    // colon in the phrase, including a trailing empty field.
    let found = frame.reason.iter().position(|&c| c == b':');
    let mut extracted_error_code = 0u64;
    let extracted = match found {
        Some(i) => {
            let prefix = &frame.reason[..i];
            common::is_all_digits(prefix)
                && common::simple_atoi(prefix, &mut extracted_error_code)
                && extracted_error_code <= u32::MAX as u64
        }
        None => false,
    };
    if !extracted {
        if !frame.application && frame.code == 0 {
            frame.internal = Q_NO_ERROR;
        } else {
            frame.internal = Q_IETF_GQUIC_ERROR_MISSING;
        }
        return;
    }
    frame.reason.drain(..=found.unwrap());
    frame.internal = QuicErrorCode(extracted_error_code as u32);
}
