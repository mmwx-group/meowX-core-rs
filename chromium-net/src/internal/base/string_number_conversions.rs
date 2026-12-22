// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/string_number_conversions.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub fn number_to_string<I: IntToStringT>(value: I) -> String {
    int_to_string_t(value)
}

// The StringTo* functions return the parsed value and whether the whole
// input was a valid number. The value remains available on failure,
// including the saturated overflow result used by
// HttpResponseHeaders::ParseStatus.

/// StringToInt parses Chromium's 32-bit int.
pub fn string_to_int(input: &[u8]) -> (i32, bool) {
    let (value, valid) = string_to_int_impl(
        input,
        StringToNumberParser {
            min: i32::MIN as i64,
            max: i32::MAX as i64,
        },
    );
    (value as i32, valid)
}

pub fn string_to_uint(input: &[u8]) -> (u32, bool) {
    let (value, valid) = string_to_int_impl(
        input,
        StringToNumberParser {
            min: 0,
            max: u32::MAX as i64,
        },
    );
    (value as u32, valid)
}

pub fn string_to_int64(input: &[u8]) -> (i64, bool) {
    string_to_int_impl(
        input,
        StringToNumberParser {
            min: i64::MIN,
            max: i64::MAX,
        },
    )
}

pub fn append_hex_encoded_byte(b: u8, output: &mut Vec<u8>, uppercase: bool) {
    const HEX_CHARS_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_CHARS_LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex_chars = if uppercase {
        HEX_CHARS_UPPER
    } else {
        HEX_CHARS_LOWER
    };
    output.push(hex_chars[(b >> 4) as usize]);
    output.push(hex_chars[(b & 0xf) as usize]);
}
