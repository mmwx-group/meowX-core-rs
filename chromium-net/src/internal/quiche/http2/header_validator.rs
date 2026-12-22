// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/adapter/header_validator.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

pub(super) const HTTP2_HEADER_NAME_ALLOWED_CHARS: &[u8] =
    b"!#$%&'*+-.0123456789^_`abcdefghijklmnopqrstuvwxyz|~";

pub(super) type CharMap = [bool; 256];

pub(super) const fn build_valid_char_map(valid_chars: &[u8]) -> CharMap {
    let mut chars = [false; 256];
    let mut i = 0;
    while i < valid_chars.len() {
        chars[valid_chars[i] as usize] = true;
        i += 1;
    }
    chars
}

pub(super) fn all_chars_in_map(str: &[u8], chars: &CharMap) -> bool {
    for i in 0..str.len() {
        if !chars[str[i] as usize] {
            return false;
        }
    }
    true
}

pub(super) static VALID_HEADER_NAME_CHARS: CharMap =
    build_valid_char_map(HTTP2_HEADER_NAME_ALLOWED_CHARS);

/// The caller handles a pseudo-header's leading colon.
pub fn is_valid_header_name(name: &[u8]) -> bool {
    all_chars_in_map(name, &VALID_HEADER_NAME_CHARS)
}
