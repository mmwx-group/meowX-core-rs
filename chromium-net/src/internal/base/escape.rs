// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/escape.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) fn unescape_unsigned_byte_at_index(escaped_text: &[u8], index: usize) -> Option<u8> {
    if index + 2 >= escaped_text.len() {
        return None;
    }
    if escaped_text[index] != b'%' {
        return None;
    }
    let most_sig_digit = escaped_text[index + 1];
    let least_sig_digit = escaped_text[index + 2];
    if is_hex_digit(most_sig_digit) && is_hex_digit(least_sig_digit) {
        return Some(hex_digit_to_int(most_sig_digit) * 16 + hex_digit_to_int(least_sig_digit));
    }
    None
}

// Identity decoding uses UnescapeRule::NORMAL. A '+' is a literal plus.
pub(super) fn unescape_binary_url_component(escaped_text: &[u8]) -> Vec<u8> {
    if !escaped_text.contains(&b'%') {
        return escaped_text.to_vec();
    }
    let mut unescaped_text = vec![0u8; escaped_text.len()];
    let mut output_index = 0;
    let mut i = 0;
    while i < escaped_text.len() {
        if let Some(b) = unescape_unsigned_byte_at_index(escaped_text, i) {
            unescaped_text[output_index] = b;
            output_index += 1;
            i += 3;
            continue;
        }
        unescaped_text[output_index] = escaped_text[i];
        output_index += 1;
        i += 1;
    }
    unescaped_text.truncate(output_index);
    unescaped_text
}

/// The URL identity path sets fail_on_path_separators to false.
/// Returns `None` if the text encodes a byte below 0x20.
pub fn unescape_binary_url_component_safe(escaped_text: &[u8]) -> Option<Vec<u8>> {
    let mut illegal_encoded_bytes = [false; 256];
    for illegal in illegal_encoded_bytes.iter_mut().take(0x20) {
        *illegal = true;
    }
    if contains_encoded_bytes(escaped_text, &illegal_encoded_bytes) {
        return None;
    }
    Some(unescape_binary_url_component(escaped_text))
}

pub(super) fn contains_encoded_bytes(escaped_text: &[u8], bytes: &[bool; 256]) -> bool {
    let mut i = 0;
    while i < escaped_text.len() {
        if let Some(b) = unescape_unsigned_byte_at_index(escaped_text, i) {
            if bytes[b as usize] {
                return true;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    false
}
