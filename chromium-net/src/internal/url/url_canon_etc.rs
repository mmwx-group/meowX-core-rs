// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_etc.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;
use std::borrow::Cow;

pub(super) fn is_removable_url_whitespace(ch: u8) -> bool {
    ch == b'\r' || ch == b'\n' || ch == b'\t'
}

// The result borrows the input if there is nothing to remove.
pub(super) fn do_remove_url_whitespace<'a>(
    input: &'a [u8],
    mut potentially_dangling_markup: Option<&mut bool>,
) -> Cow<'a, [u8]> {
    let mut found_whitespace = false;
    if input.len() >= MINIMUM_LENGTH_FOR_SIMD {
        found_whitespace =
            input.contains(&b'\n') || input.contains(&b'\r') || input.contains(&b'\t');
    } else {
        for i in 0..input.len() {
            if !is_removable_url_whitespace(input[i]) {
                continue;
            }
            found_whitespace = true;
            break;
        }
    }
    if !found_whitespace {
        return Cow::Borrowed(input);
    }

    let mut scheme_start = 0;
    while scheme_start < input.len() && is_removable_url_whitespace(input[scheme_start]) {
        scheme_start += 1;
    }
    let trimmed = &input[scheme_start..];
    if trimmed.len() > 5 && base::equals_case_insensitive_ascii(&trimmed[..5], b"data:") {
        return Cow::Borrowed(trimmed);
    }
    let mut buffer = Vec::with_capacity(input.len());
    for i in 0..input.len() {
        if !is_removable_url_whitespace(input[i]) {
            if let Some(potentially_dangling_markup) = potentially_dangling_markup.as_deref_mut() {
                if input[i] == b'<' {
                    *potentially_dangling_markup = true;
                }
            }
            buffer.push(input[i]);
        }
    }
    Cow::Owned(buffer)
}

#[rustfmt::skip]
pub(super) static SCHEME_CANONICAL: [u8; 128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'+', 0, b'-', b'.', 0,
    b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', 0, 0, 0, 0, 0, 0,
    0, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o',
    b'p', b'q', b'r', b's', b't', b'u', b'v', b'w', b'x', b'y', b'z', 0, 0, 0, 0, 0,
    0, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o',
    b'p', b'q', b'r', b's', b't', b'u', b'v', b'w', b'x', b'y', b'z', 0, 0, 0, 0, 0,
];

pub(super) fn canonical_scheme_char(ch: u8) -> u8 {
    if ch >= 0x80 {
        return 0;
    }
    SCHEME_CANONICAL[ch as usize]
}

pub(super) fn do_scheme(
    input: Option<&[u8]>,
    output: &mut CanonOutput,
    out_scheme: &mut Component,
) -> bool {
    let input_value = match input {
        Some(input_value) if !input_value.is_empty() => input_value,
        _ => {
            *out_scheme = Component::new(output.len() as i32, 0);
            output.push_back(b':');
            return false;
        }
    };
    out_scheme.begin = output.len() as i32;
    let mut success = true;
    let mut i = 0;
    while i < input_value.len() {
        let ch = input_value[i];
        let mut replacement: u8 = 0;
        if ch < 0x80 {
            if i == 0 {
                if base::is_ascii_alpha(ch) {
                    replacement = SCHEME_CANONICAL[ch as usize];
                }
            } else {
                replacement = SCHEME_CANONICAL[ch as usize];
            }
        }
        if replacement != 0 {
            output.push_back(replacement);
        } else if ch == b'%' {
            success = false;
            output.push_back(b'%');
        } else {
            success = false;
            append_utf8_escaped_char(output, input_value, &mut i);
        }
        i += 1;
    }
    out_scheme.len = output.len() as i32 - out_scheme.begin;
    output.push_back(b':');
    success
}

pub(super) fn do_user_info(
    username: Option<&[u8]>,
    password: Option<&[u8]>,
    output: &mut CanonOutput,
    out_username: &mut Component,
    out_password: &mut Component,
) -> bool {
    // A missing component and an empty one are the same here.
    let username = username.unwrap_or(b"");
    let password = password.unwrap_or(b"");
    if username.is_empty() && password.is_empty() {
        out_username.reset();
        out_password.reset();
        return true;
    }
    out_username.begin = output.len() as i32;
    if !username.is_empty() {
        do_append_string_of_type(username, CHAR_USER_INFO, output);
    }
    out_username.len = output.len() as i32 - out_username.begin;
    if !password.is_empty() {
        output.push_back(b':');
        out_password.begin = output.len() as i32;
        do_append_string_of_type(password, CHAR_USER_INFO, output);
        out_password.len = output.len() as i32 - out_password.begin;
    } else {
        out_password.reset();
    }
    output.push_back(b'@');
    true
}

pub(super) fn do_port(
    port_view: Option<&[u8]>,
    default_port_for_scheme: i32,
    output: &mut CanonOutput,
    out_port: &mut Component,
) -> bool {
    let Some(port_view) = port_view else {
        out_port.reset();
        return true;
    };
    let port_num = parse_port(port_view, Component::new(0, port_view.len() as i32));
    if port_num == PORT_UNSPECIFIED || port_num == default_port_for_scheme {
        out_port.reset();
        return true;
    }
    if port_num == PORT_INVALID {
        output.push_back(b':');
        out_port.begin = output.len() as i32;
        append_invalid_narrow_string(port_view, output);
        out_port.len = output.len() as i32 - out_port.begin;
        return false;
    }
    let digits = base::number_to_string(port_num);
    output.push_back(b':');
    out_port.begin = output.len() as i32;
    output.append(digits.as_bytes());
    out_port.len = output.len() as i32 - out_port.begin;
    true
}

#[rustfmt::skip]
pub(super) static SHOULD_ESCAPE_CHAR_IN_FRAGMENT: [bool; 128] = [
    true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true,
    true, true, true, true, true, true, true, true,
    true, false, true, false, false, false, false, false,
    false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false,
    false, false, false, false, true, false, true, false,
    false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false,
    true, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, false,
    false, false, false, false, false, false, false, true,
];

pub(super) fn do_canonicalize_ref(
    input: Option<&[u8]>,
    output: &mut CanonOutput,
    out_ref: &mut Component,
) {
    let Some(input_value) = input else {
        out_ref.reset();
        return;
    };
    output.push_back(b'#');
    out_ref.begin = output.len() as i32;
    let mut i = 0;
    while i < input_value.len() {
        let current_char = input_value[i];
        if current_char < 0x80 {
            if SHOULD_ESCAPE_CHAR_IN_FRAGMENT[current_char as usize] {
                append_escaped_char(&mut output.0, input_value[i]);
            } else {
                output.push_back(input_value[i]);
            }
        } else {
            append_utf8_escaped_char(output, input_value, &mut i);
        }
        i += 1;
    }
    out_ref.len = output.len() as i32 - out_ref.begin;
}
