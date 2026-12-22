// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_host.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) const HOST_ESC: u8 = 0xff;

#[rustfmt::skip]
pub(super) static HOST_CHAR_LOOKUP: [u8; 128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    HOST_ESC, b'!', b'"', 0, b'$', 0, b'&', b'\'', b'(', b')', HOST_ESC, b'+', b',', b'-', b'.', 0,
    b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b':', b';', 0, b'=', 0, 0,
    0, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o',
    b'p', b'q', b'r', b's', b't', b'u', b'v', b'w', b'x', b'y', b'z', b'[', 0, b']', 0, b'_',
    b'`', b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', b'm', b'n', b'o',
    b'p', b'q', b'r', b's', b't', b'u', b'v', b'w', b'x', b'y', b'z', b'{', 0, b'}', b'~', 0,
];

pub(super) const FORBIDDEN_HOST: u8 = 0x1;

#[rustfmt::skip]
pub(super) static HOST_CHARACTER_TABLE: [u8; 128] = [
    FORBIDDEN_HOST, 0, 0, 0, 0, 0, 0, 0,
    0, FORBIDDEN_HOST, FORBIDDEN_HOST, 0, 0, FORBIDDEN_HOST, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    FORBIDDEN_HOST, 0, 0, FORBIDDEN_HOST, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, FORBIDDEN_HOST,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, FORBIDDEN_HOST, 0, FORBIDDEN_HOST, 0, FORBIDDEN_HOST, FORBIDDEN_HOST,
    FORBIDDEN_HOST, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, FORBIDDEN_HOST, FORBIDDEN_HOST, FORBIDDEN_HOST, FORBIDDEN_HOST, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, FORBIDDEN_HOST, 0, 0, 0,
];

pub(super) fn is_forbidden_host_code_point(ch: u8) -> bool {
    ch <= 0x7f && HOST_CHARACTER_TABLE[ch as usize] & FORBIDDEN_HOST != 0
}

pub(super) const MAX_HOST_LENGTH: usize = 253;
pub(super) const MAX_HOST_BUFFER_LENGTH: usize = MAX_HOST_LENGTH * 5;
pub(super) const TEMP_HOST_BUFFER_LEN: usize = 1024;

// Returns (has_non_ascii, has_escaped).
pub(super) fn scan_hostname(host: &[u8]) -> (bool, bool) {
    let mut has_non_ascii = false;
    let mut has_escaped = false;
    for &ch in host {
        if ch >= 0x80 {
            has_non_ascii = true;
        } else if ch == b'%' {
            has_escaped = true;
        }
    }
    (has_non_ascii, has_escaped)
}

pub(super) fn do_simple_host<I: CanonChar, O: CanonChar>(
    host: &[I],
    output: &mut Vec<O>,
    has_non_ascii: &mut bool,
) -> bool {
    *has_non_ascii = false;
    let mut success = true;
    let mut i = 0;
    while i < host.len() {
        let mut source = code_unit_at(host, i);
        if source == b'%' as u16 {
            let Some(decoded) = decode_escaped(host, &mut i) else {
                append_escaped_char(output, b'%');
                success = false;
                i += 1;
                continue;
            };
            source = decoded as u16;
        }
        if source < 0x80 {
            let replacement = HOST_CHAR_LOOKUP[source as usize];
            if replacement == 0 {
                append_escaped_char(output, source as u8);
                success = false;
            } else if replacement == HOST_ESC {
                // kDisallowSpaceCharacterInURLHostParsing is disabled.
                append_escaped_char(output, source as u8);
            } else {
                output.push(O::from(replacement));
            }
        } else {
            output.push(O::from_u16(source));
            *has_non_ascii = true;
        }
        i += 1;
    }
    success
}

pub(super) fn do_idn_host(host_view: &[u16], output: &mut CanonOutput) -> bool {
    let original_output_len = output.len();
    let mut url_escaped_host: Vec<u16> = Vec::with_capacity(TEMP_HOST_BUFFER_LEN);
    let mut has_non_ascii = false;
    do_simple_host(host_view, &mut url_escaped_host, &mut has_non_ascii);
    if url_escaped_host.len() > MAX_HOST_BUFFER_LENGTH {
        append_invalid_narrow_string_w(host_view, output);
        return false;
    }

    let mut wide_output: Vec<u16> = Vec::new();
    if !idn_to_ascii(&url_escaped_host, &mut wide_output) {
        append_invalid_narrow_string_w(host_view, output);
        return false;
    }
    let success = do_simple_host(&wide_output, &mut output.0, &mut has_non_ascii);
    if has_non_ascii {
        output.truncate(original_output_len);
        append_invalid_narrow_string_w(&wide_output, output);
        return false;
    }
    success
}

pub(super) fn do_complex_host(
    host: &[u8],
    has_non_ascii: bool,
    has_escaped: bool,
    output: &mut CanonOutput,
) -> bool {
    let mut has_non_ascii = has_non_ascii;
    let begin_length = output.len();
    // The unescaped host is copied out of the output, which is rewritten
    // below.
    let unescaped: Vec<u8>;
    let utf8_source: &[u8];
    let mut are_all_escaped_valid = true;
    if has_escaped {
        if !do_simple_host(host, &mut output.0, &mut has_non_ascii) {
            are_all_escaped_valid = false;
        }
        if !has_non_ascii {
            return are_all_escaped_valid;
        }
        unescaped = output[begin_length..].to_vec();
        utf8_source = &unescaped;
    } else {
        utf8_source = host;
    }
    let mut utf16: Vec<u16> = Vec::with_capacity(TEMP_HOST_BUFFER_LEN);
    if !convert_utf8_to_utf16(utf8_source, &mut utf16) {
        output.truncate(begin_length);
        append_invalid_narrow_string(utf8_source, output);
        return false;
    }
    output.truncate(begin_length);
    do_idn_host(&utf16, output) && are_all_escaped_valid
}

pub(super) fn do_host_substring(host: &[u8], output: &mut CanonOutput) -> bool {
    let (mut has_non_ascii, has_escaped) = scan_hostname(host);
    if has_non_ascii || has_escaped {
        return do_complex_host(host, has_non_ascii, has_escaped, output);
    }
    do_simple_host(host, &mut output.0, &mut has_non_ascii)
}

pub(super) fn do_opaque_host(host: &[u8], output: &mut CanonOutput) -> bool {
    let host_len = host.len();
    let mut i = 0;
    while i < host_len {
        let ch = host[i];
        if ch != b'[' && ch != b']' && ch != b':' && is_forbidden_host_code_point(ch) {
            return false;
        }
        if is_in_c0_control_percent_encode_set(ch) {
            append_utf8_escaped_char(output, host, &mut i);
        } else {
            output.push_back(ch);
        }
        i += 1;
    }
    true
}

pub(super) fn do_host(
    spec: &[u8],
    host: Component,
    canon_mode: ParserMode,
    output: &mut CanonOutput,
    host_info: &mut CanonHostInfo,
) {
    let output_begin = output.len();
    if host.is_empty() {
        host_info.family = HostFamily::Neutral;
        if host.begin != 0 && host.len == 0 {
            host_info.out_host = Component::new(output_begin as i32, 0);
        } else {
            host_info.out_host.reset();
        }
        return;
    }
    let host_view = host.as_view_on(spec);
    let success = if canon_mode == ParserMode::SpecialURL {
        do_host_substring(host_view, output)
    } else {
        do_opaque_host(host_view, output)
    };
    if success {
        let mut canon_ip = CanonOutput::with_capacity(64);
        // The canonical host is copied out of the output, which is replaced
        // by the IP address.
        let output_view = output[output_begin..].to_vec();
        if canon_mode == ParserMode::SpecialURL {
            canonicalize_ip_address(&output_view, &mut canon_ip, host_info);
        } else {
            do_canonicalize_ipv6_address(&output_view, &mut canon_ip, host_info);
        }
        if host_info.is_ip_address() {
            output.truncate(output_begin);
            output.append(&canon_ip);
        }
    } else {
        host_info.family = HostFamily::Broken;
    }
    host_info.out_host = make_range(output_begin as i32, output.len() as i32);
}

/// `spec` is the string that `host` is a component of. The canonical host is
/// appended to `output`, and `out_host` is its range there. Returns false if
/// the host is not valid.
pub fn canonicalize_special_host(
    spec: &[u8],
    host: Component,
    output: &mut CanonOutput,
    out_host: &mut Component,
) -> bool {
    let mut host_info = CanonHostInfo::default();
    do_host(spec, host, ParserMode::SpecialURL, output, &mut host_info);
    *out_host = host_info.out_host;
    host_info.family != HostFamily::Broken
}

pub(super) fn canonicalize_non_special_host(
    spec: &[u8],
    host: Component,
    output: &mut CanonOutput,
    out_host: &mut Component,
) -> bool {
    let mut host_info = CanonHostInfo::default();
    do_host(
        spec,
        host,
        ParserMode::NonSpecialURL,
        output,
        &mut host_info,
    );
    *out_host = host_info.out_host;
    host_info.family != HostFamily::Broken
}

pub fn canonicalize_special_host_verbose(
    spec: &[u8],
    host: Component,
    output: &mut CanonOutput,
    host_info: &mut CanonHostInfo,
) {
    do_host(spec, host, ParserMode::SpecialURL, output, host_info);
}

/// CanonicalizeHostSubstring appends a single host component without IP parsing.
pub fn canonicalize_host_substring(host_view: &[u8], output: &mut CanonOutput) -> bool {
    do_host_substring(host_view, output)
}
