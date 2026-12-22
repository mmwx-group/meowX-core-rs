// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_internal.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;

pub(super) const MINIMUM_LENGTH_FOR_SIMD: usize = 50;

// A set of the CHAR_* bits below.
pub(super) type SharedCharTypes = u8;

pub(super) const CHAR_QUERY: SharedCharTypes = 1 << 0;
pub(super) const CHAR_USER_INFO: SharedCharTypes = 1 << 1;
pub(super) const CHAR_IPV4: SharedCharTypes = 1 << 2;
pub(super) const CHAR_HEX: SharedCharTypes = 1 << 3;
pub(super) const CHAR_DEC: SharedCharTypes = 1 << 4;
pub(super) const CHAR_OCT: SharedCharTypes = 1 << 5;
pub(super) const CHAR_COMPONENT: SharedCharTypes = 1 << 6;

// kSharedCharTypeTable. Bytes 0x80..0xff have no flags.
#[rustfmt::skip]
pub(super) static SHARED_CHAR_TYPE_TABLE: [SharedCharTypes; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x00 - 0x0f
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x10 - 0x1f
    0, // 0x20  ' ' (escape spaces in queries)
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x21  !
    0, // 0x22  "
    0, // 0x23  #  (invalid in query since it marks the ref)
    CHAR_QUERY | CHAR_USER_INFO, // 0x24  $
    CHAR_QUERY | CHAR_USER_INFO, // 0x25  %
    CHAR_QUERY | CHAR_USER_INFO, // 0x26  &
    0, // 0x27  '  (Try to prevent XSS.)
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x28  (
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x29  )
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x2a  *
    CHAR_QUERY | CHAR_USER_INFO, // 0x2b  +
    CHAR_QUERY | CHAR_USER_INFO, // 0x2c  ,
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x2d  -
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_COMPONENT, // 0x2e  .
    CHAR_QUERY, // 0x2f  /
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_OCT | CHAR_COMPONENT, // 0x30  0
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_OCT | CHAR_COMPONENT, // 0x31  1
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_OCT | CHAR_COMPONENT, // 0x32  2
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_OCT | CHAR_COMPONENT, // 0x33  3
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_OCT | CHAR_COMPONENT, // 0x34  4
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_OCT | CHAR_COMPONENT, // 0x35  5
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_OCT | CHAR_COMPONENT, // 0x36  6
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_OCT | CHAR_COMPONENT, // 0x37  7
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_COMPONENT, // 0x38  8
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_DEC | CHAR_COMPONENT, // 0x39  9
    CHAR_QUERY, // 0x3a  :
    CHAR_QUERY, // 0x3b  ;
    0, // 0x3c  <  (Try to prevent certain types of XSS.)
    CHAR_QUERY, // 0x3d  =
    0, // 0x3e  >  (Try to prevent certain types of XSS.)
    CHAR_QUERY, // 0x3f  ?
    CHAR_QUERY, // 0x40  @
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x41  A
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x42  B
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x43  C
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x44  D
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x45  E
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x46  F
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x47  G
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x48  H
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x49  I
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x4a  J
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x4b  K
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x4c  L
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x4d  M
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x4e  N
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x4f  O
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x50  P
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x51  Q
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x52  R
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x53  S
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x54  T
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x55  U
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x56  V
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x57  W
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_COMPONENT, // 0x58  X
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x59  Y
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x5a  Z
    CHAR_QUERY, // 0x5b  [
    CHAR_QUERY, // 0x5c  '\'
    CHAR_QUERY, // 0x5d  ]
    CHAR_QUERY, // 0x5e  ^
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x5f  _
    CHAR_QUERY, // 0x60  `
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x61  a
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x62  b
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x63  c
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x64  d
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x65  e
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_HEX | CHAR_COMPONENT, // 0x66  f
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x67  g
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x68  h
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x69  i
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x6a  j
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x6b  k
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x6c  l
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x6d  m
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x6e  n
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x6f  o
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x70  p
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x71  q
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x72  r
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x73  s
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x74  t
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x75  u
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x76  v
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x77  w
    CHAR_QUERY | CHAR_USER_INFO | CHAR_IPV4 | CHAR_COMPONENT, // 0x78  x
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x79  y
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x7a  z
    CHAR_QUERY, // 0x7b  {
    CHAR_QUERY, // 0x7c  |
    CHAR_QUERY, // 0x7d  }
    CHAR_QUERY | CHAR_USER_INFO | CHAR_COMPONENT, // 0x7e  ~
    0, // 0x7f
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x80 - 0x8f
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x90 - 0x9f
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xa0 - 0xaf
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xb0 - 0xbf
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xc0 - 0xcf
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xd0 - 0xdf
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xe0 - 0xef
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xf0 - 0xff
];

pub(super) fn is_char_of_type(c: u8, kind: SharedCharTypes) -> bool {
    SHARED_CHAR_TYPE_TABLE[c as usize] & kind != 0
}

pub(super) fn is_ipv4_char(c: u8) -> bool {
    is_char_of_type(c, CHAR_IPV4)
}

pub(super) fn is_hex_char(c: u8) -> bool {
    is_char_of_type(c, CHAR_HEX)
}

pub(super) static CHAR_TO_HEX_LOOKUP: [u8; 8] = [0, b'0', b'A' - 10, b'a' - 10, 0, 0, 0, 0];

// Assumes the input is a valid hex digit.
pub(super) fn hex_char_to_value(c: u8) -> u8 {
    c.wrapping_sub(CHAR_TO_HEX_LOOKUP[(c / 0x20) as usize])
}

// Returns the length of the dot at the start of `s`: 1 for ".", 3 for
// "%2e" in either case, 0 if there is none.
pub(super) fn is_dot(s: &[u8]) -> usize {
    if !s.is_empty() && s[0] == b'.' {
        return 1;
    }
    if s.len() >= 3 && &s[..2] == b"%2" && (s[2] == b'e' || s[2] == b'E') {
        return 3;
    }
    0
}

/// Appends `ch` as "%XX" with uppercase hex digits. The output holds 8-bit
/// or 16-bit code units.
pub fn append_escaped_char<C: From<u8>>(output: &mut Vec<C>, ch: u8) {
    output.push(C::from(b'%'));
    let mut hex = Vec::with_capacity(2);
    base::append_hex_encoded_byte(ch, &mut hex, true);
    output.push(C::from(hex[0]));
    output.push(C::from(hex[1]));
}

// DoAppendUtf8 instantiated with AppendEscapedChar.
pub(super) fn append_utf8_escaped_value(output: &mut Vec<u8>, char_value: i32) {
    if char_value <= 0x7f {
        append_escaped_char(output, char_value as u8);
    } else if char_value <= 0x7ff {
        append_escaped_char(output, 0xc0 | (char_value >> 6) as u8);
        append_escaped_char(output, 0x80 | (char_value & 0x3f) as u8);
    } else if char_value <= 0xffff {
        append_escaped_char(output, 0xe0 | (char_value >> 12) as u8);
        append_escaped_char(output, 0x80 | ((char_value >> 6) & 0x3f) as u8);
        append_escaped_char(output, 0x80 | (char_value & 0x3f) as u8);
    } else {
        append_escaped_char(output, 0xf0 | (char_value >> 18) as u8);
        append_escaped_char(output, 0x80 | ((char_value >> 12) & 0x3f) as u8);
        append_escaped_char(output, 0x80 | ((char_value >> 6) & 0x3f) as u8);
        append_escaped_char(output, 0x80 | (char_value & 0x3f) as u8);
    }
}

pub(super) const UNICODE_REPLACEMENT_CHARACTER: i32 = 0xfffd;

pub(super) fn append_utf16_value(code_point: i32, output: &mut Vec<u16>) {
    if code_point > 0xffff {
        output.push(((code_point >> 10) + 0xd7c0) as u16);
        output.push(((code_point & 0x3ff) | 0xdc00) as u16);
    } else {
        output.push(code_point as u16);
    }
}

/// The code units of the two string types the canonicalizer is instantiated
/// for: char (`u8`) and char16_t (`u16`).
pub(super) trait CanonChar: Copy + From<u8> {
    fn to_u16(self) -> u16;
    /// Narrowing keeps the low bits, like a C++ static_cast.
    fn from_u16(c: u16) -> Self;
    /// ReadUTFCharLossy for this string type.
    fn read_utf_char_lossy(str: &[Self], begin: &mut usize) -> (i32, bool);
}

impl CanonChar for u8 {
    fn to_u16(self) -> u16 {
        self as u16
    }
    fn from_u16(c: u16) -> Self {
        c as u8
    }
    fn read_utf_char_lossy(str: &[u8], begin: &mut usize) -> (i32, bool) {
        read_utf_char_lossy(str, begin)
    }
}

impl CanonChar for u16 {
    fn to_u16(self) -> u16 {
        self
    }
    fn from_u16(c: u16) -> Self {
        c
    }
    fn read_utf_char_lossy(str: &[u16], begin: &mut usize) -> (i32, bool) {
        read_utf_char_lossy_w(str, begin)
    }
}

pub(super) fn append_utf8_escaped_char<C: CanonChar>(
    output: &mut Vec<u8>,
    str: &[C],
    begin: &mut usize,
) {
    let (ch, _) = C::read_utf_char_lossy(str, begin);
    append_utf8_escaped_value(output, ch);
}

pub(super) fn is_in_c0_control_percent_encode_set(ch: u8) -> bool {
    ch < 0x20 || ch > 0x7e
}

// The code unit of an 8-bit string or a UTF-16 string, widened.
pub(super) fn code_unit_at<C: CanonChar>(str: &[C], i: usize) -> u16 {
    str[i].to_u16()
}

// On success `*begin` is on the last character of the escape sequence.
pub(super) fn decode_escaped<C: CanonChar>(spec: &[C], begin: &mut usize) -> Option<u8> {
    if *begin + 3 > spec.len() {
        return None;
    }
    let (a, b) = (
        code_unit_at(spec, *begin + 1),
        code_unit_at(spec, *begin + 2),
    );
    if a > 255 || b > 255 {
        return None;
    }
    let first = a as u8;
    let second = b as u8;
    if !is_hex_char(first) || !is_hex_char(second) {
        return None;
    }
    let unescaped_value = (hex_char_to_value(first) << 4) + hex_char_to_value(second);
    *begin += 2;
    Some(unescaped_value)
}

pub(super) fn string_to_uint64_with_base(str: &[u8], base: i32) -> u64 {
    let mut result: u64 = 0;
    for &digit in str {
        let mut value: i32 = -1;
        if digit.is_ascii_digit() {
            value = (digit - b'0') as i32;
        } else if digit.is_ascii_uppercase() {
            value = (digit - b'A') as i32 + 10;
        } else if digit.is_ascii_lowercase() {
            value = (digit - b'a') as i32 + 10;
        }
        if value < 0 || value >= base {
            break;
        }
        result = result
            .wrapping_mul(base as u64)
            .wrapping_add(value as u64);
    }
    result
}

// Scan the same whole blocks as the SSE2 and NEON paths.
pub(super) fn find_initial_query_safe_string(source: &[u8]) -> usize {
    const CHUNK_SIZE: usize = 16;
    let mut i = 0;
    while i + CHUNK_SIZE <= source.len() {
        for j in i..i + CHUNK_SIZE {
            let b = source[j];
            if !(b >= 0x24 && b <= 0x7e && b != 0x27 && b != 0x3c && b != 0x3e) {
                return i;
            }
        }
        i += CHUNK_SIZE;
    }
    i
}

pub(super) fn do_append_string_of_type(
    source: &[u8],
    kind: SharedCharTypes,
    output: &mut CanonOutput,
) {
    let mut i = 0;
    let length = source.len();
    if kind == CHAR_QUERY && length >= MINIMUM_LENGTH_FOR_SIMD {
        i = find_initial_query_safe_string(source);
        output.append(&source[..i]);
    }
    while i < length {
        if source[i] >= 0x80 {
            let (code_point, _) = read_utf_char_lossy(source, &mut i);
            append_utf8_escaped_value(output, code_point);
        } else {
            let uch = source[i];
            if !is_char_of_type(uch, kind) {
                append_escaped_char(&mut output.0, uch);
            } else {
                output.push_back(uch);
            }
        }
        i += 1;
    }
}

pub(super) fn do_append_invalid_narrow_string<C: CanonChar>(input: &[C], output: &mut CanonOutput) {
    let end = input.len();
    let mut i = 0;
    while i < end {
        let uch = code_unit_at(input, i);
        if uch >= 0x80 {
            append_utf8_escaped_char(output, input, &mut i);
        } else if uch <= b' ' as u16 || uch == 0x7f {
            append_escaped_char(&mut output.0, uch as u8);
        } else {
            output.push_back(uch as u8);
        }
        i += 1;
    }
}

pub(super) fn do_override_component<'a>(
    override_source: Option<&'a [u8]>,
    override_component: Component,
    dest: &mut Option<&'a [u8]>,
    dest_component: &mut Component,
) {
    if override_source.is_some() {
        *dest = override_source;
        *dest_component = override_component;
    }
}

pub(super) fn setup_override_components<'a>(
    repl: &Replacements<'a>,
    overridden: &mut Replacements<'a>,
) {
    let repl_source = &repl.sources;
    let repl_parsed = &repl.components;
    let source = &mut overridden.sources;
    let parsed = &mut overridden.components;
    do_override_component(
        repl_source.scheme,
        repl_parsed.scheme,
        &mut source.scheme,
        &mut parsed.scheme,
    );
    do_override_component(
        repl_source.username,
        repl_parsed.username,
        &mut source.username,
        &mut parsed.username,
    );
    do_override_component(
        repl_source.password,
        repl_parsed.password,
        &mut source.password,
        &mut parsed.password,
    );
    do_override_component(
        repl_source.host,
        repl_parsed.host,
        &mut source.host,
        &mut parsed.host,
    );
    do_override_component(
        repl_source.port,
        repl_parsed.port,
        &mut source.port,
        &mut parsed.port,
    );
    do_override_component(
        repl_source.path,
        repl_parsed.path,
        &mut source.path,
        &mut parsed.path,
    );
    do_override_component(
        repl_source.query,
        repl_parsed.query,
        &mut source.query,
        &mut parsed.query,
    );
    do_override_component(
        repl_source.r#ref,
        repl_parsed.r#ref,
        &mut source.r#ref,
        &mut parsed.r#ref,
    );
}

// ReadUTFCharLossy reads the code point that starts at `*begin` and leaves
// the index on the last code unit of it. An invalid sequence gives the
// replacement character and false.

pub(super) fn read_utf_char_lossy(str: &[u8], begin: &mut usize) -> (i32, bool) {
    let (code_point, ok) = base::read_unicode_character(str, begin);
    if !ok {
        return (UNICODE_REPLACEMENT_CHARACTER, false);
    }
    (code_point, true)
}

pub(super) fn read_utf_char_lossy_w(str: &[u16], begin: &mut usize) -> (i32, bool) {
    let (code_point, ok) = base::read_unicode_character_w(str, begin);
    if !ok {
        return (UNICODE_REPLACEMENT_CHARACTER, false);
    }
    (code_point, true)
}

pub(super) fn append_invalid_narrow_string(input: &[u8], output: &mut CanonOutput) {
    do_append_invalid_narrow_string(input, output);
}

pub(super) fn append_invalid_narrow_string_w(input: &[u16], output: &mut CanonOutput) {
    do_append_invalid_narrow_string(input, output);
}

pub(super) fn convert_utf8_to_utf16(input: &[u8], output: &mut Vec<u16>) -> bool {
    let mut success = true;
    let mut i = 0;
    while i < input.len() {
        let (code_point, valid) = read_utf_char_lossy(input, &mut i);
        success = success && valid;
        append_utf16_value(code_point, output);
        i += 1;
    }
    success
}
