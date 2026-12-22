// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_util.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Chromium's HTTP field and whitespace rules, shared by the header parser,
//! the SPDY coalescer and the proxy URI parser.

pub fn is_valid_header_name(name: &[u8]) -> bool {
    is_token(name)
}

pub fn is_valid_header_value(value: &[u8]) -> bool {
    for &c in value {
        if c == 0 || c == b'\r' || c == b'\n' {
            return false;
        }
    }
    true
}

pub fn is_lws(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

pub fn trim_lws(s: &[u8]) -> &[u8] {
    let (begin, end) = trim_lws_offsets(s, 0, s.len());
    &s[begin..end]
}

pub fn trim_lws_offsets(
    s: &[u8],
    mut begin_offset: usize,
    mut end_offset: usize,
) -> (usize, usize) {
    while begin_offset < end_offset && is_lws(s[begin_offset]) {
        begin_offset += 1;
    }
    while begin_offset < end_offset && is_lws(s[end_offset - 1]) {
        end_offset -= 1;
    }
    (begin_offset, end_offset)
}

const IS_TOKEN_CHAR_MASK: [u32; 8] = {
    let mut mask = [0u32; 8];
    let mut i = 0usize;
    while i < 256 {
        if !(i >= 0x7f
            || i <= 0x20
            || i == b'(' as usize
            || i == b')' as usize
            || i == b'<' as usize
            || i == b'>' as usize
            || i == b'@' as usize
            || i == b',' as usize
            || i == b';' as usize
            || i == b':' as usize
            || i == b'\\' as usize
            || i == b'"' as usize
            || i == b'/' as usize
            || i == b'[' as usize
            || i == b']' as usize
            || i == b'?' as usize
            || i == b'=' as usize
            || i == b'{' as usize
            || i == b'}' as usize)
        {
            mask[i >> 5] |= 1u32 << (i & 31);
        }
        i += 1;
    }
    mask
};

pub fn is_token_char(c: u8) -> bool {
    (IS_TOKEN_CHAR_MASK[(c >> 5) as usize] >> (c & 31)) & 1 != 0
}

pub fn is_token(s: &[u8]) -> bool {
    if s.is_empty() {
        return false;
    }
    for &c in s {
        if !is_token_char(c) {
            return false;
        }
    }
    true
}
