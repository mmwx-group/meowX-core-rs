// Copyright 2022 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/string_util.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

// Go strings hold arbitrary bytes; the functions here take and return bytes
// for the same reason.

use crate::internal::boringssl::crypto::base64;
use crate::internal::boringssl::crypto::mem;

pub fn is_ascii(s: &[u8]) -> bool {
    for &c in s {
        if c > 127 {
            return false;
        }
    }
    true
}

pub fn is_equal_no_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if mem::to_lower(a[i]) != mem::to_lower(b[i]) {
            return false;
        }
    }
    true
}

pub fn ends_with_no_case(s: &[u8], suffix: &[u8]) -> bool {
    suffix.len() <= s.len() && is_equal_no_case(suffix, &s[s.len() - suffix.len()..])
}

pub fn starts_with_no_case(s: &[u8], prefix: &[u8]) -> bool {
    prefix.len() <= s.len() && is_equal_no_case(prefix, &s[..prefix.len()])
}

/// strings.Index of the Go standard library, on bytes. `find` is not empty.
pub(super) fn index(s: &[u8], find: &[u8]) -> Option<usize> {
    s.windows(find.len()).position(|w| w == find)
}

pub fn find_and_replace(mut s: &[u8], find: &[u8], replace: &[u8]) -> Vec<u8> {
    let mut ret = Vec::new();
    if find.is_empty() {
        return s.to_vec();
    }
    while !s.is_empty() {
        let Some(i) = index(s, find) else {
            ret.extend_from_slice(s);
            break;
        };
        ret.extend_from_slice(&s[..i]);
        ret.extend_from_slice(replace);
        s = &s[i + find.len()..];
    }
    ret
}

pub fn ends_with(s: &[u8], suffix: &[u8]) -> bool {
    s.ends_with(suffix)
}

pub fn starts_with(s: &[u8], prefix: &[u8]) -> bool {
    s.starts_with(prefix)
}

pub fn hex_encode(data: &[u8]) -> String {
    let mut ret = String::with_capacity(data.len() * 2);
    for &b in data {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        ret.push(HEX[usize::from(b >> 4)] as char);
        ret.push(HEX[usize::from(b & 15)] as char);
    }
    ret
}

pub fn split_string(s: &[u8], split: u8) -> Vec<&[u8]> {
    if s.is_empty() {
        return Vec::new();
    }
    s.split(|&c| c == split).collect()
}

pub fn base64_encode(input: &[u8], output: &mut Vec<u8>) -> bool {
    let mut n = 0;
    if !base64::encoded_length(&mut n, input.len()) {
        return false;
    }
    let mut encoded = vec![0; n];
    n = base64::encode_block(&mut encoded, input);
    if n == 0 {
        return false;
    }
    encoded.truncate(n);
    *output = encoded;
    true
}

pub fn base64_decode(input: &[u8], output: &mut Vec<u8>) -> bool {
    let mut n = 0;
    if !base64::decoded_length(&mut n, input.len()) {
        return false;
    }
    let mut decoded = vec![0; n];
    if !base64::decode_base64(&mut decoded, &mut n, input) {
        return false;
    }
    decoded.truncate(n);
    *output = decoded;
    true
}
