// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/mem.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

fn strnlen(s: &[u8]) -> usize {
    for (i, &c) in s.iter().enumerate() {
        if c == 0 {
            return i;
        }
    }
    s.len()
}

pub fn is_alpha(c: u8) -> bool {
    c >= b'a' && c <= b'z' || c >= b'A' && c <= b'Z'
}

pub fn is_digit(c: u8) -> bool {
    c >= b'0' && c <= b'9'
}

pub fn is_xdigit(c: u8) -> bool {
    is_digit(c) || c >= b'a' && c <= b'f' || c >= b'A' && c <= b'F'
}

pub fn is_alnum(c: u8) -> bool {
    is_alpha(c) || is_digit(c)
}

pub fn to_lower(c: u8) -> u8 {
    if c >= b'A' && c <= b'Z' {
        return c + (b'a' - b'A');
    }
    c
}

/// Strndup copies up to the first NUL. The result records its own length, so no
/// terminator is stored; the bytes need not be UTF-8.
pub fn strndup(s: &[u8]) -> Vec<u8> {
    let n = strnlen(s);
    s[..n].to_vec()
}

/// Memdup copies `data`. C returns NULL for empty input; the counterpart here is
/// an empty `Vec`, which does not allocate.
pub fn memdup(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    data.to_vec()
}
