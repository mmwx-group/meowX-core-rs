// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/buf/buf.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package buf implements the BUF_MEM operations used by TLS.
// A Vec holds BUF_MEM's data pointer, length, and capacity.

use crate::internal::boringssl::crypto::internal::openssl_cleanse;

pub fn reserve(buf: &mut Vec<u8>, capacity: usize) -> bool {
    if buf.capacity() >= capacity {
        return true;
    }
    let mut n = capacity.wrapping_add(3);
    if n < capacity {
        return false;
    }
    n /= 3;
    let alloc_size = n.wrapping_mul(4);
    if alloc_size / 4 != n {
        return false;
    }
    let mut new_buf = Vec::new();
    if new_buf.try_reserve_exact(alloc_size).is_err() {
        return false;
    }
    new_buf.extend_from_slice(buf);
    // OPENSSL_realloc frees the old block through OPENSSL_free, which clears it.
    openssl_cleanse(buf);
    *buf = new_buf;
    true
}

pub fn append(buf: &mut Vec<u8>, input: &[u8]) -> bool {
    if input.is_empty() {
        return true;
    }
    let new_len = buf.len().wrapping_add(input.len());
    if new_len < input.len() {
        return false;
    }
    if !reserve(buf, new_len) {
        return false;
    }
    buf.extend_from_slice(input);
    true
}
