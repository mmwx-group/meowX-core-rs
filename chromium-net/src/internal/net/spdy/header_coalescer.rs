// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/header_coalescer.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::net::http::httputil;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2::hpack::HeadersHandler;

pub(super) fn contains_uppercase_ascii(str: &[u8]) -> bool {
    for &c in str {
        if c >= b'A' && c <= b'Z' {
            return true;
        }
    }
    false
}

pub struct HeaderCoalescer {
    pub(super) headers: HttpHeaderBlock,
    pub(super) header_list_size: usize,
    pub(super) error_seen: bool,
    pub(super) regular_header_seen: bool,
    pub(super) max_header_list_size: u32,
}

impl HeaderCoalescer {
    pub fn new(max_header_list_size: u32) -> HeaderCoalescer {
        HeaderCoalescer {
            headers: HttpHeaderBlock::new(),
            header_list_size: 0,
            error_seen: false,
            regular_header_seen: false,
            max_header_list_size,
        }
    }

    pub fn error_seen(&self) -> bool {
        self.error_seen
    }

    pub fn release_headers(&mut self) -> HttpHeaderBlock {
        std::mem::take(&mut self.headers)
    }

    pub(super) fn add_header(&mut self, key: &[u8], value: &[u8]) -> bool {
        if key.is_empty() {
            return false;
        }
        let mut key_name = key;
        if key[0] == b':' {
            if self.regular_header_seen {
                return false;
            }
            key_name = &key[1..];
        } else if !self.regular_header_seen {
            self.regular_header_seen = true;
        }
        if !httputil::is_valid_header_name(key_name) {
            return false;
        }
        if contains_uppercase_ascii(key_name) {
            return false;
        }
        self.header_list_size += key.len() + value.len() + 32;
        if self.header_list_size > self.max_header_list_size as usize {
            return false;
        }
        for &ch in value {
            if ch < b'\t' || (b'\t' < ch && ch < 0x20) || ch == 0x7f {
                return false;
            }
        }
        self.headers.append_value_or_add_header(key, value);
        true
    }
}

/// SpdyHeadersHandlerInterface.
impl HeadersHandler for HeaderCoalescer {
    fn on_header_block_start(&mut self) {}

    fn on_header(&mut self, key: &[u8], value: &[u8]) {
        if self.error_seen {
            return;
        }
        if !self.add_header(key, value) {
            self.error_seen = true;
        }
    }

    fn on_header_block_end(&mut self, _: u64, _: u64) {}
}
