// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/quic_header_list.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::quiche::common::{Header, Headers};

/// QuicHeaderList is kept here with its QPACK producer to avoid a package
/// cycle with quiche/quic/core/http, which consumes the completed list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuicHeaderList {
    pub headers: Headers,
    pub uncompressed_header_bytes: u64,
    pub compressed_header_bytes: u64,
}

impl QuicHeaderList {
    pub fn on_header(&mut self, name: &[u8], value: &[u8]) {
        self.headers.push(Header::new(name, value));
    }

    pub fn on_header_block_end(&mut self, uncompressed_header_bytes: u64, compressed_header_bytes: u64) {
        self.uncompressed_header_bytes = uncompressed_header_bytes;
        self.compressed_header_bytes = compressed_header_bytes;
    }

    pub fn clear(&mut self) {
        self.headers = Headers::new();
        self.uncompressed_header_bytes = 0;
        self.compressed_header_bytes = 0;
    }
}
