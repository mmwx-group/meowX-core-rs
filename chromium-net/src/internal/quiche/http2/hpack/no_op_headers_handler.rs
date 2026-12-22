// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/no_op_headers_handler.h in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// HpackDecoderAdapter constructs the handler without a HeaderByteListener.
pub(super) struct NoOpHeadersHandler;

impl HeadersHandler for NoOpHeadersHandler {
    fn on_header_block_start(&mut self) {}
    fn on_header(&mut self, _name: &[u8], _value: &[u8]) {}
    fn on_header_block_end(
        &mut self,
        _uncompressed_header_bytes: u64,
        _compressed_header_bytes: u64,
    ) {
    }
}
