// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_string_decoder_listener.h in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

/// HpackStringDecoder is instantiated with the name and value listeners
/// from hpack_entry_decoder.cc. Both return true from on_string_start.
pub trait HpackStringDecoderListener {
    fn on_string_start(&mut self, huffman_encoded: bool, length: u64) -> bool;
    fn on_string_data(&mut self, data: &[u8]);
    fn on_string_end(&mut self);
}
