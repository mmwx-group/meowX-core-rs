// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_decoder_listener.h in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

pub trait HpackDecoderListener {
    /// on_header_list_start is called at the start of decoding an HPACK block.
    fn on_header_list_start(&mut self);

    /// Called for each header name-value pair that is decoded, in the order
    /// they appear in the HPACK block.
    fn on_header(&mut self, name: &[u8], value: &[u8]);

    /// on_header_list_end is called after successfully decoding an HPACK block.
    fn on_header_list_end(&mut self);

    /// on_header_error_detected is called if an error is detected while decoding.
    fn on_header_error_detected(&mut self, message: &str);
}
