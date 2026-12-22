// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_entry_decoder_listener.h in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

pub trait HpackEntryDecoderListener {
    fn on_indexed_header(&mut self, index: u64);
    fn on_start_literal_header(&mut self, entry_type: HpackEntryType, maybe_name_index: u64);
    fn on_name_start(&mut self, huffman_encoded: bool, length: u64);
    fn on_name_data(&mut self, data: &[u8]);
    fn on_name_end(&mut self);
    fn on_value_start(&mut self, huffman_encoded: bool, length: u64);
    fn on_value_data(&mut self, data: &[u8]);
    fn on_value_end(&mut self);
    fn on_dynamic_table_size_update(&mut self, size: u64);
}
