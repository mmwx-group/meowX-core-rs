// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_whole_entry_listener.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

pub trait HpackWholeEntryListener {
    fn on_indexed_header(&mut self, index: u64);
    fn on_name_index_and_literal_value(
        &mut self,
        entry_type: HpackEntryType,
        name_index: u64,
        value_buffer: &mut HpackDecoderStringBuffer,
    );
    fn on_literal_name_and_value(
        &mut self,
        entry_type: HpackEntryType,
        name_buffer: &mut HpackDecoderStringBuffer,
        value_buffer: &mut HpackDecoderStringBuffer,
    );
    fn on_dynamic_table_size_update(&mut self, size: u64);
    fn on_hpack_decode_error(&mut self, err: HpackDecodingError);
}

/// report_error replaces the listener for the rest of the current fragment.
pub(super) struct HpackWholeEntryNoOpListener;

impl HpackWholeEntryListener for HpackWholeEntryNoOpListener {
    fn on_indexed_header(&mut self, _index: u64) {}

    fn on_name_index_and_literal_value(
        &mut self,
        _entry_type: HpackEntryType,
        _name_index: u64,
        _value_buffer: &mut HpackDecoderStringBuffer,
    ) {
    }

    fn on_literal_name_and_value(
        &mut self,
        _entry_type: HpackEntryType,
        _name_buffer: &mut HpackDecoderStringBuffer,
        _value_buffer: &mut HpackDecoderStringBuffer,
    ) {
    }

    fn on_dynamic_table_size_update(&mut self, _size: u64) {}
    fn on_hpack_decode_error(&mut self, _err: HpackDecodingError) {}
}
