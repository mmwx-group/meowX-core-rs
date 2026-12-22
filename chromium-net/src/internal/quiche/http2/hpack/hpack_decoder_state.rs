// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_decoder_state.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::http2::decoder::DEFAULT_HEADER_TABLE_SIZE;

pub(super) fn extract_string(string_buffer: &mut HpackDecoderStringBuffer) -> Vec<u8> {
    if string_buffer.is_buffered() {
        string_buffer.release_string()
    } else {
        let result = std::mem::take(&mut string_buffer.value);
        string_buffer.reset();
        result
    }
}

/// HpackDecoderState maintains the HPACK decompressor state; i.e. updates the
/// HPACK dynamic table according to RFC 7541 as the entries in an HPACK block
/// are decoded, and reads from the static and dynamic tables in order to
/// build complete header entries. Calls an HpackDecoderListener with the
/// completely decoded headers (i.e. after resolving table indices into names
/// or values), thus translating the decoded HPACK entries into HTTP/2 headers.
///
/// C++ and Go store the HpackDecoderListener here. In Rust the caller passes
/// it to each method that may notify it, and HpackDecoderStateListener binds
/// the two for the whole entry buffer.
#[derive(Debug)]
pub struct HpackDecoderState {
    pub(super) decoder_tables: HpackDecoderTables,

    /// The most recent HEADER_TABLE_SIZE setting acknowledged by the peer.
    pub(super) final_header_table_size: u32,

    /// The lowest HEADER_TABLE_SIZE setting acknowledged by the peer; valid until
    /// the next HPACK block is decoded.
    pub(super) lowest_header_table_size: u32,

    /// Must the next (first) HPACK entry be a dynamic table size update?
    pub(super) require_dynamic_table_size_update: bool,

    /// May the next (first or second) HPACK entry be a dynamic table size update?
    pub(super) allow_dynamic_table_size_update: bool,

    /// Have we already seen a dynamic table size update in this HPACK block?
    pub(super) saw_dynamic_table_size_update: bool,

    /// Has an error already been detected and reported to the listener?
    pub(super) err: HpackDecodingError,
}

impl HpackDecoderState {
    pub(super) fn new() -> HpackDecoderState {
        HpackDecoderState {
            decoder_tables: HpackDecoderTables::new(),
            final_header_table_size: DEFAULT_HEADER_TABLE_SIZE,
            lowest_header_table_size: DEFAULT_HEADER_TABLE_SIZE,
            require_dynamic_table_size_update: false,
            allow_dynamic_table_size_update: true,
            saw_dynamic_table_size_update: false,
            err: HpackDecodingError::Ok,
        }
    }

    /// Returns the most recently applied value of SETTINGS_HEADER_TABLE_SIZE.
    pub(super) fn get_current_header_table_size_setting(&self) -> u64 {
        self.final_header_table_size as u64
    }

    pub(super) fn get_dynamic_table_size(&self) -> u64 {
        self.decoder_tables.current_header_table_size()
    }

    /// apply_header_table_size_setting notifies this object that this endpoint
    /// has received a SETTINGS ACK frame acknowledging an earlier SETTINGS frame
    /// from this endpoint specifying a new value for SETTINGS_HEADER_TABLE_SIZE
    /// (the maximum size of the dynamic table that this endpoint will use to
    /// decode HPACK blocks).
    pub fn apply_header_table_size_setting(&mut self, header_table_size: u32) {
        if header_table_size < self.lowest_header_table_size {
            self.lowest_header_table_size = header_table_size;
        }
        self.final_header_table_size = header_table_size;
    }

    /// on_header_block_start notifies this object that we're starting to decode
    /// the HPACK payload of a HEADERS or PUSH_PROMISE frame.
    pub fn on_header_block_start(&mut self, listener: &mut dyn HpackDecoderListener) {
        // This instance can't be reused after an error has been detected, as we
        // must assume that the encoder and decoder compression states are no
        // longer synchronized.
        self.allow_dynamic_table_size_update = true;
        self.saw_dynamic_table_size_update = false;
        // If the peer has acknowledged a HEADER_TABLE_SIZE smaller than that which
        // its HPACK encoder has been using, then the next HPACK block it sends MUST
        // start with a Dynamic Table Size Update entry that is at least as low as
        // lowest_header_table_size. That may be followed by another as great
        // as final_header_table_size, if those are different.
        self.require_dynamic_table_size_update = (self.lowest_header_table_size as u64)
            < self.decoder_tables.current_header_table_size()
            || (self.final_header_table_size as u64)
                < self.decoder_tables.header_table_size_limit();
        listener.on_header_list_start();
    }

    pub fn on_indexed_header(&mut self, index: u64, listener: &mut dyn HpackDecoderListener) {
        if self.err != HpackDecodingError::Ok {
            return;
        }
        if self.require_dynamic_table_size_update {
            self.report_error(HpackDecodingError::MissingDynamicTableSizeUpdate, listener);
            return;
        }
        self.allow_dynamic_table_size_update = false;
        let entry = self.decoder_tables.lookup(index);
        if let Some(entry) = entry {
            listener.on_header(entry.name(), entry.value());
        } else {
            self.report_error(HpackDecodingError::InvalidIndex, listener);
        }
    }

    pub fn on_name_index_and_literal_value(
        &mut self,
        entry_type: HpackEntryType,
        name_index: u64,
        value_buffer: &mut HpackDecoderStringBuffer,
        listener: &mut dyn HpackDecoderListener,
    ) {
        if self.err != HpackDecodingError::Ok {
            return;
        }
        if self.require_dynamic_table_size_update {
            self.report_error(HpackDecodingError::MissingDynamicTableSizeUpdate, listener);
            return;
        }
        self.allow_dynamic_table_size_update = false;
        let entry = self.decoder_tables.lookup(name_index);
        if let Some(entry) = entry {
            let value = extract_string(value_buffer);
            listener.on_header(entry.name(), &value);
            if entry_type == HpackEntryType::IndexedLiteralHeader {
                let name = entry.name().to_vec();
                self.decoder_tables.insert(name, value);
            }
        } else {
            self.report_error(HpackDecodingError::InvalidNameIndex, listener);
        }
    }

    pub fn on_literal_name_and_value(
        &mut self,
        entry_type: HpackEntryType,
        name_buffer: &mut HpackDecoderStringBuffer,
        value_buffer: &mut HpackDecoderStringBuffer,
        listener: &mut dyn HpackDecoderListener,
    ) {
        if self.err != HpackDecodingError::Ok {
            return;
        }
        if self.require_dynamic_table_size_update {
            self.report_error(HpackDecodingError::MissingDynamicTableSizeUpdate, listener);
            return;
        }
        self.allow_dynamic_table_size_update = false;
        let (name, value) = (extract_string(name_buffer), extract_string(value_buffer));
        listener.on_header(&name, &value);
        if entry_type == HpackEntryType::IndexedLiteralHeader {
            self.decoder_tables.insert(name, value);
        }
    }

    pub fn on_dynamic_table_size_update(
        &mut self,
        size_limit: u64,
        listener: &mut dyn HpackDecoderListener,
    ) {
        if self.err != HpackDecodingError::Ok {
            return;
        }
        if !self.allow_dynamic_table_size_update {
            // At most two dynamic table size updates allowed at the start, and not
            // after a header.
            self.report_error(
                HpackDecodingError::DynamicTableSizeUpdateNotAllowed,
                listener,
            );
            return;
        }
        if self.require_dynamic_table_size_update {
            // The new size must not be greater than the low water mark.
            if size_limit > self.lowest_header_table_size as u64 {
                self.report_error(
                    HpackDecodingError::InitialDynamicTableSizeUpdateIsAboveLowWaterMark,
                    listener,
                );
                return;
            }
            self.require_dynamic_table_size_update = false;
        } else if size_limit > self.final_header_table_size as u64 {
            // The new size must not be greater than the final max header table size
            // that the peer acknowledged.
            self.report_error(
                HpackDecodingError::DynamicTableSizeUpdateIsAboveAcknowledgedSetting,
                listener,
            );
            return;
        }
        self.decoder_tables.dynamic_table_size_update(size_limit);
        if self.saw_dynamic_table_size_update {
            self.allow_dynamic_table_size_update = false;
        } else {
            self.saw_dynamic_table_size_update = true;
        }
        // We no longer need to keep an eye out for a lower header table size.
        self.lowest_header_table_size = self.final_header_table_size;
    }

    pub fn on_hpack_decode_error(
        &mut self,
        err: HpackDecodingError,
        listener: &mut dyn HpackDecoderListener,
    ) {
        if self.err == HpackDecodingError::Ok {
            self.report_error(err, listener);
        }
    }

    /// on_header_block_end notifies this object that an entire HPACK block has
    /// been decoded, which might have extended into CONTINUATION blocks.
    pub fn on_header_block_end(&mut self, listener: &mut dyn HpackDecoderListener) {
        if self.err != HpackDecodingError::Ok {
            return;
        }
        if self.require_dynamic_table_size_update {
            // Apparently the HPACK block was empty, but we needed it to contain at
            // least 1 dynamic table size update.
            self.report_error(HpackDecodingError::MissingDynamicTableSizeUpdate, listener);
        } else {
            listener.on_header_list_end();
        }
    }

    /// Reports an error to the listener IF this is the first error detected.
    fn report_error(&mut self, err: HpackDecodingError, listener: &mut dyn HpackDecoderListener) {
        if self.err == HpackDecodingError::Ok {
            listener.on_header_error_detected(err.error());
            self.err = err;
        }
    }
}

/// Binds an HpackDecoderState to the listener it reports to for the duration
/// of one decode call, so that the pair can be handed to the whole entry
/// buffer as its HpackWholeEntryListener (in C++ and Go the state itself is
/// that listener, because it stores its own).
pub(super) struct HpackDecoderStateListener<'a> {
    pub(super) state: &'a mut HpackDecoderState,
    pub(super) listener: &'a mut dyn HpackDecoderListener,
}

impl HpackWholeEntryListener for HpackDecoderStateListener<'_> {
    fn on_indexed_header(&mut self, index: u64) {
        self.state.on_indexed_header(index, self.listener);
    }

    fn on_name_index_and_literal_value(
        &mut self,
        entry_type: HpackEntryType,
        name_index: u64,
        value_buffer: &mut HpackDecoderStringBuffer,
    ) {
        self.state.on_name_index_and_literal_value(
            entry_type,
            name_index,
            value_buffer,
            self.listener,
        );
    }

    fn on_literal_name_and_value(
        &mut self,
        entry_type: HpackEntryType,
        name_buffer: &mut HpackDecoderStringBuffer,
        value_buffer: &mut HpackDecoderStringBuffer,
    ) {
        self.state
            .on_literal_name_and_value(entry_type, name_buffer, value_buffer, self.listener);
    }

    fn on_dynamic_table_size_update(&mut self, size: u64) {
        self.state.on_dynamic_table_size_update(size, self.listener);
    }

    fn on_hpack_decode_error(&mut self, err: HpackDecodingError) {
        self.state.on_hpack_decode_error(err, self.listener);
    }
}
