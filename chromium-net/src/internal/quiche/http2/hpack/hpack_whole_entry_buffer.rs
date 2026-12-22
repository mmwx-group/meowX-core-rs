// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_whole_entry_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// HpackWholeEntryBuffer isolates a listener from the fact that an entry may
/// be split across multiple input buffers, providing one callback per entry.
/// HpackWholeEntryBuffer requires that the HpackEntryDecoderListener be made in
/// the correct order.
///
/// C++ and Go store the HpackWholeEntryListener here. In Rust the caller
/// passes it to each method that may notify it, and
/// HpackWholeEntryBufferListener binds the two for the entry decoder.
#[derive(Debug)]
pub struct HpackWholeEntryBuffer {
    pub(super) name: HpackDecoderStringBuffer,
    pub(super) value: HpackDecoderStringBuffer,

    /// max_string_size_bytes specifies the maximum allowed size of an on-the-wire
    /// string. Larger strings will be reported as errors to the listener; the
    /// endpoint should treat these as COMPRESSION errors, which are CONNECTION
    /// level errors.
    pub(super) max_string_size_bytes: u64,

    /// The name index (or zero) of the current header entry with a literal value.
    pub(super) maybe_name_index: u64,

    /// The type of the current header entry (with literals) that is being decoded.
    pub(super) entry_type: HpackEntryType,

    /// Was an error detected? After an error has been detected and reported,
    /// no further callbacks will be made to the listener: report_error replaces
    /// the stored listener with the no-op one in C++ and Go, and the methods
    /// below pick HpackWholeEntryNoOpListener while this is set.
    pub(super) error_detected: bool,
}

impl HpackWholeEntryBuffer {
    /// max_string_size_bytes specifies the maximum size of an on-the-wire string
    /// (name or value, plain or Huffman encoded) that will be accepted.
    pub(super) fn new(max_string_size_bytes: u64) -> HpackWholeEntryBuffer {
        HpackWholeEntryBuffer {
            name: HpackDecoderStringBuffer::default(),
            value: HpackDecoderStringBuffer::default(),
            max_string_size_bytes,
            maybe_name_index: 0,
            entry_type: HpackEntryType::default(),
            error_detected: false,
        }
    }

    /// Set how much encoded data this decoder is willing to buffer.
    pub(super) fn set_max_string_size_bytes(&mut self, max_string_size_bytes: u64) {
        self.max_string_size_bytes = max_string_size_bytes;
    }

    /// Ensure that decoded strings held by the HpackDecoderStringBuffer
    /// instances name and value are buffered, which allows any underlying
    /// transport buffer to be freed or reused without overwriting the decoded
    /// strings. This is needed only when an HPACK entry is split across transport
    /// buffers. See HpackDecoder::decode_fragment.
    pub fn buffer_strings_if_unbuffered(&mut self) {
        self.name.buffer_string_if_unbuffered();
        self.value.buffer_string_if_unbuffered();
    }

    pub fn on_indexed_header(&mut self, index: u64, listener: &mut dyn HpackWholeEntryListener) {
        if self.error_detected {
            HpackWholeEntryNoOpListener.on_indexed_header(index);
        } else {
            listener.on_indexed_header(index);
        }
    }

    pub fn on_start_literal_header(&mut self, entry_type: HpackEntryType, maybe_name_index: u64) {
        self.entry_type = entry_type;
        self.maybe_name_index = maybe_name_index;
    }

    pub fn on_name_start(
        &mut self,
        huffman_encoded: bool,
        length: u64,
        listener: &mut dyn HpackWholeEntryListener,
    ) {
        if !self.error_detected {
            if length > self.max_string_size_bytes {
                self.report_error(HpackDecodingError::NameTooLong, listener);
                return;
            }
            self.name.on_start(huffman_encoded, length);
        }
    }

    pub fn on_name_data(&mut self, data: &[u8], listener: &mut dyn HpackWholeEntryListener) {
        if !self.error_detected && !self.name.on_data(data) {
            self.report_error(HpackDecodingError::NameHuffmanError, listener);
        }
    }

    pub fn on_name_end(&mut self, listener: &mut dyn HpackWholeEntryListener) {
        if !self.error_detected && !self.name.on_end() {
            self.report_error(HpackDecodingError::NameHuffmanError, listener);
        }
    }

    pub fn on_value_start(
        &mut self,
        huffman_encoded: bool,
        length: u64,
        listener: &mut dyn HpackWholeEntryListener,
    ) {
        if !self.error_detected {
            if length > self.max_string_size_bytes {
                self.report_error(HpackDecodingError::ValueTooLong, listener);
                return;
            }
            self.value.on_start(huffman_encoded, length);
        }
    }

    pub fn on_value_data(&mut self, data: &[u8], listener: &mut dyn HpackWholeEntryListener) {
        if !self.error_detected && !self.value.on_data(data) {
            self.report_error(HpackDecodingError::ValueHuffmanError, listener);
        }
    }

    pub fn on_value_end(&mut self, listener: &mut dyn HpackWholeEntryListener) {
        if self.error_detected {
            return;
        }
        if !self.value.on_end() {
            self.report_error(HpackDecodingError::ValueHuffmanError, listener);
            return;
        }
        if self.maybe_name_index == 0 {
            listener.on_literal_name_and_value(self.entry_type, &mut self.name, &mut self.value);
            self.name.reset();
        } else {
            listener.on_name_index_and_literal_value(
                self.entry_type,
                self.maybe_name_index,
                &mut self.value,
            );
        }
        self.value.reset();
    }

    pub fn on_dynamic_table_size_update(
        &mut self,
        size: u64,
        listener: &mut dyn HpackWholeEntryListener,
    ) {
        if self.error_detected {
            HpackWholeEntryNoOpListener.on_dynamic_table_size_update(size);
        } else {
            listener.on_dynamic_table_size_update(size);
        }
    }

    fn report_error(
        &mut self,
        err: HpackDecodingError,
        listener: &mut dyn HpackWholeEntryListener,
    ) {
        if !self.error_detected {
            self.error_detected = true;
            listener.on_hpack_decode_error(err);
        }
    }
}

/// Binds an HpackWholeEntryBuffer to the listener it reports to for the
/// duration of one decode call, so that the pair can be handed to the entry
/// decoder as its HpackEntryDecoderListener (in C++ and Go the buffer itself
/// is that listener, because it stores its own).
pub(super) struct HpackWholeEntryBufferListener<'a> {
    pub(super) buffer: &'a mut HpackWholeEntryBuffer,
    pub(super) listener: &'a mut dyn HpackWholeEntryListener,
}

impl HpackEntryDecoderListener for HpackWholeEntryBufferListener<'_> {
    fn on_indexed_header(&mut self, index: u64) {
        self.buffer.on_indexed_header(index, self.listener);
    }

    fn on_start_literal_header(&mut self, entry_type: HpackEntryType, maybe_name_index: u64) {
        self.buffer
            .on_start_literal_header(entry_type, maybe_name_index);
    }

    fn on_name_start(&mut self, huffman_encoded: bool, length: u64) {
        self.buffer
            .on_name_start(huffman_encoded, length, self.listener);
    }

    fn on_name_data(&mut self, data: &[u8]) {
        self.buffer.on_name_data(data, self.listener);
    }

    fn on_name_end(&mut self) {
        self.buffer.on_name_end(self.listener);
    }

    fn on_value_start(&mut self, huffman_encoded: bool, length: u64) {
        self.buffer
            .on_value_start(huffman_encoded, length, self.listener);
    }

    fn on_value_data(&mut self, data: &[u8]) {
        self.buffer.on_value_data(data, self.listener);
    }

    fn on_value_end(&mut self) {
        self.buffer.on_value_end(self.listener);
    }

    fn on_dynamic_table_size_update(&mut self, size: u64) {
        self.buffer
            .on_dynamic_table_size_update(size, self.listener);
    }
}
