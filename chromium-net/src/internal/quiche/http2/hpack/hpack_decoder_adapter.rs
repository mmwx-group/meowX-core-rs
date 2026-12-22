// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/hpack_decoder_adapter.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

pub(super) const MAX_DECODE_BUFFER_SIZE_BYTES: u64 = 32 * 1024;

/// SpdyHeadersHandlerInterface.
pub trait HeadersHandler {
    fn on_header_block_start(&mut self);
    fn on_header(&mut self, name: &[u8], value: &[u8]);
    fn on_header_block_end(&mut self, uncompressed_header_bytes: u64, compressed_header_bytes: u64);
}

/// A header block spans several inputs (CONTINUATION frames), so the adapter
/// shares ownership of the handler until the block ends. This is the only
/// place in this package that uses `Rc<RefCell>`.
pub type HeadersHandlerRef = Rc<RefCell<dyn HeadersHandler>>;

pub struct HpackDecoderAdapter {
    pub(super) listener_adapter: ListenerAdapter,
    pub(super) hpack_decoder: HpackDecoder,
    pub(super) max_decode_buffer_size_bytes: u64,
    pub(super) max_header_block_bytes: u64,
    pub(super) header_block_started: bool,
    pub(super) err: HpackDecodingError,
}

impl HpackDecoderAdapter {
    pub fn new() -> Self {
        HpackDecoderAdapter {
            listener_adapter: ListenerAdapter::new(),
            hpack_decoder: HpackDecoder::new(MAX_DECODE_BUFFER_SIZE_BYTES),
            max_decode_buffer_size_bytes: MAX_DECODE_BUFFER_SIZE_BYTES,
            max_header_block_bytes: 0,
            header_block_started: false,
            err: HpackDecodingError::Ok,
        }
    }

    pub fn apply_header_table_size_setting(&mut self, size: u32) {
        self.hpack_decoder.apply_header_table_size_setting(size);
    }

    pub fn get_current_header_table_size_setting(&self) -> u64 {
        self.hpack_decoder.get_current_header_table_size_setting()
    }

    pub fn get_dynamic_table_size(&self) -> u64 {
        self.hpack_decoder.get_dynamic_table_size()
    }

    pub fn error_code(&self) -> HpackDecodingError {
        self.err
    }

    pub fn current_header_block_uncompressed_bytes(&self) -> u64 {
        self.listener_adapter
            .current_header_block_uncompressed_bytes
    }

    /// `None` selects the no-op handler (Go and C++ require a handler here and
    /// install NoOpHeadersHandler themselves when a block ends).
    pub fn handle_control_frame_headers_start(&mut self, handler: Option<HeadersHandlerRef>) {
        self.listener_adapter.set_handler(handler);
    }

    pub fn handle_control_frame_headers_data(&mut self, headers_data: &[u8]) -> bool {
        let headers_data_length = headers_data.len() as u64;
        if !self.header_block_started {
            self.header_block_started = true;
            if !self
                .hpack_decoder
                .start_decoding_block(&mut self.listener_adapter)
            {
                self.header_block_started = false;
                self.err = self.hpack_decoder.error_code();
                return false;
            }
        }
        if headers_data_length > 0 {
            if headers_data_length > self.max_decode_buffer_size_bytes {
                self.err = HpackDecodingError::FragmentTooLong;
                return false;
            }
            self.listener_adapter
                .add_to_total_hpack_bytes(headers_data_length);
            if self.max_header_block_bytes != 0
                && self.listener_adapter.total_hpack_bytes > self.max_header_block_bytes
            {
                self.err = HpackDecodingError::CompressedHeaderSizeExceedsLimit;
                return false;
            }
            let mut db = DecodeBuffer::new(headers_data);
            let ok = self
                .hpack_decoder
                .decode_fragment(&mut db, &mut self.listener_adapter);
            if !ok {
                self.err = self.hpack_decoder.error_code();
            }
            return ok;
        }
        true
    }

    pub fn handle_control_frame_headers_complete(&mut self) -> bool {
        if !self
            .hpack_decoder
            .end_decoding_block(&mut self.listener_adapter)
        {
            self.err = self.hpack_decoder.error_code();
            return false;
        }
        self.header_block_started = false;
        true
    }

    pub fn set_max_decode_buffer_size_bytes(&mut self, size: u64) {
        self.max_decode_buffer_size_bytes = size;
        self.hpack_decoder.set_max_string_size_bytes(size);
    }

    pub fn set_max_header_block_bytes(&mut self, size: u64) {
        self.max_header_block_bytes = size;
    }
}

pub(super) struct ListenerAdapter {
    /// `None` is the NoOpHeadersHandler.
    pub(super) handler: Option<HeadersHandlerRef>,
    pub(super) total_hpack_bytes: u64,
    pub(super) current_header_block_uncompressed_bytes: u64,
}

impl ListenerAdapter {
    pub(super) fn new() -> Self {
        ListenerAdapter {
            handler: None,
            total_hpack_bytes: 0,
            current_header_block_uncompressed_bytes: 0,
        }
    }

    pub(super) fn set_handler(&mut self, handler: Option<HeadersHandlerRef>) {
        self.handler = handler;
    }

    pub(super) fn add_to_total_hpack_bytes(&mut self, delta: u64) {
        self.total_hpack_bytes += delta;
    }

    fn with_handler(&self, f: impl FnOnce(&mut dyn HeadersHandler)) {
        match &self.handler {
            Some(handler) => f(&mut *handler.borrow_mut()),
            None => f(&mut NoOpHeadersHandler),
        }
    }
}

impl HpackDecoderListener for ListenerAdapter {
    fn on_header_list_start(&mut self) {
        self.total_hpack_bytes = 0;
        self.current_header_block_uncompressed_bytes = 0;
        self.with_handler(|handler| handler.on_header_block_start());
    }

    fn on_header(&mut self, name: &[u8], value: &[u8]) {
        self.current_header_block_uncompressed_bytes += (name.len() + value.len()) as u64;
        self.with_handler(|handler| handler.on_header(name, value));
    }

    fn on_header_list_end(&mut self) {
        let (uncompressed, compressed) = (
            self.current_header_block_uncompressed_bytes,
            self.total_hpack_bytes,
        );
        self.with_handler(|handler| handler.on_header_block_end(uncompressed, compressed));
        self.handler = None;
    }

    fn on_header_error_detected(&mut self, _message: &str) {}
}
