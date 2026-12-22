// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_decoded_headers_accumulator.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;

/// quic_header_size_limit_includes_overhead in quiche/common/quiche_protocol_flags_list.h.
const QUIC_HEADER_SIZE_LIMIT_INCLUDES_OVERHEAD: bool = true;

pub trait DecodedHeadersVisitor {
    fn on_headers_decoded(&self, headers: QuicHeaderList, header_list_size_limit_exceeded: bool);
    fn on_header_decoding_error(&self, error_code: ErrorCode, error_message: &str);
}

/// The visitor owns the accumulator and may drop it from its callbacks, so a
/// caller keeps its own `Rc` for the duration of `decode` or `end_header_block`.
pub struct DecodedHeadersAccumulator {
    decoder: Rc<ProgressiveDecoder>,
    visitor: Weak<dyn DecodedHeadersVisitor>,
    max_header_list_size: u64,
    uncompressed_header_bytes_including_overhead: Cell<u64>,
    quic_header_list: RefCell<QuicHeaderList>,
    uncompressed_header_bytes_without_overhead: Cell<u64>,
    compressed_header_bytes: Cell<u64>,
    header_list_size_limit_exceeded: Cell<bool>,
    headers_decoded: Cell<bool>,
    error_detected: Cell<bool>,
}

impl DecodedHeadersAccumulator {
    pub fn new(
        id: u64,
        qpack_decoder: &Rc<QpackDecoder>,
        visitor: Weak<dyn DecodedHeadersVisitor>,
        max_header_list_size: u64,
    ) -> Rc<DecodedHeadersAccumulator> {
        Rc::new_cyclic(|accumulator: &Weak<DecodedHeadersAccumulator>| DecodedHeadersAccumulator {
            decoder: qpack_decoder.create_progressive_decoder(id, max_header_list_size, accumulator.clone()),
            visitor,
            max_header_list_size,
            uncompressed_header_bytes_including_overhead: Cell::new(0),
            quic_header_list: RefCell::default(),
            uncompressed_header_bytes_without_overhead: Cell::new(0),
            compressed_header_bytes: Cell::new(0),
            header_list_size_limit_exceeded: Cell::new(false),
            headers_decoded: Cell::new(false),
            error_detected: Cell::new(false),
        })
    }

    pub fn close(&self) {
        self.decoder.close();
    }

    pub fn decode(&self, data: &[u8]) {
        self.compressed_header_bytes.set(self.compressed_header_bytes.get() + data.len() as u64);
        self.decoder.decode(data);
    }

    pub fn end_header_block(&self) {
        self.decoder.end_header_block();
    }
}

impl HeadersHandler for DecodedHeadersAccumulator {
    fn on_header_decoded(&self, name: &[u8], value: &[u8]) {
        let size = name.len() as u64 + value.len() as u64;
        self.uncompressed_header_bytes_without_overhead
            .set(self.uncompressed_header_bytes_without_overhead.get() + size);
        if self.header_list_size_limit_exceeded.get() {
            return;
        }
        self.uncompressed_header_bytes_including_overhead
            .set(self.uncompressed_header_bytes_including_overhead.get() + size + QPACK_ENTRY_SIZE_OVERHEAD);
        let uncompressed_header_bytes = if QUIC_HEADER_SIZE_LIMIT_INCLUDES_OVERHEAD {
            self.uncompressed_header_bytes_including_overhead.get()
        } else {
            self.uncompressed_header_bytes_without_overhead.get()
        };
        if uncompressed_header_bytes > self.max_header_list_size {
            self.header_list_size_limit_exceeded.set(true);
        }
        self.quic_header_list.borrow_mut().on_header(name, value);
    }

    fn on_decoding_completed(&self) {
        self.headers_decoded.set(true);
        let mut headers = self.quic_header_list.take();
        headers.on_header_block_end(
            self.uncompressed_header_bytes_without_overhead.get(),
            self.compressed_header_bytes.get(),
        );
        if let Some(visitor) = self.visitor.upgrade() {
            visitor.on_headers_decoded(headers, self.header_list_size_limit_exceeded.get());
        }
    }

    fn on_decoding_error_detected(&self, error_code: ErrorCode, error_message: &str) {
        self.error_detected.set(true);
        if let Some(visitor) = self.visitor.upgrade() {
            visitor.on_header_decoding_error(error_code, error_message);
        }
    }
}
