// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Package qpack encodes and decodes QPACK header blocks and table instructions.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::{Rc, Weak};

use super::*;

pub trait EncoderStreamErrorDelegate {
    fn on_encoder_stream_error(&self, error_code: ErrorCode, error_message: &str);
}

pub struct QpackDecoder {
    encoder_stream_error_delegate: Weak<dyn EncoderStreamErrorDelegate>,
    encoder_stream_receiver: Rc<EncoderStreamReceiver>,
    decoder_stream_sender: DecoderStreamSender,
    pub(super) header_table: Rc<QpackDecoderHeaderTable>,
    blocked_streams: RefCell<HashSet<u64>>,
    maximum_blocked_streams: u64,
    known_received_count: Cell<u64>,
}

impl QpackDecoder {
    pub fn new(
        maximum_dynamic_table_capacity: u64,
        maximum_blocked_streams: u64,
        encoder_stream_error_delegate: Weak<dyn EncoderStreamErrorDelegate>,
    ) -> Rc<QpackDecoder> {
        let decoder = Rc::new_cyclic(|decoder: &Weak<QpackDecoder>| QpackDecoder {
            encoder_stream_error_delegate,
            encoder_stream_receiver: new_encoder_stream_receiver(decoder.clone()),
            decoder_stream_sender: new_decoder_stream_sender(),
            header_table: Rc::new(QpackDecoderHeaderTable::new()),
            blocked_streams: RefCell::default(),
            maximum_blocked_streams,
            known_received_count: Cell::new(0),
        });
        decoder.header_table.set_maximum_dynamic_table_capacity(maximum_dynamic_table_capacity);
        decoder
    }

    pub fn close(&self) {
        self.header_table.close();
    }

    pub fn on_stream_reset(&self, stream_id: u64) {
        if self.header_table.maximum_dynamic_table_capacity() > 0 {
            self.decoder_stream_sender.send_stream_cancellation(stream_id);
        }
    }

    pub fn create_progressive_decoder(
        self: &Rc<Self>,
        stream_id: u64,
        max_buffered_data: u64,
        handler: Weak<dyn HeadersHandler>,
    ) -> Rc<ProgressiveDecoder> {
        new_progressive_decoder(
            stream_id,
            max_buffered_data,
            self.clone(),
            self.clone(),
            self.header_table.clone(),
            handler,
        )
    }

    pub fn set_stream_sender_delegate(&self, delegate: Rc<dyn StreamSenderDelegate>) {
        self.decoder_stream_sender.set_qpack_stream_sender_delegate(delegate);
    }

    pub fn encoder_stream_receiver(&self) -> &Rc<EncoderStreamReceiver> {
        &self.encoder_stream_receiver
    }

    pub fn dynamic_table_entry_referenced(&self) -> bool {
        self.header_table.dynamic_table_entry_referenced()
    }

    pub fn flush_decoder_stream(&self) {
        self.decoder_stream_sender.flush();
    }
}

impl BlockedStreamLimitEnforcer for QpackDecoder {
    fn on_stream_blocked(&self, stream_id: u64) -> bool {
        let mut blocked_streams = self.blocked_streams.borrow_mut();
        blocked_streams.insert(stream_id);
        blocked_streams.len() as u64 <= self.maximum_blocked_streams
    }

    fn on_stream_unblocked(&self, stream_id: u64) {
        self.blocked_streams.borrow_mut().remove(&stream_id);
    }
}

impl DecodingCompletedVisitor for QpackDecoder {
    fn on_decoding_completed(&self, stream_id: u64, required_insert_count: u64) {
        if required_insert_count > 0 {
            self.decoder_stream_sender.send_header_acknowledgement(stream_id);
            if self.known_received_count.get() < required_insert_count {
                self.known_received_count.set(required_insert_count);
            }
        }
        let inserted_entry_count = self.header_table.inserted_entry_count();
        if self.known_received_count.get() < inserted_entry_count {
            self.decoder_stream_sender
                .send_insert_count_increment(inserted_entry_count - self.known_received_count.get());
            self.known_received_count.set(inserted_entry_count);
        }
    }
}

impl EncoderStreamDelegate for QpackDecoder {
    fn on_insert_with_name_reference(&self, is_static: bool, name_index: u64, value: &[u8]) {
        if is_static {
            let Some(entry) = self.header_table.lookup_entry(true, name_index) else {
                self.on_error_detected(ENCODER_STREAM_INVALID_STATIC_ENTRY, "Invalid static table entry.");
                return;
            };
            if !self.header_table.entry_fits_dynamic_table_capacity(entry.name(), value) {
                self.on_error_detected(
                    ENCODER_STREAM_ERROR_INSERTING_STATIC,
                    "Error inserting entry with name reference.",
                );
                return;
            }
            self.header_table.insert_entry(entry.name(), value);
            return;
        }
        let mut absolute_index = 0;
        if !encoder_stream_relative_index_to_absolute_index(
            name_index,
            self.header_table.inserted_entry_count(),
            &mut absolute_index,
        ) {
            self.on_error_detected(ENCODER_STREAM_INSERTION_INVALID_RELATIVE_INDEX, "Invalid relative index.");
            return;
        }
        let Some(entry) = self.header_table.lookup_entry(false, absolute_index) else {
            self.on_error_detected(ENCODER_STREAM_INSERTION_DYNAMIC_ENTRY_NOT_FOUND, "Dynamic table entry not found.");
            return;
        };
        if !self.header_table.entry_fits_dynamic_table_capacity(entry.name(), value) {
            self.on_error_detected(
                ENCODER_STREAM_ERROR_INSERTING_DYNAMIC,
                "Error inserting entry with name reference.",
            );
            return;
        }
        self.header_table.insert_entry(entry.name(), value);
    }

    fn on_insert_without_name_reference(&self, name: &[u8], value: &[u8]) {
        if !self.header_table.entry_fits_dynamic_table_capacity(name, value) {
            self.on_error_detected(ENCODER_STREAM_ERROR_INSERTING_LITERAL, "Error inserting literal entry.");
            return;
        }
        self.header_table.insert_entry(name, value);
    }

    fn on_duplicate(&self, index: u64) {
        let mut absolute_index = 0;
        if !encoder_stream_relative_index_to_absolute_index(
            index,
            self.header_table.inserted_entry_count(),
            &mut absolute_index,
        ) {
            self.on_error_detected(ENCODER_STREAM_DUPLICATE_INVALID_RELATIVE_INDEX, "Invalid relative index.");
            return;
        }
        let Some(entry) = self.header_table.lookup_entry(false, absolute_index) else {
            self.on_error_detected(ENCODER_STREAM_DUPLICATE_DYNAMIC_ENTRY_NOT_FOUND, "Dynamic table entry not found.");
            return;
        };
        if !self.header_table.entry_fits_dynamic_table_capacity(entry.name(), entry.value()) {
            self.on_error_detected(INTERNAL_ERROR, "Error inserting duplicate entry.");
            return;
        }
        self.header_table.insert_entry(entry.name(), entry.value());
    }

    fn on_set_dynamic_table_capacity(&self, capacity: u64) {
        if !self.header_table.set_dynamic_table_capacity(capacity) {
            self.on_error_detected(ENCODER_STREAM_SET_DYNAMIC_TABLE_CAPACITY, "Error updating dynamic table capacity.");
        }
    }

    fn on_error_detected(&self, error_code: ErrorCode, error_message: &str) {
        if let Some(delegate) = self.encoder_stream_error_delegate.upgrade() {
            delegate.on_encoder_stream_error(error_code, error_message);
        }
    }
}
