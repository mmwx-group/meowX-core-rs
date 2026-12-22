// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_progressive_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;

const VALUE_FROM_STATIC_TABLE: bool = true;

pub trait HeadersHandler {
    fn on_header_decoded(&self, name: &[u8], value: &[u8]);
    fn on_decoding_completed(&self);
    fn on_decoding_error_detected(&self, error_code: ErrorCode, error_message: &str);
}

pub trait BlockedStreamLimitEnforcer {
    fn on_stream_blocked(&self, stream_id: u64) -> bool;
    fn on_stream_unblocked(&self, stream_id: u64);
}

pub trait DecodingCompletedVisitor {
    fn on_decoding_completed(&self, stream_id: u64, required_insert_count: u64);
}

pub struct ProgressiveDecoder {
    /// The observer registered with the header table while blocked.
    this: Weak<ProgressiveDecoder>,
    stream_id: u64,
    max_buffered_data: u64,
    prefix_decoder: InstructionDecoder,
    instruction_decoder: InstructionDecoder,
    enforcer: Rc<dyn BlockedStreamLimitEnforcer>,
    visitor: Rc<dyn DecodingCompletedVisitor>,
    header_table: Rc<QpackDecoderHeaderTable>,
    /// The handler owns this decoder.
    handler: Weak<dyn HeadersHandler>,
    required_insert_count: Cell<u64>,
    base: Cell<u64>,
    required_insert_count_so_far: Cell<u64>,
    prefix_decoded: Cell<bool>,
    blocked: Cell<bool>,
    buffer: RefCell<Vec<u8>>,
    decoding: Cell<bool>,
    error_detected: Cell<bool>,
    cancelled: Cell<bool>,
}

pub(super) fn new_progressive_decoder(
    stream_id: u64,
    max_buffered_data: u64,
    enforcer: Rc<dyn BlockedStreamLimitEnforcer>,
    visitor: Rc<dyn DecodingCompletedVisitor>,
    header_table: Rc<QpackDecoderHeaderTable>,
    handler: Weak<dyn HeadersHandler>,
) -> Rc<ProgressiveDecoder> {
    Rc::new_cyclic(|this| ProgressiveDecoder {
        this: this.clone(),
        stream_id,
        max_buffered_data,
        prefix_decoder: InstructionDecoder::new(PREFIX_LANGUAGE),
        instruction_decoder: InstructionDecoder::new(REQUEST_STREAM_LANGUAGE),
        enforcer,
        visitor,
        header_table,
        handler,
        required_insert_count: Cell::new(0),
        base: Cell::new(0),
        required_insert_count_so_far: Cell::new(0),
        prefix_decoded: Cell::new(false),
        blocked: Cell::new(false),
        buffer: RefCell::default(),
        decoding: Cell::new(true),
        error_detected: Cell::new(false),
        cancelled: Cell::new(false),
    })
}

impl ProgressiveDecoder {
    pub fn close(&self) {
        if self.blocked.get() && !self.cancelled.get() {
            self.header_table
                .unregister_observer(self.required_insert_count.get(), (self as *const ProgressiveDecoder).cast());
        }
        self.cancelled.set(true);
        self.buffer.take();
    }

    pub fn decode(&self, mut data: &[u8]) {
        if data.is_empty() || self.error_detected.get() {
            return;
        }
        while !self.prefix_decoded.get() {
            if !self.prefix_decoder.decode(&data[..1], self) {
                return;
            }
            data = &data[1..];
            if data.is_empty() {
                return;
            }
        }
        if self.blocked.get() {
            let buffered = self.buffer.borrow().len() as u64;
            if self.max_buffered_data > 0 && buffered + data.len() as u64 > self.max_buffered_data {
                self.on_error(DECOMPRESSION_FAILED, "Too much buffered data.");
                return;
            }
            self.buffer.borrow_mut().extend_from_slice(data);
        } else {
            self.instruction_decoder.decode(data, self);
        }
    }

    pub fn end_header_block(&self) {
        self.decoding.set(false);
        if !self.blocked.get() {
            self.finish_decoding();
        }
    }

    /// The checks shared by the instructions that refer to the dynamic table,
    /// once the reference has been turned into an absolute index.
    fn lookup_dynamic_entry(&self, absolute_index: u64) -> Option<QpackEntry> {
        if absolute_index >= self.required_insert_count.get() {
            self.on_error(DECOMPRESSION_FAILED, "Absolute Index must be smaller than Required Insert Count.");
            return None;
        }
        if self.required_insert_count_so_far.get() < absolute_index + 1 {
            self.required_insert_count_so_far.set(absolute_index + 1);
        }
        let entry = self.header_table.lookup_entry(false, absolute_index);
        if entry.is_none() {
            self.on_error(DECOMPRESSION_FAILED, "Dynamic table entry already evicted.");
            return None;
        }
        self.header_table.set_dynamic_table_entry_referenced();
        entry
    }

    fn lookup_relative_entry(&self) -> Option<QpackEntry> {
        let mut absolute_index = 0;
        if !request_stream_relative_index_to_absolute_index(
            self.instruction_decoder.varint.get(),
            self.base.get(),
            &mut absolute_index,
        ) {
            self.on_error(DECOMPRESSION_FAILED, "Invalid relative index.");
            return None;
        }
        self.lookup_dynamic_entry(absolute_index)
    }

    fn lookup_post_base_entry(&self) -> Option<QpackEntry> {
        let mut absolute_index = 0;
        if !post_base_index_to_absolute_index(
            self.instruction_decoder.varint.get(),
            self.base.get(),
            &mut absolute_index,
        ) {
            self.on_error(DECOMPRESSION_FAILED, "Invalid post-base index.");
            return None;
        }
        self.lookup_dynamic_entry(absolute_index)
    }

    fn lookup_static_entry(&self) -> Option<QpackEntry> {
        let entry = self.header_table.lookup_entry(true, self.instruction_decoder.varint.get());
        if entry.is_none() {
            self.on_error(DECOMPRESSION_FAILED, "Static table entry not found.");
        }
        entry
    }

    fn decoded_value(&self) -> Vec<u8> {
        self.instruction_decoder.value.borrow().clone()
    }

    fn do_indexed_header_field_instruction(&self) -> bool {
        if !self.instruction_decoder.s_bit.get() {
            let Some(entry) = self.lookup_relative_entry() else {
                return false;
            };
            return self.on_header_decoded(!VALUE_FROM_STATIC_TABLE, entry.name(), entry.value());
        }
        let Some(entry) = self.lookup_static_entry() else {
            return false;
        };
        self.on_header_decoded(VALUE_FROM_STATIC_TABLE, entry.name(), entry.value())
    }

    fn do_indexed_header_field_post_base_instruction(&self) -> bool {
        let Some(entry) = self.lookup_post_base_entry() else {
            return false;
        };
        self.on_header_decoded(!VALUE_FROM_STATIC_TABLE, entry.name(), entry.value())
    }

    fn do_literal_header_field_name_reference_instruction(&self) -> bool {
        if !self.instruction_decoder.s_bit.get() {
            let Some(entry) = self.lookup_relative_entry() else {
                return false;
            };
            return self.on_header_decoded(!VALUE_FROM_STATIC_TABLE, entry.name(), &self.decoded_value());
        }
        let Some(entry) = self.lookup_static_entry() else {
            return false;
        };
        self.on_header_decoded(VALUE_FROM_STATIC_TABLE, entry.name(), &self.decoded_value())
    }

    fn do_literal_header_field_post_base_instruction(&self) -> bool {
        let Some(entry) = self.lookup_post_base_entry() else {
            return false;
        };
        self.on_header_decoded(!VALUE_FROM_STATIC_TABLE, entry.name(), &self.decoded_value())
    }

    fn do_literal_header_field_instruction(&self) -> bool {
        let name = self.instruction_decoder.name.borrow().clone();
        self.on_header_decoded(!VALUE_FROM_STATIC_TABLE, &name, &self.decoded_value())
    }

    fn do_prefix_instruction(&self) -> bool {
        let mut required_insert_count = self.required_insert_count.get();
        let decoded = decode_required_insert_count(
            self.prefix_decoder.varint.get(),
            self.header_table.max_entries(),
            self.header_table.inserted_entry_count(),
            &mut required_insert_count,
        );
        self.required_insert_count.set(required_insert_count);
        if !decoded {
            self.on_error(DECOMPRESSION_FAILED, "Error decoding Required Insert Count.");
            return false;
        }
        let sign = self.prefix_decoder.s_bit.get();
        let delta_base = self.prefix_decoder.varint2.get();
        let Some(base) = self.delta_base_to_base(sign, delta_base) else {
            self.on_error(DECOMPRESSION_FAILED, "Error calculating Base.");
            return false;
        };
        self.base.set(base);
        self.prefix_decoded.set(true);
        if required_insert_count > self.header_table.inserted_entry_count() {
            if !self.enforcer.on_stream_blocked(self.stream_id) {
                self.on_error(DECOMPRESSION_FAILED, "Limit on number of blocked streams exceeded.");
                return false;
            }
            self.blocked.set(true);
            self.header_table.register_observer(required_insert_count, self.this.clone());
        }
        true
    }

    fn on_header_decoded(&self, _value_from_static_table: bool, name: &[u8], value: &[u8]) -> bool {
        if let Some(handler) = self.handler.upgrade() {
            handler.on_header_decoded(name, value);
        }
        true
    }

    fn finish_decoding(&self) {
        if self.error_detected.get() {
            return;
        }
        if !self.instruction_decoder.at_instruction_boundary() {
            self.on_error(DECOMPRESSION_FAILED, "Incomplete header block.");
            return;
        }
        if !self.prefix_decoded.get() {
            self.on_error(DECOMPRESSION_FAILED, "Incomplete header data prefix.");
            return;
        }
        if self.required_insert_count.get() != self.required_insert_count_so_far.get() {
            self.on_error(DECOMPRESSION_FAILED, "Required Insert Count too large.");
            return;
        }
        self.visitor.on_decoding_completed(self.stream_id, self.required_insert_count.get());
        if let Some(handler) = self.handler.upgrade() {
            handler.on_decoding_completed();
        }
    }

    fn on_error(&self, error_code: ErrorCode, error_message: &str) {
        self.error_detected.set(true);
        if let Some(handler) = self.handler.upgrade() {
            handler.on_decoding_error_detected(error_code, error_message);
        }
    }

    fn delta_base_to_base(&self, sign: bool, delta_base: u64) -> Option<u64> {
        let required_insert_count = self.required_insert_count.get();
        if sign {
            if delta_base == u64::MAX || required_insert_count < delta_base + 1 {
                return None;
            }
            return Some(required_insert_count - delta_base - 1);
        }
        required_insert_count.checked_add(delta_base)
    }
}

impl InstructionDelegate for ProgressiveDecoder {
    fn on_instruction_decoded(&self, instruction: &'static Instruction) -> bool {
        if *instruction == PREFIX_INSTRUCTION {
            return self.do_prefix_instruction();
        }
        if *instruction == INDEXED_HEADER_FIELD_INSTRUCTION {
            return self.do_indexed_header_field_instruction();
        }
        if *instruction == INDEXED_HEADER_FIELD_POST_BASE_INSTRUCTION {
            return self.do_indexed_header_field_post_base_instruction();
        }
        if *instruction == LITERAL_HEADER_FIELD_NAME_REFERENCE_INSTRUCTION {
            return self.do_literal_header_field_name_reference_instruction();
        }
        if *instruction == LITERAL_HEADER_FIELD_POST_BASE_INSTRUCTION {
            return self.do_literal_header_field_post_base_instruction();
        }
        self.do_literal_header_field_instruction()
    }

    fn on_instruction_decoding_error(&self, _error_code: InstructionErrorCode, error_message: &str) {
        self.on_error(DECOMPRESSION_FAILED, error_message);
    }
}

impl Observer for ProgressiveDecoder {
    fn on_insert_count_reached_threshold(&self) {
        self.blocked.set(false);
        self.enforcer.on_stream_unblocked(self.stream_id);
        let buffer = self.buffer.take();
        if !buffer.is_empty() && !self.instruction_decoder.decode(&buffer, self) {
            return;
        }
        if !self.decoding.get() {
            self.finish_decoding();
        }
    }

    fn cancel(&self) {
        self.cancelled.set(true);
    }
}
