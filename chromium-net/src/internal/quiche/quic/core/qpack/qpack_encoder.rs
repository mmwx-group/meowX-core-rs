// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_encoder.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2::hpack;

const DRAINING_FRACTION: f32 = 0.25;

pub trait DecoderStreamErrorDelegate {
    fn on_decoder_stream_error(&self, code: ErrorCode, message: &str);
}

pub struct QpackEncoder {
    huffman_encoding: HuffmanEncoding,
    cookie_crumbling: CookieCrumbling,
    decoder_stream_error_delegate: Weak<dyn DecoderStreamErrorDelegate>,
    decoder_stream_receiver: Rc<DecoderStreamReceiver>,
    encoder_stream_sender: EncoderStreamSender,
    header_table: RefCell<QpackEncoderHeaderTable>,
    maximum_blocked_streams: Cell<u64>,
    blocking_manager: RefCell<BlockingManager>,
    header_list_count: Cell<i32>,
}

fn encode_indexed_header_field(is_static: bool, index: u64, referred_indices: &mut IndexSet) -> InstructionWithValues {
    if !is_static {
        referred_indices.insert(index);
    }
    indexed_header_field(is_static, index)
}

fn encode_literal_header_field_with_name_reference(
    is_static: bool,
    index: u64,
    value: &[u8],
    referred_indices: &mut IndexSet,
) -> InstructionWithValues {
    if !is_static {
        referred_indices.insert(index);
    }
    literal_header_field_name_reference(is_static, index, value)
}

fn encode_literal_header_field(name: &[u8], value: &[u8]) -> InstructionWithValues {
    literal_header_field(name, value)
}

impl QpackEncoder {
    pub fn new(
        decoder_stream_error_delegate: Weak<dyn DecoderStreamErrorDelegate>,
        huffman_encoding: HuffmanEncoding,
        cookie_crumbling: CookieCrumbling,
    ) -> Rc<QpackEncoder> {
        Rc::new_cyclic(|encoder: &Weak<QpackEncoder>| QpackEncoder {
            huffman_encoding,
            cookie_crumbling,
            decoder_stream_error_delegate,
            decoder_stream_receiver: new_decoder_stream_receiver(encoder.clone()),
            encoder_stream_sender: new_encoder_stream_sender(huffman_encoding),
            header_table: RefCell::new(QpackEncoderHeaderTable::new()),
            maximum_blocked_streams: Cell::new(0),
            blocking_manager: RefCell::new(BlockingManager::new()),
            header_list_count: Cell::new(0),
        })
    }

    fn first_pass_encode(
        &self,
        stream_id: u64,
        header_list: &HttpHeaderBlock,
        referred_indices: &mut IndexSet,
        encoder_stream_sent_byte_count: Option<&mut u64>,
    ) -> Vec<InstructionWithValues> {
        let sender = &self.encoder_stream_sender;
        let initial_encoder_stream_buffered_byte_count = sender.buffered_byte_count();
        let can_write_to_encoder_stream = sender.can_write();
        let mut representations = Vec::with_capacity(header_list.len());
        let mut header_table = self.header_table.borrow_mut();
        let blocking_manager = self.blocking_manager.borrow();
        let known_received_count = blocking_manager.known_received_count();
        let mut smallest_non_evictable_index = blocking_manager.smallest_blocking_index().min(known_received_count);
        let draining_index = header_table.draining_index(DRAINING_FRACTION);
        let blocking_allowed =
            blocking_manager.blocking_allowed_on_stream(stream_id, self.maximum_blocked_streams.get());
        drop(blocking_manager);
        let mut dynamic_table_insertion_blocked = false;
        let mut blocked_stream_limit_exhausted = false;
        let value_splitting_header_list = ValueSplittingHeaderList::new(header_list, self.cookie_crumbling);
        let mut it = value_splitting_header_list.begin();
        let end = value_splitting_header_list.end();
        while !it.equal(&end) {
            'field: {
                let name = &it.header_field.name[..];
                let value = &it.header_field.value[..];
                let mut match_result = header_table.find_header_field(name, value);
                if match_result.match_type == MatchType::NameAndValue {
                    if match_result.is_static {
                        representations.push(encode_indexed_header_field(
                            match_result.is_static,
                            match_result.index,
                            referred_indices,
                        ));
                        break 'field;
                    }
                    if match_result.index >= draining_index {
                        if !blocking_allowed && match_result.index >= known_received_count {
                            blocked_stream_limit_exhausted = true;
                        } else {
                            representations.push(encode_indexed_header_field(
                                match_result.is_static,
                                match_result.index,
                                referred_indices,
                            ));
                            smallest_non_evictable_index = smallest_non_evictable_index.min(match_result.index);
                            header_table.set_dynamic_table_entry_referenced();
                            break 'field;
                        }
                    } else if !blocking_allowed {
                        blocked_stream_limit_exhausted = true;
                    } else if hpack::entry_size(name, value)
                        > header_table.max_insert_size_without_evicting_given_entry(
                            smallest_non_evictable_index.min(match_result.index),
                        )
                    {
                        dynamic_table_insertion_blocked = true;
                    } else if can_write_to_encoder_stream {
                        sender.send_duplicate(absolute_index_to_encoder_stream_relative_index(
                            match_result.index,
                            header_table.inserted_entry_count(),
                        ));
                        let new_index = header_table.insert_entry(name, value);
                        representations.push(encode_indexed_header_field(
                            match_result.is_static,
                            new_index,
                            referred_indices,
                        ));
                        smallest_non_evictable_index = smallest_non_evictable_index.min(match_result.index);
                        header_table.set_dynamic_table_entry_referenced();
                        break 'field;
                    }
                    let match_result_name_only = header_table.find_header_name(name);
                    if match_result_name_only.match_type != MatchType::Name
                        || (match_result_name_only.is_static == match_result.is_static
                            && match_result_name_only.index == match_result.index)
                    {
                        representations.push(encode_literal_header_field(name, value));
                        break 'field;
                    }
                    match_result = match_result_name_only;
                }
                if match_result.match_type == MatchType::Name {
                    if match_result.is_static {
                        if blocking_allowed
                            && hpack::entry_size(name, value)
                                <= header_table
                                    .max_insert_size_without_evicting_given_entry(smallest_non_evictable_index)
                            && can_write_to_encoder_stream
                        {
                            sender.send_insert_with_name_reference(match_result.is_static, match_result.index, value);
                            let new_index = header_table.insert_entry(name, value);
                            representations.push(encode_indexed_header_field(false, new_index, referred_indices));
                            smallest_non_evictable_index = smallest_non_evictable_index.min(new_index);
                            break 'field;
                        }
                        representations.push(encode_literal_header_field_with_name_reference(
                            match_result.is_static,
                            match_result.index,
                            value,
                            referred_indices,
                        ));
                        break 'field;
                    }
                    if !blocking_allowed {
                        blocked_stream_limit_exhausted = true;
                    } else if hpack::entry_size(name, value)
                        > header_table.max_insert_size_without_evicting_given_entry(
                            smallest_non_evictable_index.min(match_result.index),
                        )
                    {
                        dynamic_table_insertion_blocked = true;
                    } else if can_write_to_encoder_stream {
                        sender.send_insert_with_name_reference(
                            match_result.is_static,
                            absolute_index_to_encoder_stream_relative_index(
                                match_result.index,
                                header_table.inserted_entry_count(),
                            ),
                            value,
                        );
                        let new_index = header_table.insert_entry(name, value);
                        representations.push(encode_indexed_header_field(
                            match_result.is_static,
                            new_index,
                            referred_indices,
                        ));
                        smallest_non_evictable_index = smallest_non_evictable_index.min(match_result.index);
                        header_table.set_dynamic_table_entry_referenced();
                        break 'field;
                    }
                    if (blocking_allowed || match_result.index < known_received_count)
                        && match_result.index >= draining_index
                    {
                        representations.push(encode_literal_header_field_with_name_reference(
                            match_result.is_static,
                            match_result.index,
                            value,
                            referred_indices,
                        ));
                        smallest_non_evictable_index = smallest_non_evictable_index.min(match_result.index);
                        header_table.set_dynamic_table_entry_referenced();
                        break 'field;
                    }
                    representations.push(encode_literal_header_field(name, value));
                    break 'field;
                }
                // MatchType::NoMatch
                if !blocking_allowed {
                    blocked_stream_limit_exhausted = true;
                } else if hpack::entry_size(name, value)
                    > header_table.max_insert_size_without_evicting_given_entry(smallest_non_evictable_index)
                {
                    dynamic_table_insertion_blocked = true;
                } else if can_write_to_encoder_stream {
                    sender.send_insert_without_name_reference(name, value);
                    let new_index = header_table.insert_entry(name, value);
                    representations.push(encode_indexed_header_field(false, new_index, referred_indices));
                    smallest_non_evictable_index = smallest_non_evictable_index.min(new_index);
                    break 'field;
                }
                representations.push(encode_literal_header_field(name, value));
            }
            it.next();
        }
        // Writing to the encoder stream can close the connection.
        drop(header_table);
        let encoder_stream_buffered_byte_count = sender.buffered_byte_count();
        if let Some(encoder_stream_sent_byte_count) = encoder_stream_sent_byte_count {
            *encoder_stream_sent_byte_count =
                encoder_stream_buffered_byte_count - initial_encoder_stream_buffered_byte_count;
        }
        if can_write_to_encoder_stream {
            sender.flush();
        }
        self.header_list_count.set(self.header_list_count.get().wrapping_add(1));
        // The host has no QUIC_HISTOGRAM_COUNTS sink. Retain both decisions
        // for the entire header list, independently of later matches.
        let _ = dynamic_table_insertion_blocked;
        let _ = blocked_stream_limit_exhausted;
        representations
    }

    fn second_pass_encode(
        &self,
        representations: Vec<InstructionWithValues>,
        required_insert_count: u64,
    ) -> Vec<u8> {
        let mut instruction_encoder = InstructionEncoder::new(self.huffman_encoding);
        let mut encoded_headers = Vec::new();
        let max_entries = self.header_table.borrow().max_entries();
        instruction_encoder.encode(
            &prefix(encode_required_insert_count(required_insert_count, max_entries)),
            &mut encoded_headers,
        );
        let base = required_insert_count;
        for mut representation in representations {
            if (*representation.instruction == INDEXED_HEADER_FIELD_INSTRUCTION
                || *representation.instruction == LITERAL_HEADER_FIELD_NAME_REFERENCE_INSTRUCTION)
                && !representation.s_bit
            {
                representation.varint = absolute_index_to_request_stream_relative_index(representation.varint, base);
            }
            instruction_encoder.encode(&representation, &mut encoded_headers);
        }
        encoded_headers
    }

    pub fn encode_header_list(
        &self,
        stream_id: u64,
        header_list: &HttpHeaderBlock,
        encoder_stream_sent_byte_count: Option<&mut u64>,
    ) -> Vec<u8> {
        let mut referred_indices = IndexSet::new();
        let representations =
            self.first_pass_encode(stream_id, header_list, &mut referred_indices, encoder_stream_sent_byte_count);
        let mut required_insert_count = 0;
        if !referred_indices.empty() {
            required_insert_count = required_insert_count_for_indices(referred_indices);
            self.blocking_manager.borrow_mut().on_header_block_sent(
                stream_id,
                referred_indices,
                required_insert_count,
            );
        }
        self.second_pass_encode(representations, required_insert_count)
    }

    pub fn set_maximum_dynamic_table_capacity(&self, maximum_dynamic_table_capacity: u64) -> bool {
        self.header_table.borrow_mut().set_maximum_dynamic_table_capacity(maximum_dynamic_table_capacity)
    }

    pub fn set_dynamic_table_capacity(&self, dynamic_table_capacity: u64) {
        self.encoder_stream_sender.send_set_dynamic_table_capacity(dynamic_table_capacity);
        self.header_table.borrow_mut().set_dynamic_table_capacity(dynamic_table_capacity);
    }

    pub fn set_maximum_blocked_streams(&self, maximum_blocked_streams: u64) -> bool {
        if maximum_blocked_streams < self.maximum_blocked_streams.get() {
            return false;
        }
        self.maximum_blocked_streams.set(maximum_blocked_streams);
        true
    }

    pub fn set_stream_sender_delegate(&self, delegate: Rc<dyn StreamSenderDelegate>) {
        self.encoder_stream_sender.set_qpack_stream_sender_delegate(delegate);
    }

    pub fn decoder_stream_receiver(&self) -> &Rc<DecoderStreamReceiver> {
        &self.decoder_stream_receiver
    }

    pub fn dynamic_table_entry_referenced(&self) -> bool {
        self.header_table.borrow().dynamic_table_entry_referenced()
    }

    pub fn maximum_blocked_streams(&self) -> u64 {
        self.maximum_blocked_streams.get()
    }

    pub fn maximum_dynamic_table_capacity(&self) -> u64 {
        self.header_table.borrow().maximum_dynamic_table_capacity()
    }
}

impl DecoderStreamDelegate for QpackEncoder {
    fn on_insert_count_increment(&self, increment: u64) {
        if increment == 0 {
            self.on_error_detected(DECODER_STREAM_INVALID_ZERO_INCREMENT, "Invalid increment value 0.");
            return;
        }
        if !self.blocking_manager.borrow_mut().on_insert_count_increment(increment) {
            self.on_error_detected(
                DECODER_STREAM_INCREMENT_OVERFLOW,
                "Insert Count Increment instruction causes overflow.",
            );
        }
        let known_received_count = self.blocking_manager.borrow().known_received_count();
        let inserted_entry_count = self.header_table.borrow().inserted_entry_count();
        if known_received_count > inserted_entry_count {
            self.on_error_detected(
                DECODER_STREAM_IMPOSSIBLE_INSERT_COUNT,
                &format!(
                    "Increment value {increment} raises known received count to {known_received_count} \
                     exceeding inserted entry count {inserted_entry_count}"
                ),
            );
        }
    }

    fn on_header_acknowledgement(&self, stream_id: u64) {
        let acknowledged = self.blocking_manager.borrow_mut().on_header_acknowledgement(stream_id);
        if !acknowledged {
            self.on_error_detected(
                DECODER_STREAM_INCORRECT_ACKNOWLEDGEMENT,
                &format!("Header Acknowledgement received for stream {stream_id} with no outstanding header blocks."),
            );
        }
    }

    fn on_stream_cancellation(&self, stream_id: u64) {
        self.blocking_manager.borrow_mut().on_stream_cancellation(stream_id);
    }

    fn on_error_detected(&self, code: ErrorCode, message: &str) {
        if let Some(delegate) = self.decoder_stream_error_delegate.upgrade() {
            delegate.on_decoder_stream_error(code, message);
        }
    }
}
