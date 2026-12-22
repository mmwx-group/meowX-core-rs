// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_encoder_stream_sender.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

const MAX_BYTES_BUFFERED_BY_STREAM: u64 = 64 * 1024;

pub trait StreamSenderDelegate {
    fn write_stream_data(&self, data: &[u8]);
    fn num_bytes_buffered(&self) -> u64;
}

pub struct EncoderStreamSender {
    delegate: RefCell<Option<Rc<dyn StreamSenderDelegate>>>,
    instruction_encoder: RefCell<InstructionEncoder>,
    buffer: RefCell<Vec<u8>>,
}

pub(super) fn new_encoder_stream_sender(huffman_encoding: HuffmanEncoding) -> EncoderStreamSender {
    EncoderStreamSender {
        delegate: RefCell::new(None),
        instruction_encoder: RefCell::new(InstructionEncoder::new(huffman_encoding)),
        buffer: RefCell::default(),
    }
}

impl EncoderStreamSender {
    fn send(&self, instruction_with_values: InstructionWithValues) {
        self.instruction_encoder.borrow_mut().encode(&instruction_with_values, &mut self.buffer.borrow_mut());
    }

    pub fn send_insert_with_name_reference(&self, is_static: bool, name_index: u64, value: &[u8]) {
        self.send(insert_with_name_reference(is_static, name_index, value));
    }

    pub fn send_insert_without_name_reference(&self, name: &[u8], value: &[u8]) {
        self.send(insert_without_name_reference(name, value));
    }

    pub fn send_duplicate(&self, index: u64) {
        self.send(duplicate(index));
    }

    pub fn send_set_dynamic_table_capacity(&self, capacity: u64) {
        self.send(set_dynamic_table_capacity(capacity));
    }

    pub fn buffered_byte_count(&self) -> u64 {
        self.buffer.borrow().len() as u64
    }

    pub fn can_write(&self) -> bool {
        self.delegate.borrow().as_ref().is_some_and(|delegate| {
            delegate.num_bytes_buffered() + self.buffered_byte_count() <= MAX_BYTES_BUFFERED_BY_STREAM
        })
    }

    pub fn flush(&self) {
        if self.buffer.borrow().is_empty() {
            return;
        }
        let delegate = self.delegate.borrow().clone().expect("QPACK encoder stream has no delegate");
        let mut buffer = self.buffer.take();
        delegate.write_stream_data(&buffer);
        buffer.clear();
        self.buffer.replace(buffer);
    }

    pub(super) fn set_qpack_stream_sender_delegate(&self, delegate: Rc<dyn StreamSenderDelegate>) {
        self.delegate.replace(Some(delegate));
    }
}
