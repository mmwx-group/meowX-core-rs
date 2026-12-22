// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_decoder_stream_sender.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;

pub struct DecoderStreamSender {
    delegate: RefCell<Option<Rc<dyn StreamSenderDelegate>>>,
    instruction_encoder: RefCell<InstructionEncoder>,
    buffer: RefCell<Vec<u8>>,
}

pub(super) fn new_decoder_stream_sender() -> DecoderStreamSender {
    DecoderStreamSender {
        delegate: RefCell::new(None),
        instruction_encoder: RefCell::new(InstructionEncoder::new(HuffmanEncoding::Enabled)),
        buffer: RefCell::default(),
    }
}

impl DecoderStreamSender {
    fn send(&self, instruction_with_values: InstructionWithValues) {
        self.instruction_encoder.borrow_mut().encode(&instruction_with_values, &mut self.buffer.borrow_mut());
    }

    pub fn send_insert_count_increment(&self, increment: u64) {
        self.send(insert_count_increment(increment));
    }

    pub fn send_header_acknowledgement(&self, stream_id: u64) {
        self.send(header_acknowledgement(stream_id));
    }

    pub fn send_stream_cancellation(&self, stream_id: u64) {
        self.send(stream_cancellation(stream_id));
    }

    pub fn flush(&self) {
        let Some(delegate) = self.delegate.borrow().clone() else {
            return;
        };
        if self.buffer.borrow().is_empty() {
            return;
        }
        let buffer_copy = self.buffer.take();
        delegate.write_stream_data(&buffer_copy);
    }

    pub(super) fn set_qpack_stream_sender_delegate(&self, delegate: Rc<dyn StreamSenderDelegate>) {
        self.delegate.replace(Some(delegate));
    }
}
