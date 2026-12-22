// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_encoder_stream_receiver.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::{Rc, Weak};

use super::*;

pub trait EncoderStreamDelegate {
    fn on_insert_with_name_reference(&self, is_static: bool, index: u64, value: &[u8]);
    fn on_insert_without_name_reference(&self, name: &[u8], value: &[u8]);
    fn on_duplicate(&self, index: u64);
    fn on_set_dynamic_table_capacity(&self, capacity: u64);
    fn on_error_detected(&self, error_code: ErrorCode, error_message: &str);
}

/// The delegate is the decoder that owns this receiver.
pub struct EncoderStreamReceiver {
    instruction_decoder: InstructionDecoder,
    delegate: Weak<dyn EncoderStreamDelegate>,
    error_detected: Cell<bool>,
}

pub(super) fn new_encoder_stream_receiver(delegate: Weak<dyn EncoderStreamDelegate>) -> Rc<EncoderStreamReceiver> {
    Rc::new(EncoderStreamReceiver {
        instruction_decoder: InstructionDecoder::new(ENCODER_STREAM_LANGUAGE),
        delegate,
        error_detected: Cell::new(false),
    })
}

impl StreamReceiver for EncoderStreamReceiver {
    fn decode(&self, data: &[u8]) {
        if data.is_empty() || self.error_detected.get() {
            return;
        }
        self.instruction_decoder.decode(data, self);
    }
}

impl InstructionDelegate for EncoderStreamReceiver {
    fn on_instruction_decoded(&self, instruction: &'static Instruction) -> bool {
        let Some(delegate) = self.delegate.upgrade() else {
            return false;
        };
        let decoder = &self.instruction_decoder;
        if *instruction == INSERT_WITH_NAME_REFERENCE_INSTRUCTION {
            let value = decoder.value.borrow().clone();
            delegate.on_insert_with_name_reference(decoder.s_bit.get(), decoder.varint.get(), &value);
            return true;
        }
        if *instruction == INSERT_WITHOUT_NAME_REFERENCE_INSTRUCTION {
            let (name, value) = (decoder.name.borrow().clone(), decoder.value.borrow().clone());
            delegate.on_insert_without_name_reference(&name, &value);
            return true;
        }
        if *instruction == DUPLICATE_INSTRUCTION {
            delegate.on_duplicate(decoder.varint.get());
            return true;
        }
        delegate.on_set_dynamic_table_capacity(decoder.varint.get());
        true
    }

    fn on_instruction_decoding_error(&self, error_code: InstructionErrorCode, error_message: &str) {
        self.error_detected.set(true);
        let quic_error_code = match error_code {
            InstructionErrorCode::IntegerTooLarge => ENCODER_STREAM_INTEGER_TOO_LARGE,
            InstructionErrorCode::StringLiteralTooLong => ENCODER_STREAM_STRING_LITERAL_TOO_LONG,
            InstructionErrorCode::HuffmanEncodingError => ENCODER_STREAM_HUFFMAN_ENCODING_ERROR,
        };
        if let Some(delegate) = self.delegate.upgrade() {
            delegate.on_error_detected(quic_error_code, error_message);
        }
    }
}
