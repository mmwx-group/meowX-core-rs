// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_decoder_stream_receiver.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::{Rc, Weak};

use super::*;

pub trait DecoderStreamDelegate {
    fn on_insert_count_increment(&self, increment: u64);
    fn on_header_acknowledgement(&self, stream_id: u64);
    fn on_stream_cancellation(&self, stream_id: u64);
    fn on_error_detected(&self, error_code: ErrorCode, error_message: &str);
}

/// The delegate is the encoder that owns this receiver.
pub struct DecoderStreamReceiver {
    instruction_decoder: InstructionDecoder,
    delegate: Weak<dyn DecoderStreamDelegate>,
    error_detected: Cell<bool>,
}

pub(super) fn new_decoder_stream_receiver(delegate: Weak<dyn DecoderStreamDelegate>) -> Rc<DecoderStreamReceiver> {
    Rc::new(DecoderStreamReceiver {
        instruction_decoder: InstructionDecoder::new(DECODER_STREAM_LANGUAGE),
        delegate,
        error_detected: Cell::new(false),
    })
}

impl StreamReceiver for DecoderStreamReceiver {
    fn decode(&self, data: &[u8]) {
        if data.is_empty() || self.error_detected.get() {
            return;
        }
        self.instruction_decoder.decode(data, self);
    }
}

impl InstructionDelegate for DecoderStreamReceiver {
    fn on_instruction_decoded(&self, instruction: &'static Instruction) -> bool {
        let Some(delegate) = self.delegate.upgrade() else {
            return false;
        };
        let varint = self.instruction_decoder.varint.get();
        if *instruction == INSERT_COUNT_INCREMENT_INSTRUCTION {
            delegate.on_insert_count_increment(varint);
            return true;
        }
        // QUICHE's QuicStreamId is 32 bits.
        if *instruction == HEADER_ACKNOWLEDGEMENT_INSTRUCTION {
            delegate.on_header_acknowledgement(varint as u32 as u64);
            return true;
        }
        delegate.on_stream_cancellation(varint as u32 as u64);
        true
    }

    fn on_instruction_decoding_error(&self, error_code: InstructionErrorCode, error_message: &str) {
        self.error_detected.set(true);
        let quic_error_code = if error_code == InstructionErrorCode::IntegerTooLarge {
            DECODER_STREAM_INTEGER_TOO_LARGE
        } else {
            INTERNAL_ERROR
        };
        if let Some(delegate) = self.delegate.upgrade() {
            delegate.on_error_detected(quic_error_code, error_message);
        }
    }
}
