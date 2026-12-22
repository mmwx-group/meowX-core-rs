// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_instruction_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};

use super::*;
use crate::internal::quiche::http2::decoder::DecodeBuffer;
use crate::internal::quiche::http2::decoder::DecodeStatus;
use crate::internal::quiche::http2::hpack;

/// Maximum length of header name and header value. This limits the amount of
/// memory the peer can make the decoder allocate when sending string literals.
pub(super) const STRING_LITERAL_LENGTH_LIMIT: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstructionErrorCode {
    IntegerTooLarge,
    StringLiteralTooLong,
    HuffmanEncodingError,
}

/// The delegate owns the decoder and reads the decoded values from it, so the
/// decoder never holds a borrow of its own state across these calls.
pub trait InstructionDelegate {
    fn on_instruction_decoded(&self, instruction: &'static Instruction) -> bool;
    fn on_instruction_decoding_error(&self, error_code: InstructionErrorCode, error_message: &str);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InstructionDecoderState {
    StartInstruction,
    StartField,
    ReadBit,
    VarintStart,
    VarintResume,
    VarintDone,
    ReadString,
    ReadStringDone,
}

/// Go stores the delegate; it is an argument of `decode` here because it is
/// always the object that owns the decoder.
pub struct InstructionDecoder {
    language: Language,
    pub(super) s_bit: Cell<bool>,
    pub(super) varint: Cell<u64>,
    pub(super) varint2: Cell<u64>,
    pub(super) name: RefCell<Vec<u8>>,
    pub(super) value: RefCell<Vec<u8>>,
    is_huffman_encoded: Cell<bool>,
    string_length: Cell<usize>,
    varint_decoder: RefCell<hpack::HpackVarintDecoder>,
    huffman_decoder: RefCell<hpack::HpackHuffmanDecoder>,
    error_detected: Cell<bool>,
    state: Cell<InstructionDecoderState>,
    instruction: Cell<Option<&'static Instruction>>,
    field: Cell<usize>,
}

impl InstructionDecoder {
    pub fn new(language: Language) -> InstructionDecoder {
        InstructionDecoder {
            language,
            s_bit: Cell::new(false),
            varint: Cell::new(0),
            varint2: Cell::new(0),
            name: RefCell::default(),
            value: RefCell::default(),
            is_huffman_encoded: Cell::new(false),
            string_length: Cell::new(0),
            varint_decoder: RefCell::default(),
            huffman_decoder: RefCell::default(),
            error_detected: Cell::new(false),
            state: Cell::new(InstructionDecoderState::StartInstruction),
            instruction: Cell::new(None),
            field: Cell::new(0),
        }
    }

    pub fn decode(&self, mut data: &[u8], delegate: &dyn InstructionDelegate) -> bool {
        if self.error_detected.get() {
            return false;
        }
        if data.is_empty() {
            return true;
        }
        loop {
            let mut bytes_consumed = 0;
            let success = match self.state.get() {
                InstructionDecoderState::StartInstruction => self.do_start_instruction(data),
                InstructionDecoderState::StartField => self.do_start_field(delegate),
                InstructionDecoderState::ReadBit => self.do_read_bit(data),
                InstructionDecoderState::VarintStart => self.do_varint_start(data, &mut bytes_consumed, delegate),
                InstructionDecoderState::VarintResume => self.do_varint_resume(data, &mut bytes_consumed, delegate),
                InstructionDecoderState::VarintDone => self.do_varint_done(delegate),
                InstructionDecoderState::ReadString => self.do_read_string(data, &mut bytes_consumed),
                InstructionDecoderState::ReadStringDone => self.do_read_string_done(delegate),
            };
            if !success {
                return false;
            }
            data = &data[bytes_consumed..];
            let state = self.state.get();
            if data.is_empty()
                && state != InstructionDecoderState::StartField
                && state != InstructionDecoderState::VarintDone
                && state != InstructionDecoderState::ReadStringDone
            {
                return true;
            }
        }
    }

    pub fn at_instruction_boundary(&self) -> bool {
        self.state.get() == InstructionDecoderState::StartInstruction
    }

    /// The field being decoded. An instruction is always selected before any
    /// state that reads a field.
    fn current_field(&self) -> InstructionField {
        self.instruction.get().unwrap().fields[self.field.get()]
    }

    fn next_field(&self) {
        self.field.set(self.field.get() + 1);
        self.state.set(InstructionDecoderState::StartField);
    }

    fn do_start_instruction(&self, data: &[u8]) -> bool {
        self.instruction.set(self.lookup_opcode(data[0]));
        self.field.set(0);
        self.state.set(InstructionDecoderState::StartField);
        true
    }

    fn do_start_field(&self, delegate: &dyn InstructionDelegate) -> bool {
        let instruction = self.instruction.get().unwrap();
        if self.field.get() == instruction.fields.len() {
            if !delegate.on_instruction_decoded(instruction) {
                return false;
            }
            self.state.set(InstructionDecoderState::StartInstruction);
            return true;
        }
        match self.current_field().typ {
            InstructionFieldType::SBit | InstructionFieldType::Name | InstructionFieldType::Value => {
                self.state.set(InstructionDecoderState::ReadBit)
            }
            InstructionFieldType::Varint | InstructionFieldType::Varint2 => {
                self.state.set(InstructionDecoderState::VarintStart)
            }
        }
        true
    }

    fn do_read_bit(&self, data: &[u8]) -> bool {
        let field = self.current_field();
        match field.typ {
            InstructionFieldType::SBit => {
                let bitmask = field.param;
                self.s_bit.set(data[0] & bitmask == bitmask);
                self.next_field();
                true
            }
            InstructionFieldType::Name | InstructionFieldType::Value => {
                let prefix_length = field.param;
                let bitmask = 1u8 << prefix_length;
                self.is_huffman_encoded.set(data[0] & bitmask == bitmask);
                self.state.set(InstructionDecoderState::VarintStart);
                true
            }
            _ => false,
        }
    }

    fn do_varint_start(&self, data: &[u8], bytes_consumed: &mut usize, delegate: &dyn InstructionDelegate) -> bool {
        let mut buffer = DecodeBuffer::new(&data[1..]);
        let status = self.varint_decoder.borrow_mut().start(data[0], self.current_field().param, &mut buffer);
        *bytes_consumed = 1 + buffer.offset();
        match status {
            DecodeStatus::DecodeDone => {
                self.state.set(InstructionDecoderState::VarintDone);
                true
            }
            DecodeStatus::DecodeInProgress => {
                self.state.set(InstructionDecoderState::VarintResume);
                true
            }
            DecodeStatus::DecodeError => {
                self.on_error(delegate, InstructionErrorCode::IntegerTooLarge, "Encoded integer too large.");
                false
            }
        }
    }

    fn do_varint_resume(&self, data: &[u8], bytes_consumed: &mut usize, delegate: &dyn InstructionDelegate) -> bool {
        let mut buffer = DecodeBuffer::new(data);
        let status = self.varint_decoder.borrow_mut().resume(&mut buffer);
        *bytes_consumed = buffer.offset();
        match status {
            DecodeStatus::DecodeDone => {
                self.state.set(InstructionDecoderState::VarintDone);
                true
            }
            DecodeStatus::DecodeInProgress => true,
            DecodeStatus::DecodeError => {
                self.on_error(delegate, InstructionErrorCode::IntegerTooLarge, "Encoded integer too large.");
                false
            }
        }
    }

    /// The string the current field is decoded into.
    fn target(&self) -> &RefCell<Vec<u8>> {
        if self.current_field().typ == InstructionFieldType::Name {
            &self.name
        } else {
            &self.value
        }
    }

    fn do_varint_done(&self, delegate: &dyn InstructionDelegate) -> bool {
        let field = self.current_field();
        let value = self.varint_decoder.borrow().value();
        if field.typ == InstructionFieldType::Varint {
            self.varint.set(value);
            self.next_field();
            return true;
        }
        if field.typ == InstructionFieldType::Varint2 {
            self.varint2.set(value);
            self.next_field();
            return true;
        }
        if value > STRING_LITERAL_LENGTH_LIMIT {
            self.on_error(delegate, InstructionErrorCode::StringLiteralTooLong, "String literal too long.");
            return false;
        }
        self.string_length.set(value as usize);
        let mut target = self.target().borrow_mut();
        target.clear();
        if self.string_length.get() == 0 {
            self.next_field();
            return true;
        }
        target.reserve_exact(self.string_length.get());
        self.state.set(InstructionDecoderState::ReadString);
        true
    }

    fn do_read_string(&self, data: &[u8], bytes_consumed: &mut usize) -> bool {
        let mut target = self.target().borrow_mut();
        *bytes_consumed = (self.string_length.get() - target.len()).min(data.len());
        target.extend_from_slice(&data[..*bytes_consumed]);
        if target.len() == self.string_length.get() {
            self.state.set(InstructionDecoderState::ReadStringDone);
        }
        true
    }

    fn do_read_string_done(&self, delegate: &dyn InstructionDelegate) -> bool {
        if self.is_huffman_encoded.get() {
            let mut huffman_decoder = self.huffman_decoder.borrow_mut();
            huffman_decoder.reset();
            let mut decoded_value = Vec::new();
            huffman_decoder.decode(&self.target().borrow(), &mut decoded_value);
            if !huffman_decoder.input_properly_terminated() {
                drop(huffman_decoder);
                self.on_error(
                    delegate,
                    InstructionErrorCode::HuffmanEncodingError,
                    "Error in Huffman-encoded string.",
                );
                return false;
            }
            self.target().replace(decoded_value);
        }
        self.next_field();
        true
    }

    pub(super) fn lookup_opcode(&self, b: u8) -> Option<&'static Instruction> {
        self.language.iter().find(|instruction| b & instruction.opcode.mask == instruction.opcode.value).copied()
    }

    fn on_error(&self, delegate: &dyn InstructionDelegate, error_code: InstructionErrorCode, error_message: &str) {
        self.error_detected.set(true);
        delegate.on_instruction_decoding_error(error_code, error_message);
    }
}
