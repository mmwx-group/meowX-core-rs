// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_instruction_encoder.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::http2::hpack;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HuffmanEncoding {
    Enabled = 0,
    Disabled = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InstructionEncoderState {
    Opcode,
    StartField,
    SBit,
    Varint,
    StartString,
    WriteString,
}

/// The Go encoder keeps the instruction being encoded between calls. It is
/// passed to each step here, and only the per-instruction progress is stored.
pub struct InstructionEncoder {
    huffman_encoding: HuffmanEncoding,
    use_huffman: bool,
    string_length: usize,
    current_byte: u8,
    state: InstructionEncoderState,
    field: usize,
}

impl InstructionEncoder {
    pub fn new(huffman_encoding: HuffmanEncoding) -> InstructionEncoder {
        InstructionEncoder {
            huffman_encoding,
            use_huffman: false,
            string_length: 0,
            current_byte: 0,
            state: InstructionEncoderState::Opcode,
            field: 0,
        }
    }

    pub fn encode(&mut self, instruction_with_values: &InstructionWithValues, output: &mut Vec<u8>) {
        let v = instruction_with_values;
        let fields = v.instruction.fields;
        self.state = InstructionEncoderState::Opcode;
        self.field = 0;
        loop {
            match self.state {
                InstructionEncoderState::Opcode => self.do_opcode(v.instruction),
                InstructionEncoderState::StartField => self.do_start_field(fields[self.field]),
                InstructionEncoderState::SBit => self.do_s_bit(fields[self.field], v.s_bit),
                InstructionEncoderState::Varint => {
                    self.do_varint_encode(fields[self.field], v.varint, v.varint2, output)
                }
                InstructionEncoderState::StartString => self.do_start_string(fields[self.field], &v.name, &v.value),
                InstructionEncoderState::WriteString => {
                    self.do_write_string(fields[self.field], &v.name, &v.value, output)
                }
            }
            if self.field == fields.len() {
                break;
            }
        }
    }

    fn do_opcode(&mut self, instruction: &'static Instruction) {
        self.current_byte = instruction.opcode.value;
        self.state = InstructionEncoderState::StartField;
    }

    fn do_start_field(&mut self, field: InstructionField) {
        self.state = match field.typ {
            InstructionFieldType::SBit => InstructionEncoderState::SBit,
            InstructionFieldType::Varint | InstructionFieldType::Varint2 => InstructionEncoderState::Varint,
            InstructionFieldType::Name | InstructionFieldType::Value => InstructionEncoderState::StartString,
        };
    }

    fn do_s_bit(&mut self, field: InstructionField, s_bit: bool) {
        if s_bit {
            self.current_byte |= field.param;
        }
        self.field += 1;
        self.state = InstructionEncoderState::StartField;
    }

    fn do_varint_encode(&mut self, field: InstructionField, varint: u64, varint2: u64, output: &mut Vec<u8>) {
        let integer_to_encode = match field.typ {
            InstructionFieldType::Varint => varint,
            InstructionFieldType::Varint2 => varint2,
            _ => self.string_length as u64,
        };
        hpack::encode_varint(self.current_byte, field.param, integer_to_encode, output);
        self.current_byte = 0;
        if field.typ == InstructionFieldType::Varint || field.typ == InstructionFieldType::Varint2 {
            self.field += 1;
            self.state = InstructionEncoderState::StartField;
            return;
        }
        self.state = InstructionEncoderState::WriteString;
    }

    fn do_start_string(&mut self, field: InstructionField, name: &[u8], value: &[u8]) {
        let string_to_write = if field.typ == InstructionFieldType::Name { name } else { value };
        self.string_length = string_to_write.len();
        if self.huffman_encoding == HuffmanEncoding::Enabled {
            let encoded_size = hpack::huffman_size(string_to_write);
            self.use_huffman = encoded_size < self.string_length;
            if self.use_huffman {
                self.current_byte |= 1 << field.param;
                self.string_length = encoded_size;
            }
        }
        self.state = InstructionEncoderState::Varint;
    }

    fn do_write_string(&mut self, field: InstructionField, name: &[u8], value: &[u8], output: &mut Vec<u8>) {
        let string_to_write = if field.typ == InstructionFieldType::Name { name } else { value };
        if self.use_huffman {
            hpack::huffman_encode(string_to_write, self.string_length, output);
        } else {
            output.extend_from_slice(string_to_write);
        }
        self.field += 1;
        self.state = InstructionEncoderState::StartField;
    }
}
