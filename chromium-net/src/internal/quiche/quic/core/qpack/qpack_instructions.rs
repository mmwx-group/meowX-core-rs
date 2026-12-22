// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_instructions.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstructionOpcode {
    pub value: u8,
    pub mask: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InstructionFieldType {
    SBit,
    Varint,
    Varint2,
    Name,
    Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct InstructionField {
    pub(super) typ: InstructionFieldType,
    pub(super) param: u8,
}

/// Instructions are statics compared by address, as the Go pointers are.
#[derive(Debug)]
pub struct Instruction {
    pub(super) opcode: InstructionOpcode,
    pub(super) fields: &'static [InstructionField],
}

impl PartialEq for Instruction {
    fn eq(&self, other: &Instruction) -> bool {
        std::ptr::eq(self, other)
    }
}

pub type Language = &'static [&'static Instruction];

pub(super) static INSERT_WITH_NAME_REFERENCE_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b10000000, mask: 0b10000000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::SBit, param: 0b01000000 },
        InstructionField { typ: InstructionFieldType::Varint, param: 6 },
        InstructionField { typ: InstructionFieldType::Value, param: 7 },
    ],
};

pub(super) static INSERT_WITHOUT_NAME_REFERENCE_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b01000000, mask: 0b11000000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Name, param: 5 },
        InstructionField { typ: InstructionFieldType::Value, param: 7 },
    ],
};

pub(super) static DUPLICATE_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b00000000, mask: 0b11100000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Varint, param: 5 },
    ],
};

pub(super) static SET_DYNAMIC_TABLE_CAPACITY_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b00100000, mask: 0b11100000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Varint, param: 5 },
    ],
};

pub(super) static ENCODER_STREAM_LANGUAGE: Language = &[
    &INSERT_WITH_NAME_REFERENCE_INSTRUCTION,
    &INSERT_WITHOUT_NAME_REFERENCE_INSTRUCTION,
    &DUPLICATE_INSTRUCTION,
    &SET_DYNAMIC_TABLE_CAPACITY_INSTRUCTION,
];

pub(super) static INSERT_COUNT_INCREMENT_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b00000000, mask: 0b11000000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Varint, param: 6 },
    ],
};

pub(super) static HEADER_ACKNOWLEDGEMENT_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b10000000, mask: 0b10000000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Varint, param: 7 },
    ],
};

pub(super) static STREAM_CANCELLATION_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b01000000, mask: 0b11000000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Varint, param: 6 },
    ],
};

pub(super) static DECODER_STREAM_LANGUAGE: Language = &[
    &INSERT_COUNT_INCREMENT_INSTRUCTION,
    &HEADER_ACKNOWLEDGEMENT_INSTRUCTION,
    &STREAM_CANCELLATION_INSTRUCTION,
];

pub(super) static PREFIX_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b00000000, mask: 0b00000000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Varint, param: 8 },
        InstructionField { typ: InstructionFieldType::SBit, param: 0b10000000 },
        InstructionField { typ: InstructionFieldType::Varint2, param: 7 },
    ],
};

pub(super) static PREFIX_LANGUAGE: Language = &[
    &PREFIX_INSTRUCTION,
];

pub(super) static INDEXED_HEADER_FIELD_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b10000000, mask: 0b10000000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::SBit, param: 0b01000000 },
        InstructionField { typ: InstructionFieldType::Varint, param: 6 },
    ],
};

pub(super) static INDEXED_HEADER_FIELD_POST_BASE_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b00010000, mask: 0b11110000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Varint, param: 4 },
    ],
};

pub(super) static LITERAL_HEADER_FIELD_NAME_REFERENCE_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b01000000, mask: 0b11000000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::SBit, param: 0b00010000 },
        InstructionField { typ: InstructionFieldType::Varint, param: 4 },
        InstructionField { typ: InstructionFieldType::Value, param: 7 },
    ],
};

pub(super) static LITERAL_HEADER_FIELD_POST_BASE_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b00000000, mask: 0b11110000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Varint, param: 3 },
        InstructionField { typ: InstructionFieldType::Value, param: 7 },
    ],
};

pub(super) static LITERAL_HEADER_FIELD_INSTRUCTION: Instruction = Instruction {
    opcode: InstructionOpcode { value: 0b00100000, mask: 0b11100000 },
    fields: &[
        InstructionField { typ: InstructionFieldType::Name, param: 3 },
        InstructionField { typ: InstructionFieldType::Value, param: 7 },
    ],
};

pub(super) static REQUEST_STREAM_LANGUAGE: Language = &[
    &INDEXED_HEADER_FIELD_INSTRUCTION,
    &INDEXED_HEADER_FIELD_POST_BASE_INSTRUCTION,
    &LITERAL_HEADER_FIELD_NAME_REFERENCE_INSTRUCTION,
    &LITERAL_HEADER_FIELD_POST_BASE_INSTRUCTION,
    &LITERAL_HEADER_FIELD_INSTRUCTION,
];

#[derive(Clone, Debug)]
pub struct InstructionWithValues {
    pub(super) instruction: &'static Instruction,
    pub(super) s_bit: bool,
    pub(super) varint: u64,
    pub(super) varint2: u64,
    pub(super) name: Vec<u8>,
    pub(super) value: Vec<u8>,
}

impl InstructionWithValues {
    fn new(instruction: &'static Instruction) -> InstructionWithValues {
        InstructionWithValues {
            instruction,
            s_bit: false,
            varint: 0,
            varint2: 0,
            name: Vec::new(),
            value: Vec::new(),
        }
    }
}

pub(super) fn insert_with_name_reference(is_static: bool, name_index: u64, value: &[u8]) -> InstructionWithValues {
    InstructionWithValues {
        s_bit: is_static,
        varint: name_index,
        value: value.to_vec(),
        ..InstructionWithValues::new(&INSERT_WITH_NAME_REFERENCE_INSTRUCTION)
    }
}

pub(super) fn insert_without_name_reference(name: &[u8], value: &[u8]) -> InstructionWithValues {
    InstructionWithValues {
        name: name.to_vec(),
        value: value.to_vec(),
        ..InstructionWithValues::new(&INSERT_WITHOUT_NAME_REFERENCE_INSTRUCTION)
    }
}

pub(super) fn duplicate(index: u64) -> InstructionWithValues {
    InstructionWithValues { varint: index, ..InstructionWithValues::new(&DUPLICATE_INSTRUCTION) }
}

pub(super) fn set_dynamic_table_capacity(capacity: u64) -> InstructionWithValues {
    InstructionWithValues {
        varint: capacity,
        ..InstructionWithValues::new(&SET_DYNAMIC_TABLE_CAPACITY_INSTRUCTION)
    }
}

pub(super) fn insert_count_increment(increment: u64) -> InstructionWithValues {
    InstructionWithValues {
        varint: increment,
        ..InstructionWithValues::new(&INSERT_COUNT_INCREMENT_INSTRUCTION)
    }
}

pub(super) fn header_acknowledgement(stream_id: u64) -> InstructionWithValues {
    InstructionWithValues {
        varint: stream_id,
        ..InstructionWithValues::new(&HEADER_ACKNOWLEDGEMENT_INSTRUCTION)
    }
}

pub(super) fn stream_cancellation(stream_id: u64) -> InstructionWithValues {
    InstructionWithValues { varint: stream_id, ..InstructionWithValues::new(&STREAM_CANCELLATION_INSTRUCTION) }
}

pub(super) fn prefix(required_insert_count: u64) -> InstructionWithValues {
    InstructionWithValues {
        varint: required_insert_count,
        varint2: 0,   // Delta Base.
        s_bit: false, // Delta Base sign.
        ..InstructionWithValues::new(&PREFIX_INSTRUCTION)
    }
}

pub(super) fn indexed_header_field(is_static: bool, index: u64) -> InstructionWithValues {
    InstructionWithValues {
        s_bit: is_static,
        varint: index,
        ..InstructionWithValues::new(&INDEXED_HEADER_FIELD_INSTRUCTION)
    }
}

pub(super) fn literal_header_field_name_reference(is_static: bool, index: u64, value: &[u8]) -> InstructionWithValues {
    InstructionWithValues {
        s_bit: is_static,
        varint: index,
        value: value.to_vec(),
        ..InstructionWithValues::new(&LITERAL_HEADER_FIELD_NAME_REFERENCE_INSTRUCTION)
    }
}

pub(super) fn literal_header_field(name: &[u8], value: &[u8]) -> InstructionWithValues {
    InstructionWithValues {
        name: name.to_vec(),
        value: value.to_vec(),
        ..InstructionWithValues::new(&LITERAL_HEADER_FIELD_INSTRUCTION)
    }
}
