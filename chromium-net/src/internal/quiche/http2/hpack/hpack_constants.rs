// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/hpack_constants.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::sync::OnceLock;

use super::*;

/// An HpackPrefix signifies |bits| stored in the top |bit_size| bits
/// of an octet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HpackPrefix {
    pub bits: u8,
    pub bit_size: usize,
}

/// Represents a symbol and its Huffman code (stored in most-significant bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HpackHuffmanSymbol {
    pub code: u32,
    pub length: u8,
    pub id: u16,
}

/// An entry in the static table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HpackStaticEntry {
    pub name: &'static [u8],
    pub value: &'static [u8],
}

/// RFC 7540, 6.5.2: Initial value for SETTINGS_HEADER_TABLE_SIZE.
pub const DEFAULT_HEADER_TABLE_SIZE_SETTING: u64 = 4096;

/// RFC 7541, 5.2: Flag for a string literal that is stored unmodified (i.e.,
/// without Huffman encoding).
pub const STRING_LITERAL_IDENTITY_ENCODED: HpackPrefix = HpackPrefix {
    bits: 0,
    bit_size: 1,
};

/// RFC 7541, 5.2: Flag for a Huffman-coded string literal.
pub const STRING_LITERAL_HUFFMAN_ENCODED: HpackPrefix = HpackPrefix {
    bits: 1,
    bit_size: 1,
};

/// RFC 7541, 6.1: Opcode for an indexed header field.
pub const INDEXED_OPCODE: HpackPrefix = HpackPrefix {
    bits: 0b1,
    bit_size: 1,
};

/// RFC 7541, 6.2.1: Opcode for a literal header field with incremental indexing.
pub const LITERAL_INCREMENTAL_INDEX_OPCODE: HpackPrefix = HpackPrefix {
    bits: 0b01,
    bit_size: 2,
};

/// RFC 7541, 6.2.2: Opcode for a literal header field without indexing.
pub const LITERAL_NO_INDEX_OPCODE: HpackPrefix = HpackPrefix {
    bits: 0b0000,
    bit_size: 4,
};

/// RFC 7541, 6.3: Opcode for maximum header table size update. Begins a
/// varint-encoded table size with a 5-bit prefix.
pub const HEADER_TABLE_SIZE_UPDATE_OPCODE: HpackPrefix = HpackPrefix {
    bits: 0b001,
    bit_size: 3,
};

/// RFC 7541, Appendix B: Huffman Code.
/// The shared vectors are read-only. Code occupies the most significant bits.
pub fn hpack_huffman_code_vector() -> &'static [HpackHuffmanSymbol] {
    &HPACK_HUFFMAN_CODE[..]
}

/// RFC 7541, Appendix A: Static Table Definition.
pub fn hpack_static_table_vector() -> &'static [HpackStaticEntry] {
    &HPACK_STATIC_TABLE[..]
}

static SHARED_STATIC_TABLE: OnceLock<HpackStaticTable> = OnceLock::new();

/// Returns a HpackStaticTable instance initialized with |HPACK_STATIC_TABLE|.
/// The instance is read-only, has static lifetime, and is safe to share among
/// threads. This function is thread-safe.
pub fn obtain_hpack_static_table() -> &'static HpackStaticTable {
    SHARED_STATIC_TABLE.get_or_init(|| {
        let mut shared_static_table = HpackStaticTable::default();
        shared_static_table.initialize(hpack_static_table_vector());
        if !shared_static_table.is_initialized() {
            panic!("empty HPACK static table");
        }
        shared_static_table
    })
}
