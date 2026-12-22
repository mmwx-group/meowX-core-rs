// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_entry_type_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Debug, Default)]
pub struct HpackEntryTypeDecoder {
    pub(super) varint_decoder: HpackVarintDecoder,
    pub(super) entry_type: HpackEntryType,
}

impl HpackEntryTypeDecoder {
    /// Only call when the decode buffer has data (i.e. HpackEntryDecoder must
    /// not call until there is data).
    #[rustfmt::skip]
    pub fn start(&mut self, db: &mut DecodeBuffer) -> DecodeStatus {
        // List each byte as in QUICHE. The all-ones prefix for each entry
        // type starts an extended varint in the same match. All 256 values are
        // listed, so the match is exhaustive and there is no fallback arm.
        let b = db.decode_uint8();
        match b {
            0b00000000 | 0b00000001 | 0b00000010 | 0b00000011 | 0b00000100 | 0b00000101 | 0b00000110 | 0b00000111
            | 0b00001000 | 0b00001001 | 0b00001010 | 0b00001011 | 0b00001100 | 0b00001101 | 0b00001110 => {
                self.entry_type = HpackEntryType::UnindexedLiteralHeader;
                self.varint_decoder.set_value(b as u64);
                DecodeStatus::DecodeDone
            }
            0b00001111 => {
                self.entry_type = HpackEntryType::UnindexedLiteralHeader;
                self.varint_decoder.start_extended(4, db)
            }
            0b00010000 | 0b00010001 | 0b00010010 | 0b00010011 | 0b00010100 | 0b00010101 | 0b00010110 | 0b00010111
            | 0b00011000 | 0b00011001 | 0b00011010 | 0b00011011 | 0b00011100 | 0b00011101 | 0b00011110 => {
                self.entry_type = HpackEntryType::NeverIndexedLiteralHeader;
                self.varint_decoder.set_value((b & 0x0f) as u64);
                DecodeStatus::DecodeDone
            }
            0b00011111 => {
                self.entry_type = HpackEntryType::NeverIndexedLiteralHeader;
                self.varint_decoder.start_extended(4, db)
            }
            0b00100000 | 0b00100001 | 0b00100010 | 0b00100011 | 0b00100100 | 0b00100101 | 0b00100110 | 0b00100111
            | 0b00101000 | 0b00101001 | 0b00101010 | 0b00101011 | 0b00101100 | 0b00101101 | 0b00101110 | 0b00101111
            | 0b00110000 | 0b00110001 | 0b00110010 | 0b00110011 | 0b00110100 | 0b00110101 | 0b00110110 | 0b00110111
            | 0b00111000 | 0b00111001 | 0b00111010 | 0b00111011 | 0b00111100 | 0b00111101 | 0b00111110 => {
                self.entry_type = HpackEntryType::DynamicTableSizeUpdate;
                self.varint_decoder.set_value((b & 0x1f) as u64);
                DecodeStatus::DecodeDone
            }
            0b00111111 => {
                self.entry_type = HpackEntryType::DynamicTableSizeUpdate;
                self.varint_decoder.start_extended(5, db)
            }
            0b01000000 | 0b01000001 | 0b01000010 | 0b01000011 | 0b01000100 | 0b01000101 | 0b01000110 | 0b01000111
            | 0b01001000 | 0b01001001 | 0b01001010 | 0b01001011 | 0b01001100 | 0b01001101 | 0b01001110 | 0b01001111
            | 0b01010000 | 0b01010001 | 0b01010010 | 0b01010011 | 0b01010100 | 0b01010101 | 0b01010110 | 0b01010111
            | 0b01011000 | 0b01011001 | 0b01011010 | 0b01011011 | 0b01011100 | 0b01011101 | 0b01011110 | 0b01011111
            | 0b01100000 | 0b01100001 | 0b01100010 | 0b01100011 | 0b01100100 | 0b01100101 | 0b01100110 | 0b01100111
            | 0b01101000 | 0b01101001 | 0b01101010 | 0b01101011 | 0b01101100 | 0b01101101 | 0b01101110 | 0b01101111
            | 0b01110000 | 0b01110001 | 0b01110010 | 0b01110011 | 0b01110100 | 0b01110101 | 0b01110110 | 0b01110111
            | 0b01111000 | 0b01111001 | 0b01111010 | 0b01111011 | 0b01111100 | 0b01111101 | 0b01111110 => {
                self.entry_type = HpackEntryType::IndexedLiteralHeader;
                self.varint_decoder.set_value((b & 0x3f) as u64);
                DecodeStatus::DecodeDone
            }
            0b01111111 => {
                self.entry_type = HpackEntryType::IndexedLiteralHeader;
                self.varint_decoder.start_extended(6, db)
            }
            0b10000000 | 0b10000001 | 0b10000010 | 0b10000011 | 0b10000100 | 0b10000101 | 0b10000110 | 0b10000111
            | 0b10001000 | 0b10001001 | 0b10001010 | 0b10001011 | 0b10001100 | 0b10001101 | 0b10001110 | 0b10001111
            | 0b10010000 | 0b10010001 | 0b10010010 | 0b10010011 | 0b10010100 | 0b10010101 | 0b10010110 | 0b10010111
            | 0b10011000 | 0b10011001 | 0b10011010 | 0b10011011 | 0b10011100 | 0b10011101 | 0b10011110 | 0b10011111
            | 0b10100000 | 0b10100001 | 0b10100010 | 0b10100011 | 0b10100100 | 0b10100101 | 0b10100110 | 0b10100111
            | 0b10101000 | 0b10101001 | 0b10101010 | 0b10101011 | 0b10101100 | 0b10101101 | 0b10101110 | 0b10101111
            | 0b10110000 | 0b10110001 | 0b10110010 | 0b10110011 | 0b10110100 | 0b10110101 | 0b10110110 | 0b10110111
            | 0b10111000 | 0b10111001 | 0b10111010 | 0b10111011 | 0b10111100 | 0b10111101 | 0b10111110 | 0b10111111
            | 0b11000000 | 0b11000001 | 0b11000010 | 0b11000011 | 0b11000100 | 0b11000101 | 0b11000110 | 0b11000111
            | 0b11001000 | 0b11001001 | 0b11001010 | 0b11001011 | 0b11001100 | 0b11001101 | 0b11001110 | 0b11001111
            | 0b11010000 | 0b11010001 | 0b11010010 | 0b11010011 | 0b11010100 | 0b11010101 | 0b11010110 | 0b11010111
            | 0b11011000 | 0b11011001 | 0b11011010 | 0b11011011 | 0b11011100 | 0b11011101 | 0b11011110 | 0b11011111
            | 0b11100000 | 0b11100001 | 0b11100010 | 0b11100011 | 0b11100100 | 0b11100101 | 0b11100110 | 0b11100111
            | 0b11101000 | 0b11101001 | 0b11101010 | 0b11101011 | 0b11101100 | 0b11101101 | 0b11101110 | 0b11101111
            | 0b11110000 | 0b11110001 | 0b11110010 | 0b11110011 | 0b11110100 | 0b11110101 | 0b11110110 | 0b11110111
            | 0b11111000 | 0b11111001 | 0b11111010 | 0b11111011 | 0b11111100 | 0b11111101 | 0b11111110 => {
                self.entry_type = HpackEntryType::IndexedHeader;
                self.varint_decoder.set_value((b & 0x7f) as u64);
                DecodeStatus::DecodeDone
            }
            0b11111111 => {
                self.entry_type = HpackEntryType::IndexedHeader;
                self.varint_decoder.start_extended(7, db)
            }
        }
    }

    /// Only call resume if the previous call (start or resume) returned
    /// DecodeStatus::DecodeInProgress.
    pub fn resume(&mut self, db: &mut DecodeBuffer) -> DecodeStatus {
        self.varint_decoder.resume(db)
    }

    pub fn varint(&self) -> u64 {
        self.varint_decoder.value()
    }

    pub fn entry_type(&self) -> HpackEntryType {
        self.entry_type
    }
}
