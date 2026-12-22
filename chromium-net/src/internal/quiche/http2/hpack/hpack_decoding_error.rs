// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_decoding_error.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HpackDecodingError {
    /// No error detected so far.
    #[default]
    Ok = 0,
    /// Varint beyond implementation limit.
    IndexVarintError = 1,
    /// Name length varint beyond implementation limit.
    NameLengthVarintError = 2,
    /// Value length varint beyond implementation limit.
    ValueLengthVarintError = 3,
    /// Name length exceeds buffer limit.
    NameTooLong = 4,
    /// Value length exceeds buffer limit.
    ValueTooLong = 5,
    /// Name Huffman encoding error.
    NameHuffmanError = 6,
    /// Value Huffman encoding error.
    ValueHuffmanError = 7,
    /// Next instruction should have been a dynamic table size update.
    MissingDynamicTableSizeUpdate = 8,
    /// Invalid index in indexed header field representation.
    InvalidIndex = 9,
    /// Invalid index in literal header field with indexed name representation.
    InvalidNameIndex = 10,
    /// Dynamic table size update not allowed.
    DynamicTableSizeUpdateNotAllowed = 11,
    /// Initial dynamic table size update is above low water mark.
    InitialDynamicTableSizeUpdateIsAboveLowWaterMark = 12,
    /// Dynamic table size update is above acknowledged setting.
    DynamicTableSizeUpdateIsAboveAcknowledgedSetting = 13,
    /// HPACK block ends in the middle of an instruction.
    TruncatedBlock = 14,
    /// Incoming data fragment exceeds buffer limit.
    FragmentTooLong = 15,
    /// Total compressed HPACK data size exceeds limit.
    CompressedHeaderSizeExceedsLimit = 16,
}

impl HpackDecodingError {
    /// HpackDecodingErrorToString. The enum is closed, so the Go fallback
    /// string for an out-of-range value has no counterpart.
    pub fn error(self) -> &'static str {
        match self {
            HpackDecodingError::Ok => "No error detected",
            HpackDecodingError::IndexVarintError => "Index varint beyond implementation limit",
            HpackDecodingError::NameLengthVarintError => {
                "Name length varint beyond implementation limit"
            }
            HpackDecodingError::ValueLengthVarintError => {
                "Value length varint beyond implementation limit"
            }
            HpackDecodingError::NameTooLong => "Name length exceeds buffer limit",
            HpackDecodingError::ValueTooLong => "Value length exceeds buffer limit",
            HpackDecodingError::NameHuffmanError => "Name Huffman encoding error",
            HpackDecodingError::ValueHuffmanError => "Value Huffman encoding error",
            HpackDecodingError::MissingDynamicTableSizeUpdate => {
                "Missing dynamic table size update"
            }
            HpackDecodingError::InvalidIndex => {
                "Invalid index in indexed header field representation"
            }
            HpackDecodingError::InvalidNameIndex => {
                "Invalid index in literal header field with indexed name representation"
            }
            HpackDecodingError::DynamicTableSizeUpdateNotAllowed => {
                "Dynamic table size update not allowed"
            }
            HpackDecodingError::InitialDynamicTableSizeUpdateIsAboveLowWaterMark => {
                "Initial dynamic table size update is above low water mark"
            }
            HpackDecodingError::DynamicTableSizeUpdateIsAboveAcknowledgedSetting => {
                "Dynamic table size update is above acknowledged setting"
            }
            HpackDecodingError::TruncatedBlock => "Block ends in the middle of an instruction",
            HpackDecodingError::FragmentTooLong => "Incoming data fragment exceeds buffer limit",
            HpackDecodingError::CompressedHeaderSizeExceedsLimit => {
                "Total compressed HPACK data size exceeds limit"
            }
        }
    }
}

impl std::fmt::Display for HpackDecodingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.error())
    }
}
