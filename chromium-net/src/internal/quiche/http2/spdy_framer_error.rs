// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/http2_frame_decoder_adapter.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use crate::internal::quiche::http2::hpack::HpackDecodingError;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SpdyState {
    #[default]
    StateError = 0,
    ReadyForFrame = 1,
    FrameComplete = 2,
    ReadingCommonHeader = 3,
    ControlFramePayload = 4,
    ReadDataFramePaddingLength = 5,
    ConsumePadding = 6,
    IgnoreRemainingPayload = 7,
    ForwardStreamFrame = 8,
    // The adapter reports the preceding states. Keep the remaining
    // SpdyState values in their original order for the visitor API.
    ControlFrameBeforeHeaderBlock = 9,
    ControlFrameHeaderBlock = 10,
    GoAwayFramePayload = 11,
    SettingsFrameHeader = 12,
    SettingsFramePayload = 13,
    AltSvcFramePayload = 14,
    ExtensionFramePayload = 15,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FramerError {
    #[default]
    NoError = 0,
    InvalidStreamID = 1,
    InvalidControlFrame = 2,
    ControlPayloadTooLarge = 3,
    DecompressFailure = 4,
    InvalidPadding = 5,
    InvalidDataFrameFlags = 6,
    UnexpectedFrame = 7,
    InternalFramerError = 8,
    InvalidControlFrameSize = 9,
    OversizedPayload = 10,
    HpackIndexVarintError = 11,
    HpackNameLengthVarintError = 12,
    HpackValueLengthVarintError = 13,
    HpackNameTooLong = 14,
    HpackValueTooLong = 15,
    HpackNameHuffmanError = 16,
    HpackValueHuffmanError = 17,
    HpackMissingDynamicTableSizeUpdate = 18,
    HpackInvalidIndex = 19,
    HpackInvalidNameIndex = 20,
    HpackDynamicTableSizeUpdateNotAllowed = 21,
    HpackInitialDynamicTableSizeUpdateIsAboveLowWaterMark = 22,
    HpackDynamicTableSizeUpdateIsAboveAcknowledgedSetting = 23,
    HpackTruncatedBlock = 24,
    HpackFragmentTooLong = 25,
    HpackCompressedHeaderSizeExceedsLimit = 26,
    StopProcessing = 27,
    LastError = 28,
}

pub(super) fn hpack_decoding_error_to_spdy_framer_error(err: HpackDecodingError) -> FramerError {
    // HpackDecodingError is a closed enum here, so the DECOMPRESS_FAILURE
    // default of the C++ switch has no value left to map.
    match err {
        HpackDecodingError::Ok => FramerError::NoError,
        HpackDecodingError::IndexVarintError => FramerError::HpackIndexVarintError,
        HpackDecodingError::NameLengthVarintError => FramerError::HpackNameLengthVarintError,
        HpackDecodingError::ValueLengthVarintError => FramerError::HpackValueLengthVarintError,
        HpackDecodingError::NameTooLong => FramerError::HpackNameTooLong,
        HpackDecodingError::ValueTooLong => FramerError::HpackValueTooLong,
        HpackDecodingError::NameHuffmanError => FramerError::HpackNameHuffmanError,
        HpackDecodingError::ValueHuffmanError => FramerError::HpackValueHuffmanError,
        HpackDecodingError::MissingDynamicTableSizeUpdate => {
            FramerError::HpackMissingDynamicTableSizeUpdate
        }
        HpackDecodingError::InvalidIndex => FramerError::HpackInvalidIndex,
        HpackDecodingError::InvalidNameIndex => FramerError::HpackInvalidNameIndex,
        HpackDecodingError::DynamicTableSizeUpdateNotAllowed => {
            FramerError::HpackDynamicTableSizeUpdateNotAllowed
        }
        HpackDecodingError::InitialDynamicTableSizeUpdateIsAboveLowWaterMark => {
            FramerError::HpackInitialDynamicTableSizeUpdateIsAboveLowWaterMark
        }
        HpackDecodingError::DynamicTableSizeUpdateIsAboveAcknowledgedSetting => {
            FramerError::HpackDynamicTableSizeUpdateIsAboveAcknowledgedSetting
        }
        HpackDecodingError::TruncatedBlock => FramerError::HpackTruncatedBlock,
        HpackDecodingError::FragmentTooLong => FramerError::HpackFragmentTooLong,
        HpackDecodingError::CompressedHeaderSizeExceedsLimit => {
            FramerError::HpackCompressedHeaderSizeExceedsLimit
        }
    }
}

impl FramerError {
    /// Http2DecoderAdapter::SpdyFramerErrorToString.
    pub fn error(self) -> &'static str {
        match self {
            FramerError::NoError => "NO_ERROR",
            FramerError::InvalidStreamID => "INVALID_STREAM_ID",
            FramerError::InvalidControlFrame => "INVALID_CONTROL_FRAME",
            FramerError::ControlPayloadTooLarge => "CONTROL_PAYLOAD_TOO_LARGE",
            FramerError::DecompressFailure => "DECOMPRESS_FAILURE",
            FramerError::InvalidPadding => "INVALID_PADDING",
            FramerError::InvalidDataFrameFlags => "INVALID_DATA_FRAME_FLAGS",
            FramerError::UnexpectedFrame => "UNEXPECTED_FRAME",
            FramerError::InternalFramerError => "INTERNAL_FRAMER_ERROR",
            FramerError::InvalidControlFrameSize => "INVALID_CONTROL_FRAME_SIZE",
            FramerError::OversizedPayload => "OVERSIZED_PAYLOAD",
            FramerError::HpackIndexVarintError => "HPACK_INDEX_VARINT_ERROR",
            FramerError::HpackNameLengthVarintError => "HPACK_NAME_LENGTH_VARINT_ERROR",
            FramerError::HpackValueLengthVarintError => "HPACK_VALUE_LENGTH_VARINT_ERROR",
            FramerError::HpackNameTooLong => "HPACK_NAME_TOO_LONG",
            FramerError::HpackValueTooLong => "HPACK_VALUE_TOO_LONG",
            FramerError::HpackNameHuffmanError => "HPACK_NAME_HUFFMAN_ERROR",
            FramerError::HpackValueHuffmanError => "HPACK_VALUE_HUFFMAN_ERROR",
            FramerError::HpackMissingDynamicTableSizeUpdate => {
                "HPACK_MISSING_DYNAMIC_TABLE_SIZE_UPDATE"
            }
            FramerError::HpackInvalidIndex => "HPACK_INVALID_INDEX",
            FramerError::HpackInvalidNameIndex => "HPACK_INVALID_NAME_INDEX",
            FramerError::HpackDynamicTableSizeUpdateNotAllowed => {
                "HPACK_DYNAMIC_TABLE_SIZE_UPDATE_NOT_ALLOWED"
            }
            FramerError::HpackInitialDynamicTableSizeUpdateIsAboveLowWaterMark => {
                "HPACK_INITIAL_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_LOW_WATER_MARK"
            }
            FramerError::HpackDynamicTableSizeUpdateIsAboveAcknowledgedSetting => {
                "HPACK_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_ACKNOWLEDGED_SETTING"
            }
            FramerError::HpackTruncatedBlock => "HPACK_TRUNCATED_BLOCK",
            FramerError::HpackFragmentTooLong => "HPACK_FRAGMENT_TOO_LONG",
            FramerError::HpackCompressedHeaderSizeExceedsLimit => {
                "HPACK_COMPRESSED_HEADER_SIZE_EXCEEDS_LIMIT"
            }
            FramerError::StopProcessing => "STOP_PROCESSING",
            FramerError::LastError => "UNKNOWN_ERROR",
        }
    }
}

impl std::fmt::Display for FramerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.error())
    }
}

impl std::error::Error for FramerError {}
