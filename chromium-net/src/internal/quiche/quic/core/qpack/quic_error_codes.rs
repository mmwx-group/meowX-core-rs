// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_error_codes.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ErrorCode(pub u32);

pub const INTERNAL_ERROR: ErrorCode = ErrorCode(1);
pub const DECOMPRESSION_FAILED: ErrorCode = ErrorCode(126);
pub const ENCODER_STREAM_INTEGER_TOO_LARGE: ErrorCode = ErrorCode(174);
pub const ENCODER_STREAM_STRING_LITERAL_TOO_LONG: ErrorCode = ErrorCode(175);
pub const ENCODER_STREAM_HUFFMAN_ENCODING_ERROR: ErrorCode = ErrorCode(176);
pub const ENCODER_STREAM_INVALID_STATIC_ENTRY: ErrorCode = ErrorCode(177);
pub const ENCODER_STREAM_ERROR_INSERTING_STATIC: ErrorCode = ErrorCode(178);
pub const ENCODER_STREAM_INSERTION_INVALID_RELATIVE_INDEX: ErrorCode = ErrorCode(179);
pub const ENCODER_STREAM_INSERTION_DYNAMIC_ENTRY_NOT_FOUND: ErrorCode = ErrorCode(180);
pub const ENCODER_STREAM_ERROR_INSERTING_DYNAMIC: ErrorCode = ErrorCode(181);
pub const ENCODER_STREAM_ERROR_INSERTING_LITERAL: ErrorCode = ErrorCode(182);
pub const ENCODER_STREAM_DUPLICATE_INVALID_RELATIVE_INDEX: ErrorCode = ErrorCode(183);
pub const ENCODER_STREAM_DUPLICATE_DYNAMIC_ENTRY_NOT_FOUND: ErrorCode = ErrorCode(184);
pub const ENCODER_STREAM_SET_DYNAMIC_TABLE_CAPACITY: ErrorCode = ErrorCode(185);
pub const DECODER_STREAM_INTEGER_TOO_LARGE: ErrorCode = ErrorCode(186);
pub const DECODER_STREAM_INVALID_ZERO_INCREMENT: ErrorCode = ErrorCode(187);
pub const DECODER_STREAM_INCREMENT_OVERFLOW: ErrorCode = ErrorCode(188);
pub const DECODER_STREAM_IMPOSSIBLE_INSERT_COUNT: ErrorCode = ErrorCode(189);
pub const DECODER_STREAM_INCORRECT_ACKNOWLEDGEMENT: ErrorCode = ErrorCode(190);
