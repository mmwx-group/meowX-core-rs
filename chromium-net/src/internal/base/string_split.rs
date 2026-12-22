// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/string_split.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhitespaceHandling {
    KeepWhitespace,
    TrimWhitespace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitResult {
    SplitWantAll,
    SplitWantNonempty,
}

/// SplitStringPiece treats each byte in separators as a delimiter.
pub fn split_string_piece<'a>(
    input: &'a [u8],
    separators: &[u8],
    whitespace: WhitespaceHandling,
    result_type: SplitResult,
) -> Vec<&'a [u8]> {
    split_string_t(input, separators, whitespace, result_type)
}

/// SplitStringPieceUsingSubstr matches the entire delimiter.
pub fn split_string_piece_using_substr<'a>(
    input: &'a [u8],
    delimiter: &[u8],
    whitespace: WhitespaceHandling,
    result_type: SplitResult,
) -> Vec<&'a [u8]> {
    split_string_using_substr_t(input, delimiter, whitespace, result_type)
}
