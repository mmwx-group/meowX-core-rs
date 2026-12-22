// Copyright 2020 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/string_split_internal.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

// std::string_view::npos.
const NPOS: usize = usize::MAX;

// std::string_view::find for a non-empty needle.
fn find(haystack: &[u8], needle: &[u8], pos: usize) -> usize {
    if needle.len() > haystack.len() {
        return NPOS;
    }
    let mut i = pos;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            return i;
        }
        i += 1;
    }
    NPOS
}

pub(super) fn split_string_t<'a>(
    str: &'a [u8],
    delimiter: &[u8],
    whitespace: WhitespaceHandling,
    result_type: SplitResult,
) -> Vec<&'a [u8]> {
    let mut result = Vec::new();
    if str.is_empty() {
        return result;
    }

    let mut start = 0;
    while start != NPOS {
        // string_view::find_first_of uses bytes, including non-UTF-8 values.
        let mut end = start;
        while end < str.len() && !delimiter.contains(&str[end]) {
            end += 1;
        }

        let mut piece;
        if end == str.len() {
            piece = &str[start..];
            start = NPOS;
        } else {
            piece = &str[start..end];
            start = end + 1;
        }

        if whitespace == WhitespaceHandling::TrimWhitespace {
            piece = trim_string_piece_t(piece, WHITESPACE_ASCII, true, true);
        }
        if result_type == SplitResult::SplitWantAll || !piece.is_empty() {
            result.push(piece);
        }
    }
    result
}

pub(super) fn split_string_using_substr_t<'a>(
    input: &'a [u8],
    delimiter: &[u8],
    whitespace: WhitespaceHandling,
    result_type: SplitResult,
) -> Vec<&'a [u8]> {
    let mut result = Vec::new();
    if delimiter.is_empty() {
        result.push(input);
        return result;
    }

    let mut begin_index = 0;
    let mut end_index = 0;
    while end_index != NPOS {
        end_index = find(input, delimiter, begin_index);
        let mut term = if end_index == NPOS {
            &input[begin_index..]
        } else {
            &input[begin_index..end_index]
        };
        if whitespace == WhitespaceHandling::TrimWhitespace {
            term = trim_string_piece_t(term, WHITESPACE_ASCII, true, true);
        }
        if result_type == SplitResult::SplitWantAll || !term.is_empty() {
            result.push(term);
        }
        begin_index = end_index.wrapping_add(delimiter.len());
    }
    result
}
