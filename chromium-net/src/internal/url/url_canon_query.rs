// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_query.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

// GURL supplies no CharsetConverter.
pub(super) fn do_convert_to_query_encoding(input: &[u8], output: &mut CanonOutput) {
    do_append_string_of_type(input, CHAR_QUERY, output);
}

pub(super) fn do_canonicalize_query(
    input: Option<&[u8]>,
    output: &mut CanonOutput,
    out_query: &mut Component,
) {
    let Some(input_value) = input else {
        out_query.reset();
        return;
    };
    output.push_back(b'?');
    out_query.begin = output.len() as i32;
    do_convert_to_query_encoding(input_value, output);
    out_query.len = output.len() as i32 - out_query.begin;
}
