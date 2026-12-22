// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/spdy_utils.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::super::qpack::QuicHeaderList;
use crate::internal::quiche::common::{contains_upper_case, is_all_digits, simple_atoi, HttpHeaderBlock};

/// Content-Length is parsed as uint64_t, then stored in int64_t by
/// SpdyUtils. The negative initial sentinel is significant for duplicates.
pub fn extract_content_length_from_headers(content_length: &mut i64, headers: &HttpHeaderBlock) -> bool {
    let Some(it) = headers.find(b"content-length") else {
        return false;
    };
    for value in it.value().split(|&c| c == 0) {
        let mut new_value = 0u64;
        if !simple_atoi(value, &mut new_value) || !is_all_digits(value) {
            return false;
        }
        if *content_length < 0 {
            *content_length = new_value as i64;
            continue;
        }
        if new_value != *content_length as u64 {
            return false;
        }
    }
    true
}

pub fn copy_and_validate_headers(
    header_list: &QuicHeaderList,
    content_length: &mut i64,
    headers: &mut HttpHeaderBlock,
) -> bool {
    for p in &header_list.headers {
        let name = &p.name;
        if name.is_empty() {
            return false;
        }
        if contains_upper_case(name) {
            return false;
        }
        headers.append_value_or_add_header(name, &p.value);
    }
    if headers.contains(b"content-length") && !extract_content_length_from_headers(content_length, headers) {
        return false;
    }
    true
}

/// IETF QUIC does not expect the legacy final-offset header.
pub fn copy_and_validate_trailers(header_list: &QuicHeaderList, trailers: &mut HttpHeaderBlock) -> bool {
    for p in &header_list.headers {
        let name = &p.name;
        if name.is_empty() || name[0] == b':' {
            return false;
        }
        if contains_upper_case(name) {
            return false;
        }
        trailers.append_value_or_add_header(name, &p.value);
    }
    true
}
