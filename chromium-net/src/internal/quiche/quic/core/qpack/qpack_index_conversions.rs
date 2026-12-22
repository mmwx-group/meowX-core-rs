// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_index_conversions.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

pub fn absolute_index_to_encoder_stream_relative_index(absolute_index: u64, inserted_entry_count: u64) -> u64 {
    inserted_entry_count - absolute_index - 1
}

pub fn absolute_index_to_request_stream_relative_index(absolute_index: u64, base: u64) -> u64 {
    base - absolute_index - 1
}

pub fn encoder_stream_relative_index_to_absolute_index(
    relative_index: u64,
    inserted_entry_count: u64,
    absolute_index: &mut u64,
) -> bool {
    if relative_index >= inserted_entry_count {
        return false;
    }
    *absolute_index = inserted_entry_count - relative_index - 1;
    true
}

pub fn request_stream_relative_index_to_absolute_index(
    relative_index: u64,
    base: u64,
    absolute_index: &mut u64,
) -> bool {
    if relative_index >= base {
        return false;
    }
    *absolute_index = base - relative_index - 1;
    true
}

pub fn post_base_index_to_absolute_index(post_base_index: u64, base: u64, absolute_index: &mut u64) -> bool {
    if post_base_index >= u64::MAX - base {
        return false;
    }
    *absolute_index = base + post_base_index;
    true
}
