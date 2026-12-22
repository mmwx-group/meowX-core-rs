// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/http/http_header_storage.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

/// write_fragments returns the bytes owned by HeaderValue. The reservation
/// matches the exact capacity requested from the arena by WriteFragments.
pub(super) fn write_fragments(fragments: &[Vec<u8>], separator: &[u8]) -> Vec<u8> {
    if fragments.is_empty() {
        return Vec::new();
    }
    let mut total_size = separator.len() * (fragments.len() - 1);
    for fragment in fragments {
        total_size += fragment.len();
    }

    let mut dst = Vec::with_capacity(total_size);
    join(&mut dst, fragments, separator);
    dst
}

pub(super) fn join(dst: &mut Vec<u8>, fragments: &[Vec<u8>], separator: &[u8]) -> usize {
    if fragments.is_empty() {
        return 0;
    }
    let original_dst = dst.len();
    dst.extend_from_slice(&fragments[0]);
    for fragment in &fragments[1..] {
        dst.extend_from_slice(separator);
        dst.extend_from_slice(fragment);
    }
    dst.len() - original_dst
}
