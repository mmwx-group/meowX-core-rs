// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/join_string_internal.h and base/strings/string_util.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// JoinString is JoinStringT for a span of byte strings.
pub fn join_string(parts: &[&[u8]], sep: &[u8]) -> Vec<u8> {
    if parts.is_empty() {
        return Vec::new();
    }
    let mut total_size = (parts.len() - 1) * sep.len();
    for part in parts {
        total_size += part.len();
    }
    let mut result = Vec::with_capacity(total_size);
    let mut first = true;
    for part in parts {
        if !first {
            result.extend_from_slice(sep);
        }
        result.extend_from_slice(part);
        first = false;
    }
    result
}
