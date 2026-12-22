// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/strcat.cc and base/strings/strcat_internal.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// StrCat is StrCatT for a span of byte string views.
pub fn str_cat(pieces: &[&[u8]]) -> Vec<u8> {
    let mut result = Vec::new();
    str_append_t(&mut result, pieces);
    result
}

pub(super) fn str_append_t(dest: &mut Vec<u8>, pieces: &[&[u8]]) {
    let initial_size = dest.len();
    let mut total_size = initial_size;
    for str in pieces {
        total_size += str.len();
    }
    // reserve makes room for the additional bytes. extend_from_slice copies
    // directly after the existing prefix, like resize_and_overwrite's
    // write_it.
    dest.reserve(total_size - initial_size);
    for str in pieces {
        dest.extend_from_slice(str);
    }
}

pub fn str_append(dest: &mut Vec<u8>, pieces: &[&[u8]]) {
    str_append_t(dest, pieces)
}
