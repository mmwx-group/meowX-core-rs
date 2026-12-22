// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/trim_string_internal.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

pub(super) fn trim_string_piece_t<'a>(
    input: &'a [u8],
    trim_chars: &[u8],
    trim_leading: bool,
    trim_trailing: bool,
) -> &'a [u8] {
    let mut begin = 0;
    if trim_leading {
        while begin < input.len() && trim_chars.contains(&input[begin]) {
            begin += 1;
        }
    }
    let mut end = input.len();
    if trim_trailing {
        while end > begin && trim_chars.contains(&input[end - 1]) {
            end -= 1;
        }
    }
    &input[begin..end]
}
