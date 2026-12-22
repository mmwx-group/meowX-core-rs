// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_parse_internal.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

pub(super) fn is_slash_or_backslash(ch: u8) -> bool {
    ch == b'/' || ch == b'\\'
}

pub(super) fn should_trim_from_url(ch: u8) -> bool {
    ch <= b' '
}

// GURL's string constructor and Resolve both use trim_path_end=true.
pub(super) fn trim_url(spec: &[u8]) -> (i32, i32) {
    let mut begin: i32 = 0;
    let mut end = spec.len() as i32;
    while begin < end && should_trim_from_url(spec[begin as usize]) {
        begin += 1;
    }
    while begin < end && should_trim_from_url(spec[end as usize - 1]) {
        end -= 1;
    }
    (begin, end)
}

pub(super) fn count_consecutive_slashes_or_backslashes(str: &[u8], begin_offset: i32) -> i32 {
    let mut begin_offset = begin_offset;
    let mut count = 0;
    while (begin_offset as usize) < str.len() && is_slash_or_backslash(str[begin_offset as usize]) {
        begin_offset += 1;
        count += 1;
    }
    count
}

pub(super) fn is_slash(ch: u8) -> bool {
    ch == b'/'
}

pub(super) fn count_consecutive_slashes(str: &[u8], begin_offset: i32) -> i32 {
    let mut count = 0;
    while ((begin_offset + count) as usize) < str.len()
        && is_slash(str[(begin_offset + count) as usize])
    {
        count += 1;
    }
    count
}
