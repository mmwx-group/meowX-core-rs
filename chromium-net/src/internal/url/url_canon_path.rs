// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_path.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) const PATH_PASS: u8 = 0;
pub(super) const PATH_SPECIAL: u8 = 1;
pub(super) const PATH_ESCAPE_BIT: u8 = 2;
pub(super) const PATH_ESCAPE: u8 = PATH_SPECIAL | PATH_ESCAPE_BIT;

#[rustfmt::skip]
pub(super) static PATH_CHAR_LOOKUP: [u8; 256] = [
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0x00
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0x10
    PATH_ESCAPE, PATH_PASS, PATH_ESCAPE, PATH_ESCAPE, PATH_PASS, PATH_ESCAPE, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_SPECIAL, PATH_PASS, // 0x20
    PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_ESCAPE, PATH_PASS, PATH_ESCAPE, PATH_ESCAPE, // 0x30
    PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, // 0x40
    PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_ESCAPE, PATH_PASS, PATH_ESCAPE, PATH_PASS, // 0x50
    PATH_ESCAPE, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, // 0x60
    PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_PASS, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_PASS, PATH_ESCAPE, // 0x70
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0x80
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0x90
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0xa0
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0xb0
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0xc0
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0xd0
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0xe0
    PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, PATH_ESCAPE, // 0xf0
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DotDisposition {
    NotADirectory,
    DirectoryCur,
    DirectoryUp,
}

// `s` is what follows a dot. Returns what the dot is, and for a directory
// the number of characters of the separator or the second dot.
pub(super) fn classify_after_dot(s: &[u8]) -> (DotDisposition, usize) {
    if s.is_empty() {
        return (DotDisposition::DirectoryCur, 0);
    }
    if is_slash_or_backslash(s[0]) {
        return (DotDisposition::DirectoryCur, 1);
    }
    let n = is_dot(s);
    if n > 0 {
        if s.len() == n {
            return (DotDisposition::DirectoryUp, n);
        }
        if is_slash_or_backslash(s[n]) {
            return (DotDisposition::DirectoryUp, n + 1);
        }
    }
    (DotDisposition::NotADirectory, 0)
}

pub(super) fn back_up_to_previous_slash(path_begin_in_output: usize, output: &mut CanonOutput) {
    let mut i = output.len() - 1;
    if i == path_begin_in_output {
        return;
    }
    i -= 1;
    while output[i] != b'/' && i > path_begin_in_output {
        i -= 1;
    }
    output.truncate(i + 1);
}

pub(super) fn do_partial_path_internal(
    path: Option<&[u8]>,
    path_begin_in_output: usize,
    canon_mode: ParserMode,
    output: &mut CanonOutput,
) -> bool {
    let path_value = match path {
        Some(path_value) if !path_value.is_empty() => path_value,
        _ => return true,
    };
    let mut i = 0;
    while i < path_value.len() {
        let out_ch = path_value[i];
        let flags = PATH_CHAR_LOOKUP[out_ch as usize];
        if flags & PATH_SPECIAL != 0 {
            let dot_len = is_dot(&path_value[i..]);
            if dot_len > 0 {
                if output.len() > path_begin_in_output && output[output.len() - 1] == b'/' {
                    let (disposition, consumed_len) =
                        classify_after_dot(&path_value[i + dot_len..]);
                    match disposition {
                        DotDisposition::NotADirectory => {
                            // kPreservePercentEncodedDotInPath is enabled.
                            if dot_len == 3 {
                                output.push_back(b'%');
                                output.push_back(b'2');
                                output.push_back(path_value[i + 2]);
                            } else {
                                output.push_back(b'.');
                            }
                            i += dot_len - 1;
                        }
                        DotDisposition::DirectoryCur => {
                            i += dot_len + consumed_len - 1;
                        }
                        DotDisposition::DirectoryUp => {
                            back_up_to_previous_slash(path_begin_in_output, output);
                            i += dot_len + consumed_len - 1;
                        }
                    }
                } else {
                    if dot_len == 3 {
                        output.push_back(b'%');
                        output.push_back(b'2');
                        output.push_back(path_value[i + 2]);
                    } else {
                        output.push_back(b'.');
                    }
                    i += dot_len - 1;
                }
            } else if out_ch == b'\\' {
                if canon_mode == ParserMode::SpecialURL {
                    output.push_back(b'/');
                } else {
                    output.push_back(out_ch);
                }
            } else if out_ch == b'%' {
                if decode_escaped(path_value, &mut i).is_some() {
                    output.push_back(b'%');
                    output.push_back(path_value[i - 1]);
                    output.push_back(path_value[i]);
                } else {
                    output.push_back(b'%');
                }
            } else if flags & PATH_ESCAPE_BIT != 0 {
                append_escaped_char(&mut output.0, out_ch);
            }
        } else {
            output.push_back(out_ch);
        }
        i += 1;
    }
    true
}

pub(super) fn do_path(
    path: Option<&[u8]>,
    canon_mode: ParserMode,
    output: &mut CanonOutput,
    out_path: &mut Component,
) -> bool {
    let mut success = true;
    out_path.begin = output.len() as i32;
    match path {
        Some(path_value) if !path_value.is_empty() => {
            let has_leading_slash = path_value[0] == b'/'
                || (canon_mode == ParserMode::SpecialURL && path_value[0] == b'\\');
            if !has_leading_slash {
                output.push_back(b'/');
            }
            success = do_partial_path_internal(path, out_path.begin as usize, canon_mode, output);
        }
        _ => {
            if canon_mode == ParserMode::SpecialURL {
                output.push_back(b'/');
            }
        }
    }
    out_path.len = output.len() as i32 - out_path.begin;
    success
}
