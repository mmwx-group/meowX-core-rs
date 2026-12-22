// Copyright 2017 The Abseil Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Rust translation of the Base64 routines used by StructuredHeaderParser in
// src/third_party/abseil-cpp/absl/strings/escaping.cc, NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492). Abseil revision 1c84143fb79e6041f3e0596df51c3ae7d7e46a8a.

use super::*;

// Go's math.MaxInt: slice lengths are signed there, as are Rust allocation sizes.
const MAX_INT: usize = isize::MAX as usize;

/// Returns the number of bytes written to `dest`, or 0 when it is too small.
pub(super) fn base64_escape_internal(
    src: &[u8],
    dest: &mut [u8],
    base64: &[u8],
    do_padding: bool,
) -> usize {
    const PAD64: u8 = b'=';
    if src.len() > (MAX_INT - 1) / 4 * 3
        || (src.len() as u64).wrapping_mul(4) > (dest.len() as u64).wrapping_mul(3)
    {
        return 0;
    }
    // cur_dest and cur_src are the offsets of the unwritten and unread tails.
    let (mut cur_dest, mut cur_src) = (0usize, 0usize);
    while src.len() - cur_src > 3 {
        // big_endian::Load32(cur_src) >> 8.
        let mut r#in = ((src[cur_src] as u32) << 16)
            | ((src[cur_src + 1] as u32) << 8)
            | (src[cur_src + 2] as u32);
        dest[cur_dest] = base64[(r#in >> 18) as usize];
        r#in &= 0x3ffff;
        dest[cur_dest + 1] = base64[(r#in >> 12) as usize];
        r#in &= 0xfff;
        dest[cur_dest + 2] = base64[(r#in >> 6) as usize];
        r#in &= 0x3f;
        dest[cur_dest + 3] = base64[r#in as usize];
        cur_dest += 4;
        cur_src += 3;
    }

    match src.len() - cur_src {
        0 => {}
        1 => {
            if dest.len() - cur_dest < 2 {
                return 0;
            }
            let mut r#in = src[cur_src] as u32;
            dest[cur_dest] = base64[(r#in >> 2) as usize];
            r#in &= 0x3;
            dest[cur_dest + 1] = base64[(r#in << 4) as usize];
            cur_dest += 2;
            if do_padding {
                if dest.len() - cur_dest < 2 {
                    return 0;
                }
                dest[cur_dest] = PAD64;
                dest[cur_dest + 1] = PAD64;
                cur_dest += 2;
            }
        }
        2 => {
            if dest.len() - cur_dest < 3 {
                return 0;
            }
            let mut r#in = ((src[cur_src] as u32) << 8) | (src[cur_src + 1] as u32);
            dest[cur_dest] = base64[(r#in >> 10) as usize];
            r#in &= 0x3ff;
            dest[cur_dest + 1] = base64[(r#in >> 4) as usize];
            r#in &= 0xf;
            dest[cur_dest + 2] = base64[(r#in << 2) as usize];
            cur_dest += 3;
            if do_padding {
                if dest.len() - cur_dest < 1 {
                    return 0;
                }
                dest[cur_dest] = PAD64;
                cur_dest += 1;
            }
        }
        3 => {
            if dest.len() - cur_dest < 4 {
                return 0;
            }
            let mut r#in = ((src[cur_src] as u32) << 16)
                | ((src[cur_src + 1] as u32) << 8)
                | (src[cur_src + 2] as u32);
            dest[cur_dest] = base64[(r#in >> 18) as usize];
            r#in &= 0x3ffff;
            dest[cur_dest + 1] = base64[(r#in >> 12) as usize];
            r#in &= 0xfff;
            dest[cur_dest + 2] = base64[(r#in >> 6) as usize];
            r#in &= 0x3f;
            dest[cur_dest + 3] = base64[r#in as usize];
            cur_dest += 4;
        }
        _ => {}
    }
    cur_dest
}

/// strings_internal::CalculateBase64EscapedLenInternal in
/// third_party/abseil-cpp/absl/strings/internal/escaping.cc.
/// Sizes that cannot fit an allocation are rejected with None (-1 in Go).
pub(super) fn calculate_base64_escaped_len_internal(
    input_len: usize,
    do_padding: bool,
) -> Option<usize> {
    const MAX_SIZE: usize = (MAX_INT - 1) / 4 * 3;
    if input_len > MAX_SIZE {
        return None;
    }
    let mut length = input_len / 3 * 4;
    if input_len % 3 == 0 {
        return Some(length);
    } else if input_len % 3 == 1 {
        length += 2;
        if do_padding {
            length += 2;
        }
    } else {
        length += 3;
        if do_padding {
            length += 1;
        }
    }
    Some(length)
}

pub(super) fn base64_escape_to_string_internal(
    src: &[u8],
    do_padding: bool,
    base64_chars: &[u8],
) -> Vec<u8> {
    let Some(calc_escaped_size) = calculate_base64_escaped_len_internal(src.len(), do_padding)
    else {
        return Vec::new();
    };
    let mut escaped = vec![0u8; calc_escaped_size];
    let escaped_len = base64_escape_internal(src, &mut escaped, base64_chars, do_padding);
    escaped.truncate(escaped_len);
    escaped
}

/// Base64UnescapeInternal, for the overload with a destination buffer.
/// The bulk loop handles complete groups. On the first non-alphabet byte,
/// GET_INPUT retains the partial group's state for the tail loop.
///
/// Returns the decoded length, or None for invalid input or a short `dest`.
pub(super) fn base64_unescape_internal(
    src: &[u8],
    dest: &mut [u8],
    unbase64: &[i8; 256],
) -> Option<usize> {
    const PAD64_EQUALS: u8 = b'=';
    const PAD64_DOT: u8 = b'.';
    let mut dest_idx = 0usize;
    let mut decode: i8 = 0;
    let mut state = 0usize;
    let mut ch: u8 = 0;
    let mut temp: u32 = 0;
    let mut pos = 0usize;

    'bulk: while src.len() - pos >= 4 {
        let mut slow = src[pos] == 0 || src[pos + 1] == 0 || src[pos + 2] == 0;
        if !slow {
            temp = ((unbase64[src[pos] as usize] as u32) << 18)
                | ((unbase64[src[pos + 1] as usize] as u32) << 12)
                | ((unbase64[src[pos + 2] as usize] as u32) << 6)
                | (unbase64[src[pos + 3] as usize] as u32);
            slow = (temp & 0x80000000) != 0;
        }
        if slow {
            temp = 0;
            let mut remain = 4usize;
            while remain > 0 {
                ch = src[pos];
                pos += 1;
                decode = unbase64[ch as usize];
                if decode < 0 {
                    if ascii_is_space(ch) && src.len() - pos >= remain {
                        continue;
                    }
                    state = 4 - remain;
                    break 'bulk;
                }
                temp = (temp << 6) | (decode as u32);
                remain -= 1;
            }
        } else {
            pos += 4;
        }
        if dest_idx + 3 > dest.len() {
            return None;
        }
        dest[dest_idx + 2] = temp as u8;
        temp >>= 8;
        dest[dest_idx + 1] = temp as u8;
        temp >>= 8;
        dest[dest_idx] = temp as u8;
        dest_idx += 3;
    }

    if decode < 0 && ch != PAD64_EQUALS && ch != PAD64_DOT && !ascii_is_space(ch) {
        return None;
    }
    if ch == PAD64_EQUALS || ch == PAD64_DOT {
        pos -= 1;
    } else {
        while pos < src.len() {
            ch = src[pos];
            pos += 1;
            decode = unbase64[ch as usize];
            if decode < 0 {
                if ascii_is_space(ch) {
                    continue;
                } else if ch == PAD64_EQUALS || ch == PAD64_DOT {
                    pos -= 1;
                    break;
                }
                return None;
            }
            temp = (temp << 6) | (decode as u32);
            state += 1;
            if state == 4 {
                if dest_idx + 3 > dest.len() {
                    return None;
                }
                dest[dest_idx + 2] = temp as u8;
                temp >>= 8;
                dest[dest_idx + 1] = temp as u8;
                temp >>= 8;
                dest[dest_idx] = temp as u8;
                dest_idx += 3;
                state = 0;
                temp = 0;
            }
        }
    }

    let mut expected_equals = 0;
    match state {
        0 => {}
        1 => return None,
        2 => {
            if dest_idx + 1 > dest.len() {
                return None;
            }
            temp >>= 4;
            dest[dest_idx] = temp as u8;
            dest_idx += 1;
            expected_equals = 2;
        }
        3 => {
            if dest_idx + 2 > dest.len() {
                return None;
            }
            temp >>= 2;
            dest[dest_idx + 1] = temp as u8;
            temp >>= 8;
            dest[dest_idx] = temp as u8;
            dest_idx += 2;
            expected_equals = 1;
        }
        _ => {}
    }

    let mut equals = 0;
    while pos < src.len() {
        if src[pos] == PAD64_EQUALS || src[pos] == PAD64_DOT {
            equals += 1;
        } else if !ascii_is_space(src[pos]) {
            return None;
        }
        pos += 1;
    }
    let ok = equals == 0 || equals == expected_equals;
    if ok {
        return Some(dest_idx);
    }
    None
}

pub(super) fn base64_unescape_to_string_internal(
    src: &[u8],
    unbase64: &[i8; 256],
) -> Option<ByteSequence> {
    let dest_len = 3 * (src.len() / 4) + src.len() % 4;
    let mut dest = vec![0u8; dest_len];
    let length = base64_unescape_internal(src, &mut dest, unbase64)?;
    dest.truncate(length);
    Some(ByteSequence(dest))
}

pub(super) fn base64_unescape(src: &[u8]) -> Option<ByteSequence> {
    base64_unescape_to_string_internal(src, &UN_BASE64)
}

pub(super) fn base64_escape(src: &ByteSequence) -> Vec<u8> {
    base64_escape_to_string_internal(&src.0, true, BASE64_ALPHABET)
}
