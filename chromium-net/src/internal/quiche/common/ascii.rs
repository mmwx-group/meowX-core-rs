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
// Rust translation of third_party/abseil-cpp/absl/strings/ascii.{h,cc}
// in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492). Only the
// ToUpper=false specialization is used for HTTP field names.

// kPropertyBits from ascii.cc, reduced to the two classes used here:
// 0x01 alpha, 0x08 space (\t \n \v \f \r and ' ').
pub(super) fn ascii_is_alpha(c: u8) -> bool {
    c.is_ascii_alphabetic()
}
pub(super) fn ascii_is_space(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ')
}
pub(super) fn ascii_is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}
pub(super) fn ascii_is_print(c: u8) -> bool {
    (32..127).contains(&c)
}
pub(super) fn ascii_is_upper(c: u8) -> bool {
    c.is_ascii_uppercase()
}
pub(super) fn ascii_is_lower(c: u8) -> bool {
    c.is_ascii_lowercase()
}

pub(super) fn ascii_in_az_range(c: u8) -> bool {
    const SCHAR_MIN: i32 = -128;
    const SUB: u8 = (b'A' as i32 - SCHAR_MIN) as u8;
    const THRESHOLD: i8 = (SCHAR_MIN + 26) as i8;
    let u = c.wrapping_sub(SUB);
    (u as i8) < THRESHOLD
}

pub(super) fn ascii_in_az_range_naive(c: u8) -> bool {
    const A: u8 = b'A';
    const Z: u8 = b'Z';
    A <= c && c <= Z
}

pub(super) fn ascii_str_case_fold_impl(dst: &mut [u8], src: &[u8], naive: bool) {
    const ASCII_CASE_BIT_FLIP: u8 = b'a' ^ b'A';
    for i in 0..src.len() {
        let mut v = src[i];
        if naive {
            if ascii_in_az_range_naive(v) {
                v ^= ASCII_CASE_BIT_FLIP;
            }
        } else if ascii_in_az_range(v) {
            v ^= ASCII_CASE_BIT_FLIP;
        }
        dst[i] = v;
    }
}

pub(super) fn ascii_str_case_fold(dst: &mut [u8], src: &[u8]) {
    if src.len() < 16 {
        ascii_str_case_fold_impl(dst, src, true);
    } else {
        ascii_str_case_fold_impl(dst, src, false);
    }
}

pub(super) fn ascii_str_to_lower(s: &[u8]) -> Vec<u8> {
    let mut result = vec![0u8; s.len()];
    ascii_str_case_fold(&mut result, s);
    result
}

pub(super) fn strip_leading_ascii_whitespace(str: &[u8]) -> &[u8] {
    let mut it = 0;
    while it < str.len() && ascii_is_space(str[it]) {
        it += 1;
    }
    &str[it..]
}

pub(super) fn strip_trailing_ascii_whitespace(str: &[u8]) -> &[u8] {
    let mut it = str.len();
    while it > 0 && ascii_is_space(str[it - 1]) {
        it -= 1;
    }
    &str[..it]
}

pub(super) fn strip_ascii_whitespace(str: &[u8]) -> &[u8] {
    strip_trailing_ascii_whitespace(strip_leading_ascii_whitespace(str))
}
