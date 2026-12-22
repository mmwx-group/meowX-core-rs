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
// Rust translation of third_party/abseil-cpp/absl/strings/numbers.{h,cc}
// in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// SimpleAtod for StructuredHeaderParser::ReadNumber. Its validated
/// substring is unsigned, nonempty, contains no whitespace and has no
/// more than three fractional digits. Other from_chars formats, numeric
/// overflow and underflow cannot occur on this path.
pub(super) fn simple_atod(str: &[u8], out: &mut f64) -> bool {
    *out = 0.0;
    let str = strip_ascii_whitespace(str);
    if str.is_empty() {
        return false;
    }
    let end = from_chars_impl(str, out);
    if end == 0 {
        return false;
    }
    if end != str.len() {
        return false;
    }
    true
}

/// The integer widths QUICHE instantiates SimpleAtoi with: i32, i64 and u64
/// (the Go type set `int32 | int64 | uint64`). The associated items are the
/// operations the generic digit loops need; `safe_strtoi_base` is the
/// per-width dispatch that the Go baseline writes as a type switch.
pub trait SimpleAtoiInt:
    Copy
    + PartialOrd
    + std::ops::Add<Output = Self>
    + std::ops::Sub<Output = Self>
    + std::ops::Mul<Output = Self>
    + std::ops::Div<Output = Self>
{
    const ZERO: Self;
    const BASE: Self;
    /// The conversion `T(asciiToInt[c])` of a table entry (0..=36).
    fn from_ascii_to_int(digit: i8) -> Self;
    /// safe_strtoi_base is instantiated only for base 10. Each width writes
    /// directly through `out` instead of casting the result from a temporary.
    fn safe_strtoi_base(s: &[u8], out: &mut Self) -> bool;
}

impl SimpleAtoiInt for i64 {
    const ZERO: i64 = 0;
    const BASE: i64 = 10;
    fn from_ascii_to_int(digit: i8) -> i64 {
        digit as i64
    }
    fn safe_strtoi_base(s: &[u8], out: &mut i64) -> bool {
        safe_int_internal(s, out, i64::MIN, i64::MAX)
    }
}

impl SimpleAtoiInt for i32 {
    const ZERO: i32 = 0;
    const BASE: i32 = 10;
    fn from_ascii_to_int(digit: i8) -> i32 {
        digit as i32
    }
    fn safe_strtoi_base(s: &[u8], out: &mut i32) -> bool {
        safe_int_internal(s, out, i32::MIN, i32::MAX)
    }
}

impl SimpleAtoiInt for u64 {
    const ZERO: u64 = 0;
    const BASE: u64 = 10;
    fn from_ascii_to_int(digit: i8) -> u64 {
        digit as u64
    }
    fn safe_strtoi_base(s: &[u8], out: &mut u64) -> bool {
        safe_uint_internal(s, out)
    }
}

/// Only the decimal int32, int64 and uint64 specializations are used by
/// QUICHE. The C++ lookup table for min/base and max/base reduces to the
/// corresponding division by the constant 10.
pub(super) fn safe_parse_sign_and_base(text: &mut &[u8], negative: &mut bool) -> bool {
    let (mut start, mut end) = (0, text.len());
    while start < end && ascii_is_space(text[start]) {
        start += 1;
    }
    while start < end && ascii_is_space(text[end - 1]) {
        end -= 1;
    }
    if start >= end {
        return false;
    }
    *negative = text[start] == b'-';
    if *negative || text[start] == b'+' {
        start += 1;
        if start >= end {
            return false;
        }
    }
    *text = &text[start..end];
    true
}

pub(super) fn safe_parse_positive_int<T: SimpleAtoiInt>(text: &[u8], out: &mut T, vmax: T) -> bool {
    let mut value = T::ZERO;
    let vmax_over_base = vmax / T::BASE;
    let mut start = 0;
    while start < text.len() {
        let digit = T::from_ascii_to_int(ASCII_TO_INT[text[start] as usize]);
        if digit >= T::BASE {
            *out = value;
            return false;
        }
        if value > vmax_over_base {
            *out = vmax;
            return false;
        }
        value = value * T::BASE;
        if value > vmax - digit {
            *out = vmax;
            return false;
        }
        value = value + digit;
        start += 1;
    }
    *out = value;
    true
}

pub(super) fn safe_parse_negative_int<T: SimpleAtoiInt>(text: &[u8], out: &mut T, vmin: T) -> bool {
    let mut value = T::ZERO;
    // Signed division truncates toward zero. The C++03 correction
    // for a positive vmin % base never applies.
    let vmin_over_base = vmin / T::BASE;
    let mut start = 0;
    while start < text.len() {
        let digit = T::from_ascii_to_int(ASCII_TO_INT[text[start] as usize]);
        if digit >= T::BASE {
            *out = value;
            return false;
        }
        if value < vmin_over_base {
            *out = vmin;
            return false;
        }
        value = value * T::BASE;
        if value < vmin + digit {
            *out = vmin;
            return false;
        }
        value = value - digit;
        start += 1;
    }
    *out = value;
    true
}

pub(super) fn safe_int_internal<T: SimpleAtoiInt>(
    mut text: &[u8],
    out: &mut T,
    vmin: T,
    vmax: T,
) -> bool {
    *out = T::ZERO;
    let mut negative = false;
    if !safe_parse_sign_and_base(&mut text, &mut negative) {
        return false;
    }
    if !negative {
        return safe_parse_positive_int(text, out, vmax);
    }
    safe_parse_negative_int(text, out, vmin)
}

pub(super) fn safe_uint_internal(mut text: &[u8], out: &mut u64) -> bool {
    *out = 0;
    let mut negative = false;
    if !safe_parse_sign_and_base(&mut text, &mut negative) || negative {
        return false;
    }
    safe_parse_positive_int(text, out, u64::MAX)
}

pub(super) fn safe_strtoi_base<T: SimpleAtoiInt>(s: &[u8], out: &mut T) -> bool {
    T::safe_strtoi_base(s, out)
}

/// SimpleAtoi preserves the parsed prefix on a bad digit and the nearest
/// limit on overflow.
pub fn simple_atoi<T: SimpleAtoiInt>(str: &[u8], out: &mut T) -> bool {
    safe_strtoi_base(str, out)
}
