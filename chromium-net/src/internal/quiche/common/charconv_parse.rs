// Copyright 2018 The Abseil Authors.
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
// Rust translation of third_party/abseil-cpp/absl/strings/internal/charconv_parse.cc
// in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) const DECIMAL_MANTISSA_DIGITS_MAX: usize = 19;

/// StructuredHeaderParser::ReadNumber has consumed any sign and limited
/// this decimal to 12 digits before the point and 3 after it. There are no
/// dropped digits, explicit exponents, hex numbers, infinities or NaNs.
///
/// `end` is the offset one past the parsed text; 0 means nothing was parsed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ParsedFloat {
    pub(super) mantissa: u64,
    pub(super) exponent: i32,
    pub(super) end: usize,
}

pub(super) fn consume_digits(
    input: &[u8],
    mut begin: usize,
    max_digits: usize,
    out: &mut u64,
) -> usize {
    let original_begin = begin;
    while *out == 0 && begin < input.len() && input[begin] == b'0' {
        begin += 1;
    }
    let mut accumulator = *out;
    let mut significant_digits_end = input.len();
    if input.len() - begin > max_digits {
        significant_digits_end = begin + max_digits;
    }
    while begin < significant_digits_end && ascii_is_digit(input[begin]) {
        let digit = (input[begin] - b'0') as u64;
        accumulator = accumulator.wrapping_mul(10);
        accumulator = accumulator.wrapping_add(digit);
        begin += 1;
    }
    *out = accumulator;
    begin - original_begin
}

pub(super) fn parse_float(input: &[u8]) -> ParsedFloat {
    let mut result = ParsedFloat::default();
    let mut begin = 0;
    if begin == input.len() {
        return result;
    }
    let mantissa_begin = begin;
    while begin < input.len() && input[begin] == b'0' {
        begin += 1;
    }
    let mut mantissa: u64 = 0;
    let mut exponent_adjustment: i32 = 0;
    let pre_decimal_digits =
        consume_digits(input, begin, DECIMAL_MANTISSA_DIGITS_MAX, &mut mantissa);
    begin += pre_decimal_digits;
    // ReadNumber's 15-digit limit excludes both DigitLimit and
    // MantissaDigitsMax overflow, even after the fractional part.
    let digits_left = DECIMAL_MANTISSA_DIGITS_MAX - pre_decimal_digits;
    if begin < input.len() && input[begin] == b'.' {
        begin += 1;
        if mantissa == 0 {
            let begin_zeros = begin;
            while begin < input.len() && input[begin] == b'0' {
                begin += 1;
            }
            let zeros_skipped = begin - begin_zeros;
            exponent_adjustment = exponent_adjustment.wrapping_sub(zeros_skipped as i32);
        }
        let post_decimal_digits = consume_digits(input, begin, digits_left, &mut mantissa);
        begin += post_decimal_digits;
        exponent_adjustment = exponent_adjustment.wrapping_sub(post_decimal_digits as i32);
    }
    if mantissa_begin == begin {
        return result;
    }
    if begin - mantissa_begin == 1 && input[mantissa_begin] == b'.' {
        return result;
    }
    result.mantissa = mantissa;
    // The caller passed no literal exponent. DigitMagnitude<10>() is 1.
    if result.mantissa > 0 {
        result.exponent = exponent_adjustment;
    } else {
        result.exponent = 0;
    }
    result.end = begin;
    result
}
