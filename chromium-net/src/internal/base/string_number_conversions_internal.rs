// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/string_number_conversions_internal.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// The integer types NumberToString accepts. The Go version takes an int or
/// an unsigned component. The C++ overloads cover int, long and long long,
/// signed and unsigned, and narrower integers by promotion.
pub trait IntToStringT: Copy {
    #[doc(hidden)]
    fn is_value_negative(self) -> bool;
    /// UnsignedAbs also accepts the smallest signed integer.
    #[doc(hidden)]
    fn unsigned_abs_value(self) -> u64;
}

macro_rules! impl_int_to_string_t_signed {
    ($($t:ty),*) => {$(
        impl IntToStringT for $t {
            fn is_value_negative(self) -> bool {
                self < 0
            }
            fn unsigned_abs_value(self) -> u64 {
                self.unsigned_abs() as u64
            }
        }
    )*};
}

macro_rules! impl_int_to_string_t_unsigned {
    ($($t:ty),*) => {$(
        impl IntToStringT for $t {
            fn is_value_negative(self) -> bool {
                false
            }
            fn unsigned_abs_value(self) -> u64 {
                self as u64
            }
        }
    )*};
}

impl_int_to_string_t_signed!(i8, i16, i32, i64, isize);
impl_int_to_string_t_unsigned!(u8, u16, u32, u64, usize);

// log10(2) ~= 0.3 bytes needed per bit or per byte log10(2**8) ~= 2.4.
// So round up to allocate 3 output characters per byte, plus 1 for '-'.
// The buffer is sized for the widest input, a 64-bit integer.
pub(super) fn int_to_string_t<I: IntToStringT>(value: I) -> String {
    const OUTPUT_BUF_SIZE: usize = 3 * std::mem::size_of::<u64>() + 1;
    let mut outbuf = [0u8; OUTPUT_BUF_SIZE];
    let mut res = value.unsigned_abs_value();

    // Fill digits right-to-left.
    let mut write = outbuf.len();
    loop {
        let digit = (res % 10) as u8 + b'0';
        write -= 1;
        outbuf[write] = digit;
        res /= 10;
        if res == 0 {
            break;
        }
    }
    if value.is_value_negative() {
        write -= 1;
        outbuf[write] = b'-';
    }
    String::from_utf8(outbuf[write..].to_vec()).expect("digits are ASCII")
}

// HTTP and Version use the base-10, single-byte specializations.
pub(super) fn char_to_digit(c: u8) -> Option<u8> {
    if c >= b'0' && c < b'0' + 10 {
        return Some(c - b'0');
    }
    None
}

// `min` and `max` are the limits of the parsed number type. `min` is zero
// for an unsigned type.
#[derive(Clone, Copy)]
pub(super) struct StringToNumberParser {
    pub(super) min: i64,
    pub(super) max: i64,
}

#[derive(Clone, Copy)]
pub(super) struct StringToNumberResult {
    pub(super) value: i64,
    pub(super) valid: bool,
}

impl StringToNumberParser {
    pub(super) fn invoke(self, input: &[u8], negative: bool) -> StringToNumberResult {
        let mut value: i64 = 0;
        if input.is_empty() {
            return StringToNumberResult {
                value,
                valid: false,
            };
        }
        for current in 0..input.len() {
            let Some(new_digit) = char_to_digit(input[current]) else {
                return StringToNumberResult {
                    value,
                    valid: false,
                };
            };
            if current != 0 {
                let result = if negative {
                    self.negative_check_bounds(value, new_digit)
                } else {
                    self.positive_check_bounds(value, new_digit)
                };
                if !result.valid {
                    return result;
                }
                value *= 10;
            }
            // Negative::Increment accumulates directly in the negative range
            // so that the minimum signed value is representable.
            if negative {
                value -= new_digit as i64;
            } else {
                value += new_digit as i64;
            }
        }
        StringToNumberResult { value, valid: true }
    }

    pub(super) fn positive_check_bounds(self, value: i64, new_digit: u8) -> StringToNumberResult {
        if value > self.max / 10 || (value == self.max / 10 && new_digit as i64 > self.max % 10) {
            return StringToNumberResult {
                value: self.max,
                valid: false,
            };
        }
        StringToNumberResult { value, valid: true }
    }

    pub(super) fn negative_check_bounds(self, value: i64, new_digit: u8) -> StringToNumberResult {
        if value < self.min / 10
            || (value == self.min / 10 && new_digit as i64 > 0 - self.min % 10)
        {
            return StringToNumberResult {
                value: self.min,
                valid: false,
            };
        }
        StringToNumberResult { value, valid: true }
    }
}

pub(super) fn string_to_number(input: &[u8], parser: StringToNumberParser) -> StringToNumberResult {
    let mut has_leading_whitespace = false;
    let mut begin = 0;
    while begin != input.len() && is_ascii_whitespace(input[begin]) {
        has_leading_whitespace = true;
        begin += 1;
    }
    if begin != input.len() && input[begin] == b'-' {
        if parser.min == 0 {
            // Unsigned types reject even "-0".
            return StringToNumberResult {
                value: 0,
                valid: false,
            };
        }
        let mut result = parser.invoke(&input[begin + 1..], true);
        result.valid = result.valid && !has_leading_whitespace;
        return result;
    }
    if begin != input.len() && input[begin] == b'+' {
        begin += 1;
    }
    let mut result = parser.invoke(&input[begin..], false);
    result.valid = result.valid && !has_leading_whitespace;
    result
}

// StringToIntImpl always assigns the output, including a partial or
// saturated value on failure. The two results preserve that contract. The
// value is within the limits of the parser, so the caller's conversion to
// its number type is exact.
pub(super) fn string_to_int_impl(input: &[u8], parser: StringToNumberParser) -> (i64, bool) {
    let result = string_to_number(input, parser);
    (result.value, result.valid)
}
