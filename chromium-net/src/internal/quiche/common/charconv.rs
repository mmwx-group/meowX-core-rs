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
// Rust translation of third_party/abseil-cpp/absl/strings/charconv.cc
// in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

// FloatTraits<double> for structured field decimals. The sign is applied
// by ReadNumber. Every nonzero input is a normal binary64 value.
pub(super) const BIT_PACK_FLOATS: bool = cfg!(target_arch = "x86_64"); // ABSL_BIT_PACK_FLOATS
pub(super) const TARGET_EXPONENT_BITS: i32 = 11;
pub(super) const TARGET_MANTISSA_BITS: i32 = 53;
pub(super) const MIN_NORMAL_EXPONENT: i32 = -1074;
pub(super) const EXPONENT_BIAS: i32 = 1023;
pub(super) const EISEL_LEMIRE_MASK: u64 = 0x1ff;
pub(super) const EISEL_LEMIRE_SHIFT: u64 = 9;

/// `x << n` on a 64-bit word with the semantics the Go baseline relies on
/// (and Abseil gets from uint128): a count of 64 or more clears the word,
/// where a plain Rust shift would overflow. A negative count, which panics
/// in Go and cannot occur on the structured-decimal path, also yields 0.
pub(super) fn shl64(x: u64, n: i32) -> u64 {
    x.checked_shl(n as u32).unwrap_or(0)
}

/// `x >> n` with the same shift-count semantics as `shl64`.
pub(super) fn shr64(x: u64, n: i32) -> u64 {
    x.checked_shr(n as u32).unwrap_or(0)
}

/// The 128-bit product of two words as (high, low).
pub(super) fn mul64(x: u64, y: u64) -> (u64, u64) {
    let product = (x as u128) * (y as u128);
    ((product >> 64) as u64, product as u64)
}

/// FloatTraits<double>::Make. ReadNumber strips the sign before SimpleAtod.
pub(super) fn make_double(mut mantissa: u64, exponent: i32) -> f64 {
    if !BIT_PACK_FLOATS {
        return ldexp(mantissa as f64, exponent);
    }
    const MANTISSA_MASK: u64 = (1u64 << (TARGET_MANTISSA_BITS - 1)) - 1;
    let mut dbl: u64 = 0;
    if mantissa > MANTISSA_MASK {
        dbl =
            dbl.wrapping_add(((exponent + EXPONENT_BIAS + TARGET_MANTISSA_BITS - 1) as u64) << 52);
        mantissa &= MANTISSA_MASK;
    }
    dbl = dbl.wrapping_add(mantissa);
    f64::from_bits(dbl)
}

pub(super) fn power10_mantissa(n: i32) -> u64 {
    POWER10_MANTISSA_HIGH_TABLE[(n - POWER10_TABLE_MIN_INCLUSIVE) as usize]
}

pub(super) fn power10_exponent(n: i32) -> i32 {
    ((217706 * n) >> 16) - 63
}

pub(super) fn power10_exact(n: i32) -> bool {
    (0..=27).contains(&n)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct CalculatedFloat {
    pub(super) mantissa: u64,
    pub(super) exponent: i32,
}

/// Abseil uses uint128. Keep its high and low words separate.
pub(super) fn bit_width(high: u64, low: u64) -> i32 {
    if high == 0 {
        return 64 - low.leading_zeros() as i32;
    }
    128 - high.leading_zeros() as i32
}

pub(super) fn normalized_shift_size(mantissa_width: i32, binary_exponent: i32) -> i32 {
    let normal_shift = mantissa_width - TARGET_MANTISSA_BITS;
    let minimum_shift = MIN_NORMAL_EXPONENT - binary_exponent;
    if normal_shift < minimum_shift {
        return minimum_shift;
    }
    normal_shift
}

pub(super) fn truncate_to_bit_width(width: i32, high: &mut u64, low: &mut u64) -> i32 {
    let current_bit_width = bit_width(*high, *low);
    let shift = current_bit_width - width;
    *low = shr64(*low, shift) | shl64(*high, 64 - shift);
    *high = 0;
    shift
}

pub(super) fn handle_edge_case(input: ParsedFloat, value: &mut f64) -> bool {
    if input.mantissa == 0 {
        *value = 0.0;
        return true;
    }
    false
}

pub(super) fn encode_result(calculated: CalculatedFloat) -> f64 {
    // The nonzero input is within the structured decimal bounds.
    make_double(calculated.mantissa, calculated.exponent)
}

/// The decimal mantissa has at most 50 bits. After multiplication by
/// the normalized power of ten every shift is positive and less than 64.
pub(super) fn shift_right_and_round(
    high: u64,
    low: u64,
    shift: i32,
    input_exact: bool,
    output_exact: &mut bool,
) -> u64 {
    *output_exact = true;
    let shift_mask = shl64(1, shift).wrapping_sub(1);
    let halfway_point = shl64(1, shift - 1);
    let shifted_bits = low & shift_mask;
    let mut value = shr64(low, shift) | shl64(high, 64 - shift);
    if shifted_bits > halfway_point {
        return value.wrapping_add(1);
    }
    if shifted_bits == halfway_point {
        if (value & 1) == 1 || !input_exact {
            value = value.wrapping_add(1);
        }
        return value;
    }
    if !input_exact && shifted_bits == halfway_point.wrapping_sub(1) {
        *output_exact = false;
    }
    value
}

/// MustRoundUp specializes BigUnsigned for the decimal path. Both sides of the
/// midpoint comparison fit in uint64 since 2^54 * 5^3 < 2^64.
pub(super) fn must_round_up(
    mut guess_mantissa: u64,
    mut guess_exponent: i32,
    decimal: ParsedFloat,
) -> bool {
    // BigUnsigned::ReadFloatMantissa takes the already exact mantissa
    // and returns the parsed exponent when subrange_begin is null.
    let (exact_mantissa, exact_exponent) = (decimal.mantissa, decimal.exponent);
    guess_mantissa = guess_mantissa.wrapping_mul(2).wrapping_add(1);
    guess_exponent -= 1;
    let mut lhs = exact_mantissa;
    // Only a truncated power of ten can require the midpoint test here.
    let mut rhs = FIVE_TO_NTH[(-exact_exponent) as usize];
    rhs = rhs.wrapping_mul(guess_mantissa);
    if exact_exponent > guess_exponent {
        lhs = shl64(lhs, exact_exponent - guess_exponent);
    } else {
        rhs = shl64(rhs, guess_exponent - exact_exponent);
    }
    if lhs < rhs {
        return false;
    }
    if lhs > rhs {
        return true;
    }
    (guess_mantissa & 2) == 2
}

pub(super) fn calculated_float_from_raw_values(
    mut mantissa: u64,
    mut exponent: i32,
) -> CalculatedFloat {
    if mantissa == 1u64 << TARGET_MANTISSA_BITS {
        mantissa >>= 1;
        exponent += 1;
    }
    CalculatedFloat { mantissa, exponent }
}

pub(super) fn calculate_from_parsed_decimal(decimal: ParsedFloat) -> CalculatedFloat {
    let (mut high, mut low) = mul64(decimal.mantissa, power10_mantissa(decimal.exponent));
    let mut binary_exponent = power10_exponent(decimal.exponent);
    let mantissa_exact: bool;
    let mantissa_width: i32;
    if !power10_exact(decimal.exponent) {
        mantissa_width = 63;
        mantissa_exact = false;
        binary_exponent += truncate_to_bit_width(mantissa_width, &mut high, &mut low);
    } else {
        mantissa_width = bit_width(high, low);
        mantissa_exact = true;
    }
    let shift = normalized_shift_size(mantissa_width, binary_exponent);
    let mut result_exact = false;
    binary_exponent += shift;
    let mut binary_mantissa =
        shift_right_and_round(high, low, shift, mantissa_exact, &mut result_exact);
    if !result_exact {
        if must_round_up(binary_mantissa, binary_exponent, decimal) {
            binary_mantissa = binary_mantissa.wrapping_add(1);
        }
    }
    calculated_float_from_raw_values(binary_mantissa, binary_exponent)
}

pub(super) fn eisel_lemire(input: ParsedFloat, value: &mut f64) -> bool {
    let mut man = input.mantissa;
    let exp10 = input.exponent;
    // FromCharsImpl has already limited exp10 to [-3, 0], inside
    // FloatTraits<double>'s range [-342, 309).
    let clz = man.leading_zeros() as i32;
    man = shl64(man, clz);
    let mut ret_exp2 = (((217706 * exp10) >> 16) + 64 + EXPONENT_BIAS - clz) as u64;

    let (mut x_high, mut x_low) = mul64(
        man,
        POWER10_MANTISSA_HIGH_TABLE[(exp10 - POWER10_TABLE_MIN_INCLUSIVE) as usize],
    );
    const HIGH64_MASK: u64 = EISEL_LEMIRE_MASK;
    if (x_high & HIGH64_MASK) == HIGH64_MASK && man > u64::MAX - x_low {
        let (y_high, y_low) = mul64(
            man,
            POWER10_MANTISSA_LOW_TABLE[(exp10 - POWER10_TABLE_MIN_INCLUSIVE) as usize],
        );
        // x += Uint128High64(y), including carry into the high word.
        let (sum, carry) = x_low.overflowing_add(y_high);
        x_low = sum;
        x_high = x_high.wrapping_add(carry as u64);
        if (x_high & HIGH64_MASK) == HIGH64_MASK
            && x_low.wrapping_add(1) == 0
            && man > u64::MAX - y_low
        {
            return false;
        }
    }
    let msb = x_high >> 63;
    let mut ret_man = x_high >> (msb + EISEL_LEMIRE_SHIFT);
    ret_exp2 = ret_exp2.wrapping_sub(1 ^ msb);
    if x_low == 0 && (x_high & HIGH64_MASK) == 0 && (ret_man & 3) == 1 {
        return false;
    }
    ret_man = ret_man.wrapping_add(ret_man & 1);
    ret_man >>= 1;
    if (ret_man >> TARGET_MANTISSA_BITS) > 0 {
        ret_exp2 = ret_exp2.wrapping_add(1);
    }
    const MAX_EXP2: u64 = (1 << TARGET_EXPONENT_BITS) - 1;
    if ret_exp2.wrapping_sub(1) >= MAX_EXP2 - 1 {
        return false;
    }
    if !BIT_PACK_FLOATS {
        *value = make_double(
            (ret_man & 0x000fffffffffffff) | 0x0010000000000000,
            (ret_exp2 as i32) - EXPONENT_BIAS - 52,
        );
        return true;
    }
    let ret_bits = (ret_exp2 << 52) | (ret_man & 0x000fffffffffffff);
    *value = f64::from_bits(ret_bits);
    true
}

/// Returns the number of bytes of `input` that were parsed; 0 on failure.
pub(super) fn from_chars_impl(input: &[u8], value: &mut f64) -> usize {
    let decimal_parse = parse_float(input);
    if decimal_parse.end == 0 {
        return 0;
    }
    // ReadNumber bounds these before calling SimpleAtod. Keep callers
    // outside that subset away from the shortened power tables and
    // the fixed-width specialization of MustRoundUp.
    if decimal_parse.exponent < POWER10_TABLE_MIN_INCLUSIVE
        || decimal_parse.exponent > 0
        || decimal_parse.mantissa >= 1_000_000_000_000_000
    {
        return 0;
    }
    let result = decimal_parse.end;
    if handle_edge_case(decimal_parse, value) {
        return result;
    }
    if eisel_lemire(decimal_parse, value) {
        return result;
    }
    let calculated = calculate_from_parsed_decimal(decimal_parse);
    *value = encode_result(calculated);
    result
}
