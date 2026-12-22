// Copyright 2020 The Abseil Authors.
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
// Rust translation of third_party/abseil-cpp/absl/strings/internal/str_format/float_conversion.cc
// in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492). Only the "%#.3f" conversion used by
// StructuredHeaderSerializer::WriteBareItem is instantiated.
//
// The Go baseline calls math.Frexp / math.Ldexp (std::frexp / std::ldexp in
// Abseil). Rust's standard library has neither, so `frexp`, `ldexp` and their
// helper `normalize` at the end of this file are translations of the Go
// standard library versions (src/math/frexp.go, ldexp.go, bits.go).

use super::*;

pub(super) fn multiply_by10_with_carry(v: &mut u64, carry: u8) -> u8 {
    let (high, low) = mul64(10, *v);
    let (low, c) = low.overflowing_add(carry as u64);
    *v = low;
    high.wrapping_add(c as u64) as u8
}

pub(super) fn divide_by10_with_carry(v: &mut u64, carry: u8) -> u8 {
    const DIVISOR: u64 = 10;
    const CHUNK_QUOTIENT: u64 = (1u64 << 63) / (DIVISOR / 2);
    const CHUNK_REMAINDER: u64 = 0u64.wrapping_sub(CHUNK_QUOTIENT * DIVISOR);
    let carry_u64 = carry as u64;
    let r#mod = *v % DIVISOR;
    let next_carry = CHUNK_REMAINDER.wrapping_mul(carry_u64).wrapping_add(r#mod);
    *v = (*v / DIVISOR)
        .wrapping_add(carry_u64.wrapping_mul(CHUNK_QUOTIENT))
        .wrapping_add(next_carry / DIVISOR);
    (next_carry % DIVISOR) as u8
}

pub(super) fn round_up(buffer: &mut [u8], mut p: usize) {
    while buffer[p] == b'9' || buffer[p] == b'.' {
        if buffer[p] == b'9' {
            buffer[p] = b'0';
        }
        p -= 1;
    }
    buffer[p] += 1;
}

pub(super) fn round_to_even(buffer: &mut [u8], mut p: usize) {
    if buffer[p] == b'.' {
        p -= 1;
    }
    if buffer[p] % 2 == 1 {
        round_up(buffer, p);
    }
}

pub(super) fn print_integral_digits_from_right_fast(
    mut v: u64,
    buffer: &mut [u8],
    mut p: usize,
) -> usize {
    loop {
        p -= 1;
        buffer[p] = divide_by10_with_carry(&mut v, 0) + b'0';
        if v == 0 {
            return p;
        }
    }
}

pub(super) fn print_fractional_digits_fast(
    mut v: u64,
    buffer: &mut [u8],
    start: usize,
    exp: i32,
    mut precision: i32,
) -> usize {
    let mut p = start;
    v = shl64(v, 64 - exp);
    while precision > 0 {
        if v == 0 {
            return p;
        }
        buffer[p] = multiply_by10_with_carry(&mut v, 0) + b'0';
        p += 1;
        precision -= 1;
    }

    if v > 0x8000000000000000 {
        round_up(buffer, p - 1);
    } else if v == 0x8000000000000000 {
        round_to_even(buffer, p - 1);
    }
    p
}

/// No width, sign or suffix is requested by the caller.
pub(super) fn final_print<'a>(dst: &'a mut [u8], data: &[u8], mut trailing_zeros: i32) -> &'a [u8] {
    let mut n = dst.len().min(data.len());
    dst[..n].copy_from_slice(&data[..n]);
    while trailing_zeros > 0 {
        dst[n] = b'0';
        n += 1;
        trailing_zeros -= 1;
    }
    &dst[..n]
}

pub(super) fn format_f_fast(v: u64, mut exp: i32, dst: &mut [u8]) -> &[u8] {
    const PRECISION: i32 = 3;
    const INTEGRAL_SIZE: usize = 1 + 40 + 1;
    let mut buffer = [0u8; INTEGRAL_SIZE + 1 + 128];
    buffer[INTEGRAL_SIZE] = b'.';
    let integral_digits_end = INTEGRAL_SIZE;
    let fractional_digits_start = INTEGRAL_SIZE + 1;

    exp = -exp;
    let mut integral_digits_start =
        print_integral_digits_from_right_fast(shr64(v, exp), &mut buffer, integral_digits_end);
    buffer[integral_digits_start - 1] = b'0';
    let fractional_digits_end =
        print_fractional_digits_fast(v, &mut buffer, fractional_digits_start, exp, PRECISION);
    if buffer[integral_digits_start - 1] != b'0' {
        integral_digits_start -= 1;
    }

    let size = fractional_digits_end - integral_digits_start;
    final_print(
        dst,
        &buffer[integral_digits_start..integral_digits_start + size],
        PRECISION - (fractional_digits_end - fractional_digits_start) as i32,
    )
}

pub(super) fn decompose(v: f64) -> (u64, i32) {
    let (mut m, mut exp) = frexp(v);
    m = ldexp(m, TARGET_MANTISSA_BITS);
    exp -= TARGET_MANTISSA_BITS;
    (m as u64, exp)
}

/// WriteBareItem handles the sign and rounds to thousandths first. Its
/// magnitude is zero or in [0.001, 1e12), so the exponent after Decompose
/// is always in [-62, -13]. FormatF only needs the uint64_t fractional path.
pub(super) fn format_structured_decimal(dst: &mut [u8; 17], value: f64) -> &[u8] {
    let (mantissa, exp) = decompose(value);
    format_f_fast(mantissa, exp, &mut dst[..])
}

// IEEE 754 binary64 layout constants of Go's math package (bits.go).
const FLOAT64_MASK: u64 = 0x7FF;
const FLOAT64_SHIFT: u32 = 64 - 11 - 1;
const FLOAT64_BIAS: i64 = 1023;

/// normalize returns a normal number y and exponent exp
/// satisfying x == y × 2**exp. It assumes x is finite and non-zero.
fn normalize(x: f64) -> (f64, i64) {
    const SMALLEST_NORMAL: f64 = 2.2250738585072014e-308; // 2**-1022
    if x.abs() < SMALLEST_NORMAL {
        return (x * ((1u64 << 52) as f64), -52);
    }
    (x, 0)
}

/// frexp breaks f into a normalized fraction and an integral power of two.
/// It returns frac and exp satisfying f == frac × 2**exp, with the absolute
/// value of frac in the interval [½, 1).
pub(super) fn frexp(f: f64) -> (f64, i32) {
    // special cases
    if f == 0.0 {
        return (f, 0); // correctly return -0
    }
    if f.is_infinite() || f.is_nan() {
        return (f, 0);
    }
    let (f, mut exp) = normalize(f);
    let mut x = f.to_bits();
    exp += ((x >> FLOAT64_SHIFT) & FLOAT64_MASK) as i64 - FLOAT64_BIAS + 1;
    x &= !(FLOAT64_MASK << FLOAT64_SHIFT);
    x |= ((-1 + FLOAT64_BIAS) as u64) << FLOAT64_SHIFT;
    (f64::from_bits(x), exp as i32)
}

/// ldexp is the inverse of frexp. It returns frac × 2**exp.
pub(super) fn ldexp(frac: f64, exp: i32) -> f64 {
    // special cases
    if frac == 0.0 {
        return frac; // correctly return -0
    }
    if frac.is_infinite() || frac.is_nan() {
        return frac;
    }
    let (frac, e) = normalize(frac);
    let mut exp = exp as i64 + e;
    let mut x = frac.to_bits();
    exp += ((x >> FLOAT64_SHIFT) & FLOAT64_MASK) as i64 - FLOAT64_BIAS;
    if exp < -1075 {
        return 0f64.copysign(frac); // underflow
    }
    if exp > 1023 {
        // overflow
        if frac < 0.0 {
            return f64::NEG_INFINITY;
        }
        return f64::INFINITY;
    }
    let mut m: f64 = 1.0;
    if exp < -1022 {
        // denormal
        exp += 53;
        m = 1.0 / ((1u64 << 53) as f64); // 2**-53
    }
    x &= !(FLOAT64_MASK << FLOAT64_SHIFT);
    x |= ((exp + FLOAT64_BIAS) as u64) << FLOAT64_SHIFT;
    m * f64::from_bits(x)
}
