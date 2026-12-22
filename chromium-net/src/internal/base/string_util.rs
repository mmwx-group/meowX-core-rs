// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/string_util.{h,cc}, base/strings/string_util_internal.h and base/strings/string_util_impl_helpers.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub const WHITESPACE_ASCII: &[u8] = b"\t\x0b\x0c \n\r";

pub(super) fn to_lower_ascii(c: u8) -> u8 {
    if c.is_ascii_uppercase() {
        return c + (b'a' - b'A');
    }
    c
}

/// EqualsCaseInsensitiveASCIIT uses ranges::equal with ToLowerASCII on both sides.
pub fn equals_case_insensitive_ascii(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if to_lower_ascii(a[i]) != to_lower_ascii(b[i]) {
            return false;
        }
    }
    true
}

pub fn lower_ascii(str: &[u8]) -> Vec<u8> {
    let mut ret = Vec::with_capacity(str.len());
    for &c in str {
        ret.push(to_lower_ascii(c));
    }
    ret
}

pub fn starts_with_case_insensitive_ascii(str: &[u8], search_for: &[u8]) -> bool {
    str.len() >= search_for.len()
        && equals_case_insensitive_ascii(&str[..search_for.len()], search_for)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrimPositions {
    TrimNone = 0,
    TrimLeading = 1 << 0,
    TrimTrailing = 1 << 1,
    TrimAll = (1 << 0) | (1 << 1),
}

pub fn trim_whitespace_ascii(input: &[u8], positions: TrimPositions) -> &[u8] {
    trim_string_piece_t(
        input,
        WHITESPACE_ASCII,
        positions as u8 & TrimPositions::TrimLeading as u8 != 0,
        positions as u8 & TrimPositions::TrimTrailing as u8 != 0,
    )
}

pub fn is_ascii_whitespace(c: u8) -> bool {
    for &whitespace in WHITESPACE_ASCII {
        if whitespace == c {
            return true;
        }
    }
    false
}

pub fn is_ascii_alpha(c: u8) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_lowercase()
}

pub fn is_ascii_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

pub fn is_hex_digit(c: u8) -> bool {
    c.is_ascii_digit() || (b'A'..=b'F').contains(&c) || (b'a'..=b'f').contains(&c)
}

/// HexDigitToInt assumes c has already passed IsHexDigit.
pub fn hex_digit_to_int(c: u8) -> u8 {
    if c.is_ascii_digit() {
        return c - b'0';
    }
    if (b'A'..=b'F').contains(&c) {
        return c - b'A' + 10;
    }
    c - b'a' + 10
}

/// The code units of the two string types these helpers are instantiated
/// for: char (`u8`) and char16_t (`u16`).
pub(super) trait CodeUnit: Copy {
    const IS_NARROW: bool;
    fn to_u16(self) -> u16;
    /// Narrowing keeps the low bits, like a C++ static_cast.
    fn from_u16(c: u16) -> Self;
}

impl CodeUnit for u8 {
    const IS_NARROW: bool = true;
    fn to_u16(self) -> u16 {
        self as u16
    }
    fn from_u16(c: u16) -> Self {
        c as u8
    }
}

impl CodeUnit for u16 {
    const IS_NARROW: bool = false;
    fn to_u16(self) -> u16 {
        self
    }
    fn from_u16(c: u16) -> Self {
        c
    }
}

// DoIsStringASCII tests 16 machine words at a time. The words are assembled
// from the code units, so unaligned input needs no prologue. On 32-bit hosts
// the upper half stays zero for both masks.
pub(super) fn is_string_ascii<C: CodeUnit>(characters: &[C]) -> bool {
    if characters.is_empty() {
        return true;
    }
    const MACHINE_WORD_SIZE: usize = std::mem::size_of::<usize>();
    let is_narrow = C::IS_NARROW;
    let mut chars_per_word = MACHINE_WORD_SIZE;
    let mut non_ascii_bit_mask: u64 = 0x8080808080808080;
    if !is_narrow {
        chars_per_word /= 2;
        non_ascii_bit_mask = 0xff80ff80ff80ff80;
    }

    let word = |i: usize| -> u64 {
        if is_narrow {
            let mut v: u64 = 0;
            for j in 0..MACHINE_WORD_SIZE {
                v |= (characters[i + j].to_u16() as u64) << (8 * j);
            }
            return v;
        }
        let mut v = characters[i].to_u16() as u64 | (characters[i + 1].to_u16() as u64) << 16;
        if MACHINE_WORD_SIZE == 8 {
            v |= (characters[i + 2].to_u16() as u64) << 32
                | (characters[i + 3].to_u16() as u64) << 48;
        }
        v
    };

    const BATCH_COUNT: usize = 16;
    let end = characters.len();
    let mut i = 0;
    let mut all_char_bits: u64;
    // Compare the values of CPU word size.
    while i + BATCH_COUNT * chars_per_word <= end {
        all_char_bits = 0;
        for _ in 0..BATCH_COUNT {
            all_char_bits |= word(i);
            i += chars_per_word;
        }
        if all_char_bits & non_ascii_bit_mask != 0 {
            return false;
        }
    }

    // Process the remaining words.
    all_char_bits = 0;
    while i + chars_per_word <= end {
        all_char_bits |= word(i);
        i += chars_per_word;
    }
    // Process the remaining bytes.
    while i < end {
        all_char_bits |= characters[i].to_u16() as u64;
        i += 1;
    }
    all_char_bits & non_ascii_bit_mask == 0
}
