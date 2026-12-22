// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/parse_values.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::mem;

fn parse_bool_internal(input: &Input, out: &mut bool, relaxed: bool) -> bool {
    if input.size() != 1 {
        return false;
    }
    let mut data = ByteReader::new(input);
    let mut b: u8 = 0;
    if !data.read_octet(&mut b) {
        return false;
    }
    if b == 0 {
        *out = false;
        return true;
    }
    if b == 255 || relaxed {
        *out = true;
        return true;
    }
    false
}

/// The Go helper is generic over uint8 and uint16; these are its two
/// instantiations. Arithmetic wraps as it does there.
fn decimal_string_to_uint8(input: &mut ByteReader, digits: usize, out: &mut u8) -> bool {
    let mut value: u8 = 0;
    for _ in 0..digits {
        let mut digit: u8 = 0;
        if !input.read_octet(&mut digit) {
            return false;
        }
        if !digit.is_ascii_digit() {
            return false;
        }
        value = value.wrapping_mul(10).wrapping_add(digit - b'0');
    }
    *out = value;
    true
}

fn decimal_string_to_uint16(input: &mut ByteReader, digits: usize, out: &mut u16) -> bool {
    let mut value: u16 = 0;
    for _ in 0..digits {
        let mut digit: u8 = 0;
        if !input.read_octet(&mut digit) {
            return false;
        }
        if !digit.is_ascii_digit() {
            return false;
        }
        value = value.wrapping_mul(10).wrapping_add(u16::from(digit - b'0'));
    }
    *out = value;
    true
}

fn validate_generalized_time(t: &GeneralizedTime) -> bool {
    if t.month < 1 || t.month > 12 {
        return false;
    }
    if t.day < 1 {
        return false;
    }
    if t.hours > 23 {
        return false;
    }
    if t.minutes > 59 {
        return false;
    }
    // This PKI parser permits 60, unlike the CBS time functions.
    if t.seconds > 60 {
        return false;
    }
    match t.month {
        4 | 6 | 9 | 11 => {
            if t.day > 30 {
                return false;
            }
        }
        1 | 3 | 5 | 7 | 8 | 10 | 12 => {
            if t.day > 31 {
                return false;
            }
        }
        2 => {
            if t.year % 4 == 0 && (t.year % 100 != 0 || t.year % 400 == 0) {
                if t.day > 29 {
                    return false;
                }
            } else if t.day > 28 {
                return false;
            }
        }
        _ => panic!("invalid month"),
    }
    true
}

fn get_unsigned_integer_length(input: &Input) -> usize {
    let mut reader = ByteReader::new(input);
    let mut first: u8 = 0;
    if !reader.read_octet(&mut first) {
        return 0;
    }
    if first == 0 && input.size() > 1 {
        return input.size() - 1;
    }
    input.size()
}

pub fn parse_bool(input: &Input, out: &mut bool) -> bool {
    parse_bool_internal(input, out, false)
}

pub fn parse_bool_relaxed(input: &Input, out: &mut bool) -> bool {
    parse_bool_internal(input, out, true)
}

pub fn is_valid_integer(input: &Input, negative: &mut bool) -> bool {
    let mut c = bs::CBS::default();
    c.init(input.as_bytes());
    let mut neg = false;
    if !c.is_valid_asn1_integer(Some(&mut neg)) {
        return false;
    }
    *negative = neg;
    true
}

pub fn parse_uint64(input: &Input, out: &mut u64) -> bool {
    let mut negative = false;
    if !is_valid_integer(input, &mut negative) || negative {
        return false;
    }
    if get_unsigned_integer_length(input) > 8 {
        return false;
    }
    let mut r = ByteReader::new(input);
    let mut b: u8 = 0;
    let mut v: u64 = 0;
    while r.read_octet(&mut b) {
        v <<= 8;
        v |= u64::from(b);
    }
    *out = v;
    true
}

pub fn parse_uint8(input: &Input, out: &mut u8) -> bool {
    let mut v: u64 = 0;
    if !parse_uint64(input, &mut v) {
        return false;
    }
    if v > 255 {
        return false;
    }
    *out = v as u8;
    true
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct BitString {
    bytes: Input,
    unused_bits: u8,
}

impl BitString {
    pub fn new(bytes: &Input, unused: u8) -> BitString {
        if unused >= 8 || unused != 0 && bytes.empty() || !bytes.empty() && bytes.back() & ((1u8 << unused) - 1) != 0 {
            panic!("invalid bit string");
        }
        BitString { bytes: bytes.clone(), unused_bits: unused }
    }

    pub fn bytes(&self) -> &Input {
        &self.bytes
    }

    pub fn unused_bits(&self) -> u8 {
        self.unused_bits
    }

    pub fn asserts_bit(&self, index: usize) -> bool {
        let byte_index = index / 8;
        if byte_index >= self.bytes.size() {
            return false;
        }
        let bit_index_in_byte = 7 - (index - byte_index * 8);
        let v = self.bytes[byte_index];
        v & (1 << bit_index_in_byte) != 0
    }
}

pub fn parse_bit_string(input: &Input) -> Option<BitString> {
    let mut r = ByteReader::new(input);
    let mut unused: u8 = 0;
    if !r.read_octet(&mut unused) {
        return None;
    }
    if unused > 7 {
        return None;
    }
    let mut bytes = Input::default();
    if !r.read_bytes(r.bytes_left(), &mut bytes) {
        return None;
    }
    if unused > 0 {
        if bytes.empty() {
            return None;
        }
        let last = bytes.back();
        let mask: u8 = 255 >> (8 - unused);
        if mask & last != 0 {
            return None;
        }
    }
    Some(BitString::new(&bytes, unused))
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct GeneralizedTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hours: u8,
    pub minutes: u8,
    pub seconds: u8,
}

impl GeneralizedTime {
    pub fn in_utc_time_range(&self) -> bool {
        self.year >= 1950 && self.year < 2050
    }

    pub fn less(&self, rhs: &GeneralizedTime) -> bool {
        if self.year != rhs.year {
            return self.year < rhs.year;
        }
        if self.month != rhs.month {
            return self.month < rhs.month;
        }
        if self.day != rhs.day {
            return self.day < rhs.day;
        }
        if self.hours != rhs.hours {
            return self.hours < rhs.hours;
        }
        if self.minutes != rhs.minutes {
            return self.minutes < rhs.minutes;
        }
        self.seconds < rhs.seconds
    }

    pub fn greater(&self, rhs: &GeneralizedTime) -> bool {
        rhs.less(self)
    }

    pub fn less_equal(&self, rhs: &GeneralizedTime) -> bool {
        !self.greater(rhs)
    }

    pub fn greater_equal(&self, rhs: &GeneralizedTime) -> bool {
        !self.less(rhs)
    }
}

pub fn parse_utc_time(input: &Input, value: &mut GeneralizedTime) -> bool {
    let mut r = ByteReader::new(input);
    let mut t = GeneralizedTime::default();
    if !decimal_string_to_uint16(&mut r, 2, &mut t.year)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.month)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.day)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.hours)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.minutes)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.seconds)
    {
        return false;
    }
    let mut z: u8 = 0;
    if !r.read_octet(&mut z) || z != b'Z' || r.has_more() {
        return false;
    }
    if t.year < 50 {
        t.year += 2000;
    } else {
        t.year += 1900;
    }
    if !validate_generalized_time(&t) {
        return false;
    }
    *value = t;
    true
}

pub fn parse_generalized_time(input: &Input, value: &mut GeneralizedTime) -> bool {
    let mut r = ByteReader::new(input);
    let mut t = GeneralizedTime::default();
    if !decimal_string_to_uint16(&mut r, 4, &mut t.year)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.month)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.day)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.hours)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.minutes)
        || !decimal_string_to_uint8(&mut r, 2, &mut t.seconds)
    {
        return false;
    }
    let mut z: u8 = 0;
    if !r.read_octet(&mut z) || z != b'Z' || r.has_more() {
        return false;
    }
    if !validate_generalized_time(&t) {
        return false;
    }
    *value = t;
    true
}

/// The string parsers below return the decoded text as bytes, as the C++
/// std::string and the Go string do: callers pass the same output to paths
/// that copy unvalidated certificate bytes.
pub fn parse_ia5_string(input: &Input, out: &mut Vec<u8>) -> bool {
    for &c in input.iter() {
        if c > 127 {
            return false;
        }
    }
    *out = input.to_vec();
    true
}

pub fn parse_visible_string(input: &Input, out: &mut Vec<u8>) -> bool {
    for &c in input.iter() {
        if c < 32 || c > 126 {
            return false;
        }
    }
    *out = input.to_vec();
    true
}

pub fn parse_printable_string(input: &Input, out: &mut Vec<u8>) -> bool {
    for &c in input.iter() {
        if !(mem::is_alpha(c) || c == b' ' || c >= b'\'' && c <= b':' || c == b'=' || c == b'?') {
            return false;
        }
    }
    *out = input.to_vec();
    true
}

pub fn parse_teletex_string_as_latin1(input: &Input, out: &mut Vec<u8>) -> bool {
    out.clear();
    let mut n = input.size();
    for &c in input.iter() {
        if c > 127 {
            n += 1;
        }
    }
    let mut b: Vec<u8> = Vec::with_capacity(n);
    for &u in input.iter() {
        if u <= 127 {
            b.push(u);
        } else {
            b.push(0xc0 | u >> 6);
            b.push(0x80 | (u & 0x3f));
        }
    }
    if b.len() != n {
        panic!("inconsistent UTF-8 length");
    }
    *out = b;
    true
}

pub fn parse_universal_string(input: &Input, out: &mut Vec<u8>) -> bool {
    if input.size() % 4 != 0 {
        return false;
    }
    let mut c = bs::CBS::default();
    c.init(input.as_bytes());
    let mut b = bs::CBB::default();
    // The closure stands in for Go's `defer b.Cleanup()`.
    let ok = (|| {
        if !b.init(input.size()) {
            return false;
        }
        while c.len() != 0 {
            let mut u: u32 = 0;
            if !c.get_utf32_be(&mut u) || !b.add_utf8(u) {
                return false;
            }
        }
        *out = b.data().to_vec();
        true
    })();
    b.cleanup();
    ok
}

pub fn parse_bmp_string(input: &Input, out: &mut Vec<u8>) -> bool {
    if input.size() % 2 != 0 {
        return false;
    }
    let mut c = bs::CBS::default();
    c.init(input.as_bytes());
    let mut b = bs::CBB::default();
    // The closure stands in for Go's `defer b.Cleanup()`.
    let ok = (|| {
        if !b.init(input.size()) {
            return false;
        }
        while c.len() != 0 {
            let mut u: u32 = 0;
            if !c.get_ucs2_be(&mut u) || !b.add_utf8(u) {
                return false;
            }
        }
        *out = b.data().to_vec();
        true
    })();
    b.cleanup();
    ok
}
