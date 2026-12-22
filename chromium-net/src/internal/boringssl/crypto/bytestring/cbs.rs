// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/bytestring/cbs.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package bytestring parses and builds length-prefixed byte strings and ASN.1
// values.

use super::*;
use crate::internal::boringssl::crypto::asn1;
use crate::internal::boringssl::crypto::internal::crypto_memcmp;
use crate::internal::boringssl::crypto::mem;

/// CBS is a non-owning cursor. Assignment copies its position, not its storage.
#[derive(Clone, Copy, Default)]
pub struct CBS<'a> {
    pub(super) data: &'a [u8],
}

/// strings.Cut(chars, "\x00"): the C functions take a NUL-terminated string.
fn cut_at_nul(chars: &str) -> &[u8] {
    let chars = chars.as_bytes();
    match chars.iter().position(|&b| b == 0) {
        Some(n) => &chars[..n],
        None => chars,
    }
}

impl<'a> CBS<'a> {
    pub fn new(data: &'a [u8]) -> CBS<'a> {
        CBS { data }
    }

    pub fn init(&mut self, data: &'a [u8]) {
        self.data = data;
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    fn get(&mut self, p: &mut &'a [u8], n: usize) -> bool {
        if self.data.len() < n {
            return false;
        }
        *p = &self.data[..n];
        self.data = &self.data[n..];
        true
    }

    pub fn skip(&mut self, n: usize) -> bool {
        let mut dummy: &[u8] = &[];
        self.get(&mut dummy, n)
    }

    pub fn stow(&self, out: &mut Vec<u8>) -> bool {
        *out = Vec::new();
        if self.len() == 0 {
            return true;
        }
        *out = mem::memdup(self.data);
        true
    }

    /// Strdup copies up to the first NUL. The bytes need not be UTF-8.
    pub fn strdup(&self, out: &mut Vec<u8>) -> bool {
        *out = mem::strndup(self.data);
        true
    }

    pub fn contains_zero_byte(&self) -> bool {
        self.data.contains(&0)
    }

    pub fn mem_equal(&self, data: &[u8]) -> bool {
        if data.len() != self.len() {
            return false;
        }
        crypto_memcmp(self.data, data) == 0
    }

    fn get_u(&mut self, out: &mut u64, n: usize) -> bool {
        let mut result = 0u64;
        let mut data: &[u8] = &[];
        if !self.get(&mut data, n) {
            return false;
        }
        for &b in data {
            result <<= 8;
            result |= u64::from(b);
        }
        *out = result;
        true
    }

    pub fn get_u8(&mut self, out: &mut u8) -> bool {
        let mut v: &[u8] = &[];
        if !self.get(&mut v, 1) {
            return false;
        }
        *out = v[0];
        true
    }

    pub fn get_u16(&mut self, out: &mut u16) -> bool {
        let mut v = 0u64;
        if !self.get_u(&mut v, 2) {
            return false;
        }
        *out = v as u16;
        true
    }

    pub fn get_u16_le(&mut self, out: &mut u16) -> bool {
        if !self.get_u16(out) {
            return false;
        }
        *out = out.swap_bytes();
        true
    }

    pub fn get_u24(&mut self, out: &mut u32) -> bool {
        let mut v = 0u64;
        if !self.get_u(&mut v, 3) {
            return false;
        }
        *out = v as u32;
        true
    }

    pub fn get_u32(&mut self, out: &mut u32) -> bool {
        let mut v = 0u64;
        if !self.get_u(&mut v, 4) {
            return false;
        }
        *out = v as u32;
        true
    }

    pub fn get_u32_le(&mut self, out: &mut u32) -> bool {
        if !self.get_u32(out) {
            return false;
        }
        *out = out.swap_bytes();
        true
    }

    pub fn get_u48(&mut self, out: &mut u64) -> bool {
        self.get_u(out, 6)
    }

    pub fn get_u64(&mut self, out: &mut u64) -> bool {
        self.get_u(out, 8)
    }

    pub fn get_u64_le(&mut self, out: &mut u64) -> bool {
        if !self.get_u(out, 8) {
            return false;
        }
        *out = out.swap_bytes();
        true
    }

    pub fn get_last_u8(&mut self, out: &mut u8) -> bool {
        if self.len() == 0 {
            return false;
        }
        let n = self.len() - 1;
        *out = self.data[n];
        self.data = &self.data[..n];
        true
    }

    pub fn get_bytes(&mut self, out: &mut CBS<'a>, n: usize) -> bool {
        let mut v: &[u8] = &[];
        if !self.get(&mut v, n) {
            return false;
        }
        out.init(v);
        true
    }

    pub fn copy_bytes(&mut self, out: &mut [u8]) -> bool {
        let mut v: &[u8] = &[];
        if !self.get(&mut v, out.len()) {
            return false;
        }
        out.copy_from_slice(v);
        true
    }

    fn get_length_prefixed(&mut self, out: &mut CBS<'a>, len_len: usize) -> bool {
        let mut n = 0u64;
        if !self.get_u(&mut n, len_len) {
            return false;
        }
        // The prefix is consumed even when the body is truncated.
        self.get_bytes(out, n as usize)
    }

    pub fn get_u8_length_prefixed(&mut self, out: &mut CBS<'a>) -> bool {
        self.get_length_prefixed(out, 1)
    }

    pub fn get_u16_length_prefixed(&mut self, out: &mut CBS<'a>) -> bool {
        self.get_length_prefixed(out, 2)
    }

    pub fn get_u24_length_prefixed(&mut self, out: &mut CBS<'a>) -> bool {
        self.get_length_prefixed(out, 3)
    }

    pub fn get_until_first(&mut self, out: &mut CBS<'a>, b: u8) -> bool {
        let Some(split) = self.data.iter().position(|&x| x == b) else {
            return false;
        };
        self.get_bytes(out, split)
    }

    pub fn get_until_first_of(&mut self, out: &mut CBS<'a>, chars: &str) -> bool {
        let chars = cut_at_nul(chars);
        let mut pos = 0;
        while pos < self.len() {
            let b = self.data[pos];
            if b == 0 || !chars.contains(&b) {
                pos += 1;
            } else {
                break;
            }
        }
        if pos == self.len() {
            return false;
        }
        self.get_bytes(out, pos)
    }

    pub fn get_until_first_not_of(&mut self, out: &mut CBS<'a>, chars: &str) -> bool {
        let chars = cut_at_nul(chars);
        let mut pos = 0;
        while pos < self.len() {
            let b = self.data[pos];
            if b != 0 && chars.contains(&b) {
                pos += 1;
            } else {
                break;
            }
        }
        if pos == self.len() {
            return false;
        }
        self.get_bytes(out, pos)
    }

    pub fn get_u64_decimal(&mut self, out: &mut u64) -> bool {
        let mut v = 0u64;
        let mut seen_digit = false;
        while self.len() != 0 {
            let b = self.data[0];
            if !mem::is_digit(b) {
                break;
            }
            self.skip(1);
            if (v == 0 && seen_digit) || v > u64::MAX / 10 || v * 10 > u64::MAX - u64::from(b - b'0') {
                return false;
            }
            v = v * 10 + u64::from(b - b'0');
            seen_digit = true;
        }
        *out = v;
        seen_digit
    }

    pub fn get_asn1_oid_component(&mut self, out: &mut u64) -> bool {
        let mut v = 0u64;
        loop {
            let mut b = 0u8;
            if !self.get_u8(&mut b) {
                return false;
            }
            if v >> (64 - 7) != 0 {
                return false;
            }
            if v == 0 && b == 0x80 {
                return false;
            }
            v = (v << 7) | u64::from(b & 0x7f);
            if b & 0x80 == 0 {
                break;
            }
        }
        *out = v;
        true
    }
}

pub const TAG_SHIFT: u32 = 24;

/// CBS_ASN1_TAG. Tags combine with `|`, `&` and `!` as in C, also with a plain
/// tag number on the right (`Tag::CONTEXT_SPECIFIC | Tag::CONSTRUCTED | 0`).
/// Operator traits do not work in constants; write `Tag(a.0 | b.0)` there.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag(pub u32);

impl Tag {
    pub const CONSTRUCTED: Tag = Tag(0x20 << TAG_SHIFT);
    pub const UNIVERSAL: Tag = Tag(0);
    pub const APPLICATION: Tag = Tag(0x40 << TAG_SHIFT);
    pub const CONTEXT_SPECIFIC: Tag = Tag(0x80 << TAG_SHIFT);
    pub const PRIVATE: Tag = Tag(0xc0 << TAG_SHIFT);
    pub const CLASS_MASK: Tag = Tag(0xc0 << TAG_SHIFT);
    pub const TAG_NUMBER_MASK: Tag = Tag((1 << (5 + TAG_SHIFT)) - 1);
    pub const BOOLEAN: Tag = Tag(1);
    pub const INTEGER: Tag = Tag(2);
    pub const BIT_STRING: Tag = Tag(3);
    pub const OCTET_STRING: Tag = Tag(4);
    pub const NULL: Tag = Tag(5);
    pub const OBJECT: Tag = Tag(6);
    pub const ENUMERATED: Tag = Tag(10);
    pub const UTF8_STRING: Tag = Tag(12);
    pub const SEQUENCE: Tag = Tag(16 | Tag::CONSTRUCTED.0);
    pub const SET: Tag = Tag(17 | Tag::CONSTRUCTED.0);
    pub const NUMERIC_STRING: Tag = Tag(18);
    pub const PRINTABLE_STRING: Tag = Tag(19);
    pub const T61_STRING: Tag = Tag(20);
    pub const VIDEOTEX_STRING: Tag = Tag(21);
    pub const IA5_STRING: Tag = Tag(22);
    pub const UTC_TIME: Tag = Tag(23);
    pub const GENERALIZED_TIME: Tag = Tag(24);
    pub const GRAPHIC_STRING: Tag = Tag(25);
    pub const VISIBLE_STRING: Tag = Tag(26);
    pub const GENERAL_STRING: Tag = Tag(27);
    pub const UNIVERSAL_STRING: Tag = Tag(28);
    pub const BMP_STRING: Tag = Tag(30);
}

impl std::ops::BitOr for Tag {
    type Output = Tag;
    fn bitor(self, rhs: Tag) -> Tag {
        Tag(self.0 | rhs.0)
    }
}

impl std::ops::BitOr<u32> for Tag {
    type Output = Tag;
    fn bitor(self, rhs: u32) -> Tag {
        Tag(self.0 | rhs)
    }
}

impl std::ops::BitAnd for Tag {
    type Output = Tag;
    fn bitand(self, rhs: Tag) -> Tag {
        Tag(self.0 & rhs.0)
    }
}

impl std::ops::Not for Tag {
    type Output = Tag;
    fn not(self) -> Tag {
        Tag(!self.0)
    }
}

impl<'a> CBS<'a> {
    fn parse_asn1_tag(&mut self, out: &mut Tag) -> bool {
        let mut tag_byte = 0u8;
        if !self.get_u8(&mut tag_byte) {
            return false;
        }
        let mut tag = (u32::from(tag_byte) & 0xe0) << TAG_SHIFT;
        let mut tag_number = u32::from(tag_byte & 0x1f);
        if tag_number == 0x1f {
            let mut v = 0u64;
            if !self.get_asn1_oid_component(&mut v) || v > u64::from(Tag::TAG_NUMBER_MASK.0) || v < 0x1f {
                return false;
            }
            tag_number = v as u32;
        }
        tag |= tag_number;
        if tag & !Tag::CONSTRUCTED.0 == 0 {
            return false;
        }
        *out = Tag(tag);
        true
    }

    // C: cbs_get_any_asn1_element (Go: getAnyASN1Element). `ber_found` and
    // `indefinite` are only written if `ber_ok` is set.
    #[allow(clippy::too_many_arguments)]
    fn cbs_get_any_asn1_element(
        &mut self,
        out: Option<&mut CBS<'a>>,
        out_tag: Option<&mut Tag>,
        out_header_len: Option<&mut usize>,
        ber_found: &mut bool,
        indefinite: &mut bool,
        ber_ok: bool,
    ) -> bool {
        let mut header = *self;
        let mut throwaway = CBS::default();
        let out = match out {
            Some(out) => out,
            None => &mut throwaway,
        };
        if ber_ok {
            *ber_found = false;
            *indefinite = false;
        }
        let mut tag = Tag(0);
        if !header.parse_asn1_tag(&mut tag) {
            return false;
        }
        if let Some(out_tag) = out_tag {
            *out_tag = tag;
        }
        let mut length_byte = 0u8;
        if !header.get_u8(&mut length_byte) {
            return false;
        }
        let header_len = self.len() - header.len();
        // Match the 64-bit size_t of the target build, including out_header_len
        // on invalid input. Check against the actual slice before converting to usize.
        let mut length: u64;
        if length_byte & 0x80 == 0 {
            length = u64::from(length_byte) + header_len as u64;
            if let Some(out_header_len) = out_header_len {
                *out_header_len = header_len;
            }
        } else {
            let num_bytes = usize::from(length_byte & 0x7f);
            let mut len64 = 0u64;
            if ber_ok && tag & Tag::CONSTRUCTED != Tag(0) && num_bytes == 0 {
                if let Some(out_header_len) = out_header_len {
                    *out_header_len = header_len;
                }
                *ber_found = true;
                *indefinite = true;
                return self.get_bytes(out, header_len);
            }
            if num_bytes == 0 || num_bytes > 4 {
                return false;
            }
            if !header.get_u(&mut len64, num_bytes) {
                return false;
            }
            if len64 < 128 {
                if ber_ok {
                    *ber_found = true;
                } else {
                    return false;
                }
            }
            if len64 >> ((num_bytes - 1) * 8) == 0 {
                if ber_ok {
                    *ber_found = true;
                } else {
                    return false;
                }
            }
            length = len64;
            if length.wrapping_add(header_len as u64).wrapping_add(num_bytes as u64) < length {
                return false;
            }
            length += (header_len + num_bytes) as u64;
            if let Some(out_header_len) = out_header_len {
                *out_header_len = header_len + num_bytes;
            }
        }
        if length > self.len() as u64 {
            return false;
        }
        self.get_bytes(out, length as usize)
    }

    pub fn get_any_asn1(&mut self, mut out: Option<&mut CBS<'a>>, out_tag: Option<&mut Tag>) -> bool {
        let mut header_len = 0usize;
        if !self.get_any_asn1_element(out.as_deref_mut(), out_tag, Some(&mut header_len)) {
            return false;
        }
        if let Some(out) = out {
            if !out.skip(header_len) {
                return false;
            }
        }
        true
    }

    pub fn get_any_asn1_element(
        &mut self,
        out: Option<&mut CBS<'a>>,
        out_tag: Option<&mut Tag>,
        out_header_len: Option<&mut usize>,
    ) -> bool {
        self.cbs_get_any_asn1_element(out, out_tag, out_header_len, &mut false, &mut false, false)
    }

    pub fn get_any_ber_asn1_element(
        &mut self,
        out: Option<&mut CBS<'a>>,
        out_tag: Option<&mut Tag>,
        out_header_len: Option<&mut usize>,
        ber_found: Option<&mut bool>,
        indefinite: &mut bool,
    ) -> bool {
        let mut ber_found_temp = false;
        let ber_found = match ber_found {
            Some(ber_found) => ber_found,
            None => &mut ber_found_temp,
        };
        self.cbs_get_any_asn1_element(out, out_tag, out_header_len, ber_found, indefinite, true)
    }

    // C: cbs_get_asn1 (Go: getASN1).
    fn cbs_get_asn1(&mut self, out: &mut CBS<'a>, expected: Tag, skip: bool) -> bool {
        let mut header_len = 0usize;
        let mut tag = Tag(0);
        // The original checks the tag only after consuming the complete element.
        if !self.get_any_asn1_element(Some(&mut *out), Some(&mut tag), Some(&mut header_len))
            || tag != expected
        {
            return false;
        }
        if skip && !out.skip(header_len) {
            return false;
        }
        true
    }

    /// Where the C or Go caller passes NULL for `out`, pass `&mut CBS::default()`.
    pub fn get_asn1(&mut self, out: &mut CBS<'a>, tag: Tag) -> bool {
        self.cbs_get_asn1(out, tag, true)
    }

    /// Where the C or Go caller passes NULL for `out`, pass `&mut CBS::default()`.
    pub fn get_asn1_element(&mut self, out: &mut CBS<'a>, tag: Tag) -> bool {
        self.cbs_get_asn1(out, tag, false)
    }

    pub fn peek_any_asn1_tag(&self) -> Tag {
        let mut c = *self;
        let mut tag = Tag(0);
        if !c.parse_asn1_tag(&mut tag) {
            return Tag(0);
        }
        tag
    }

    pub fn peek_asn1_tag(&self, tag: Tag) -> bool {
        let actual = self.peek_any_asn1_tag();
        actual != Tag(0) && actual == tag
    }

    pub fn get_asn1_uint64(&mut self, out: &mut u64) -> bool {
        self.get_asn1_uint64_with_tag(out, Tag::INTEGER)
    }

    pub fn get_asn1_uint64_with_tag(&mut self, out: &mut u64, tag: Tag) -> bool {
        let mut b = CBS::default();
        if !self.get_asn1(&mut b, tag) || !b.is_unsigned_asn1_integer() {
            return false;
        }
        *out = 0;
        for &x in b.data {
            if *out >> 56 != 0 {
                return false;
            }
            *out <<= 8;
            *out |= u64::from(x);
        }
        true
    }

    pub fn get_asn1_int64(&mut self, out: &mut i64) -> bool {
        self.get_asn1_int64_with_tag(out, Tag::INTEGER)
    }

    pub fn get_asn1_int64_with_tag(&mut self, out: &mut i64, tag: Tag) -> bool {
        let mut b = CBS::default();
        let mut negative = false;
        if !self.get_asn1(&mut b, tag) || !b.is_valid_asn1_integer(Some(&mut negative)) {
            return false;
        }
        if b.len() > 8 {
            return false;
        }
        let mut sign_extend = [0u8; 8];
        if negative {
            for x in sign_extend.iter_mut() {
                *x = 255;
            }
        }
        sign_extend[8 - b.len()..].copy_from_slice(b.data);
        *out = i64::from_be_bytes(sign_extend);
        true
    }

    pub fn get_asn1_bool(&mut self, out: &mut bool) -> bool {
        let mut b = CBS::default();
        if !self.get_asn1(&mut b, Tag::BOOLEAN) || b.len() != 1 {
            return false;
        }
        let v = b.data[0];
        if v != 0 && v != 255 {
            return false;
        }
        *out = v != 0;
        true
    }

    pub fn get_optional_asn1(
        &mut self,
        out: Option<&mut CBS<'a>>,
        out_present: Option<&mut bool>,
        tag: Tag,
    ) -> bool {
        let mut present = false;
        if self.peek_asn1_tag(tag) {
            let mut throwaway = CBS::default();
            let out = match out {
                Some(out) => out,
                None => &mut throwaway,
            };
            if !self.get_asn1(out, tag) {
                return false;
            }
            present = true;
        }
        if let Some(out_present) = out_present {
            *out_present = present;
        }
        true
    }

    pub fn get_optional_asn1_octet_string(
        &mut self,
        out: &mut CBS<'a>,
        out_present: Option<&mut bool>,
        tag: Tag,
    ) -> bool {
        let mut child = CBS::default();
        let mut present = false;
        if !self.get_optional_asn1(Some(&mut child), Some(&mut present), tag) {
            return false;
        }
        if present {
            if !child.get_asn1(out, Tag::OCTET_STRING) || child.len() != 0 {
                return false;
            }
        } else {
            out.init(&[]);
        }
        if let Some(out_present) = out_present {
            *out_present = present;
        }
        true
    }

    pub fn get_optional_asn1_uint64(&mut self, out: &mut u64, tag: Tag, def: u64) -> bool {
        let mut child = CBS::default();
        let mut present = false;
        if !self.get_optional_asn1(Some(&mut child), Some(&mut present), tag) {
            return false;
        }
        if present {
            if !child.get_asn1_uint64(out) || child.len() != 0 {
                return false;
            }
        } else {
            *out = def;
        }
        true
    }

    pub fn get_optional_asn1_bool(&mut self, out: &mut bool, tag: Tag, def: bool) -> bool {
        let mut child = CBS::default();
        let mut child2 = CBS::default();
        let mut present = false;
        if !self.get_optional_asn1(Some(&mut child), Some(&mut present), tag) {
            return false;
        }
        if present {
            if !child.get_asn1(&mut child2, Tag::BOOLEAN) || child2.len() != 1 || child.len() != 0 {
                return false;
            }
            let boolean = child2.data[0];
            if boolean == 0 {
                *out = false;
            } else if boolean == 0xff {
                *out = true;
            } else {
                return false;
            }
        } else {
            *out = def;
        }
        true
    }

    pub fn is_valid_asn1_bit_string(&self) -> bool {
        let mut c = *self;
        let mut num_unused_bits = 0u8;
        if !c.get_u8(&mut num_unused_bits) || num_unused_bits > 7 {
            return false;
        }
        if num_unused_bits == 0 {
            return true;
        }
        let mut last = 0u8;
        if !c.get_last_u8(&mut last) || last & ((1 << num_unused_bits) - 1) != 0 {
            return false;
        }
        true
    }

    pub fn asn1_bit_string_has_bit(&self, bit: u32) -> bool {
        if !self.is_valid_asn1_bit_string() {
            return false;
        }
        let byte_num = (bit >> 3) as usize + 1;
        let bit_num = 7 - (bit & 7);
        byte_num < self.len() && self.data[byte_num] & (1 << bit_num) != 0
    }

    pub fn is_valid_asn1_integer(&self, is_negative: Option<&mut bool>) -> bool {
        let mut c = *self;
        let mut first_byte = 0u8;
        let mut second_byte = 0u8;
        if !c.get_u8(&mut first_byte) {
            return false;
        }
        if let Some(is_negative) = is_negative {
            *is_negative = first_byte & 0x80 != 0;
        }
        if !c.get_u8(&mut second_byte) {
            return true;
        }
        if (first_byte == 0 && second_byte & 0x80 == 0) || (first_byte == 0xff && second_byte & 0x80 != 0) {
            return false;
        }
        true
    }

    pub fn is_unsigned_asn1_integer(&self) -> bool {
        let mut is_negative = false;
        self.is_valid_asn1_integer(Some(&mut is_negative)) && !is_negative
    }

    pub fn is_valid_asn1_oid(&self) -> bool {
        let mut c = *self;
        if c.len() == 0 {
            return false;
        }
        let mut v = 0u8;
        let mut prev = 0u8;
        while c.get_u8(&mut v) {
            if prev & 0x80 == 0 && v == 0x80 {
                return false;
            }
            prev = v;
        }
        prev & 0x80 == 0
    }

    pub fn asn1_oid_to_text(&self) -> Option<String> {
        let mut c = *self;
        let mut cbb = CBB::default();
        let mut v = 0u64;
        let mut txt = Vec::new();
        if !cbb.init(32) {
            return None;
        }
        if !c.get_asn1_oid_component(&mut v) {
            return None;
        }
        if v >= 80 {
            if !cbb.add_bytes(b"2.") || !cbb.add_decimal_ascii(v - 80) {
                return None;
            }
        } else if !cbb.add_decimal_ascii(v / 40) || !cbb.add_u8(b'.') || !cbb.add_decimal_ascii(v % 40) {
            return None;
        }
        while c.len() != 0 {
            if !c.get_asn1_oid_component(&mut v) || !cbb.add_u8(b'.') || !cbb.add_decimal_ascii(v) {
                return None;
            }
        }
        // C also appends a NUL here; a String records its own length.
        if !cbb.finish(&mut txt) {
            return None;
        }
        String::from_utf8(txt).ok()
    }

    pub fn is_valid_asn1_relative_oid(&self) -> bool {
        self.is_valid_asn1_oid()
    }

    pub fn asn1_relative_oid_to_text(&self) -> Option<String> {
        let mut b = CBB::default();
        if !b.init(32) {
            return None;
        }
        if !b.add_asn1_relative_oid_from_der_to_text(self.data) {
            return None;
        }
        let mut txt = Vec::new();
        if !b.finish(&mut txt) {
            return None;
        }
        String::from_utf8(txt).ok()
    }

    fn get_two_digits(&mut self, out: &mut i32) -> bool {
        let mut first_digit = 0u8;
        let mut second_digit = 0u8;
        if !self.get_u8(&mut first_digit) {
            return false;
        }
        if !mem::is_digit(first_digit) {
            return false;
        }
        if !self.get_u8(&mut second_digit) {
            return false;
        }
        if !mem::is_digit(second_digit) {
            return false;
        }
        *out = i32::from(first_digit - b'0') * 10 + i32::from(second_digit - b'0');
        true
    }
}

fn is_valid_day(year: i32, month: i32, day: i32) -> bool {
    if day < 1 {
        return false;
    }
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => day <= 31,
        4 | 6 | 9 | 11 => day <= 30,
        2 => {
            if year % 4 == 0 && year % 100 != 0 || year % 400 == 0 {
                day <= 29
            } else {
                day <= 28
            }
        }
        _ => false,
    }
}

impl<'a> CBS<'a> {
    fn parse_rfc5280_time_internal(
        &self,
        generalized: bool,
        allow_timezone_offset: bool,
        out: Option<&mut asn1::TM>,
    ) -> bool {
        let mut c = *self;
        let (mut year, mut month, mut day, mut hour) = (0i32, 0i32, 0i32, 0i32);
        let (mut min, mut sec, mut tmp) = (0i32, 0i32, 0i32);
        let mut tz = 0u8;
        if generalized {
            if !c.get_two_digits(&mut tmp) {
                return false;
            }
            year = tmp * 100;
            if !c.get_two_digits(&mut tmp) {
                return false;
            }
            year += tmp;
        } else {
            year += 1900;
            if !c.get_two_digits(&mut tmp) {
                return false;
            }
            year += tmp;
            if year < 1950 {
                year += 100;
            }
            if year >= 2050 {
                return false;
            }
        }
        if !c.get_two_digits(&mut month)
            || month < 1
            || month > 12
            || !c.get_two_digits(&mut day)
            || !is_valid_day(year, month, day)
            || !c.get_two_digits(&mut hour)
            || hour > 23
            || !c.get_two_digits(&mut min)
            || min > 59
            || !c.get_two_digits(&mut sec)
            || sec > 59
            || !c.get_u8(&mut tz)
        {
            return false;
        }
        let mut offset_sign = 0i32;
        match tz {
            b'Z' => {}
            b'+' => offset_sign = -1,
            b'-' => offset_sign = 1,
            _ => return false,
        }
        let mut offset_seconds = 0i32;
        if offset_sign != 0 {
            if !allow_timezone_offset {
                return false;
            }
            let mut offset_hours = 0i32;
            let mut offset_minutes = 0i32;
            if !c.get_two_digits(&mut offset_hours)
                || offset_hours > 23
                || !c.get_two_digits(&mut offset_minutes)
                || offset_minutes > 59
            {
                return false;
            }
            offset_seconds = offset_sign * (offset_hours * 3600 + offset_minutes * 60);
        }
        if c.len() != 0 {
            return false;
        }
        if let Some(out) = out {
            out.year = year - 1900;
            out.mon = month - 1;
            out.mday = day;
            out.hour = hour;
            out.min = min;
            out.sec = sec;
            if offset_seconds != 0 && !asn1::gm_time_adj(out, 0, i64::from(offset_seconds)) {
                return false;
            }
        }
        true
    }

    pub fn parse_generalized_time(&self, out: Option<&mut asn1::TM>, allow_timezone_offset: bool) -> bool {
        self.parse_rfc5280_time_internal(true, allow_timezone_offset, out)
    }

    pub fn parse_utc_time(&self, out: Option<&mut asn1::TM>, allow_timezone_offset: bool) -> bool {
        self.parse_rfc5280_time_internal(false, allow_timezone_offset, out)
    }
}
