// © 2016 and later: Unicode, Inc. and others.
// Copyright (C) 1999-2015, International Business Machines Corporation and others.
// See licenses/icu.txt.
// Rust translation of base/third_party/icu/icu_utf.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Code points are base_icu::UChar32, a signed 32-bit integer.

pub(super) const CBU_SENTINEL: i32 = -1;

pub(super) fn cbu_is_surrogate(c: u16) -> bool {
    c & 0xf800 == 0xd800
}

pub(super) const CBU8_LEAD3_T1_BITS: &[u8; 16] =
    b"\x20\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x10\x30\x30";
pub(super) const CBU8_LEAD4_T1_BITS: &[u8; 16] =
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x1e\x0f\x0f\x0f\x00\x00\x00\x00";

pub(super) fn cbu8_is_single(c: i32) -> bool {
    c & 0x80 == 0
}

/// Returns the code point at `s[i]` and the offset after it.
pub(super) fn cbu8_next(s: &[u8], i: usize) -> (i32, usize) {
    cbu8_internal_next_or_sub(s, i, CBU_SENTINEL)
}

// The macro tests and consumes the trail bytes from left to right.
// A failed check substitutes sub without consuming the rejected byte.
pub(super) fn cbu8_internal_next_or_sub(s: &[u8], mut i: usize, sub: i32) -> (i32, usize) {
    let mut c = s[i] as i32;
    i += 1;
    if cbu8_is_single(c) {
        return (c, i);
    }
    if i == s.len() {
        return (sub, i);
    }
    let mut t: u8;
    if c >= 0xe0 {
        if c < 0xf0 {
            c &= 0xf;
            t = s[i];
            if CBU8_LEAD3_T1_BITS[c as usize] & (1u8 << (t >> 5)) == 0 {
                return (sub, i);
            }
            t &= 0x3f;
        } else {
            c -= 0xf0;
            if c > 4 {
                return (sub, i);
            }
            t = s[i];
            if CBU8_LEAD4_T1_BITS[(t >> 4) as usize] & (1u8 << c) == 0 {
                return (sub, i);
            }
            c = c << 6 | (t & 0x3f) as i32;
            i += 1;
            if i == s.len() {
                return (sub, i);
            }
            t = s[i].wrapping_sub(0x80);
            if t > 0x3f {
                return (sub, i);
            }
        }
        c = c << 6 | t as i32;
        i += 1;
        if i == s.len() {
            return (sub, i);
        }
    } else {
        if c < 0xc2 {
            return (sub, i);
        }
        c &= 0x1f;
    }
    t = s[i].wrapping_sub(0x80);
    if t > 0x3f {
        return (sub, i);
    }
    (c << 6 | t as i32, i + 1)
}

// The ICU append macros require an already validated code point.
pub(super) fn cbu8_append_unsafe(s: &mut Vec<u8>, c: i32) {
    let uc = c as u32;
    if uc <= 0x7f {
        s.push(uc as u8);
    } else {
        if uc <= 0x7ff {
            s.push((uc >> 6 | 0xc0) as u8);
        } else {
            if uc <= 0xffff {
                s.push((uc >> 12 | 0xe0) as u8);
            } else {
                s.push((uc >> 18 | 0xf0) as u8);
                s.push(((uc >> 12) & 0x3f | 0x80) as u8);
            }
            s.push(((uc >> 6) & 0x3f | 0x80) as u8);
        }
        s.push((uc & 0x3f | 0x80) as u8);
    }
}

pub(super) fn cbu16_is_single(c: u16) -> bool {
    !cbu_is_surrogate(c)
}

pub(super) fn cbu16_is_lead(c: u16) -> bool {
    c & 0xfc00 == 0xd800
}

pub(super) fn cbu16_is_trail(c: u16) -> bool {
    c & 0xfc00 == 0xdc00
}

pub(super) fn cbu16_is_surrogate(c: u16) -> bool {
    cbu_is_surrogate(c)
}

pub(super) fn cbu16_is_surrogate_lead(c: u16) -> bool {
    c & 0x400 == 0
}

pub(super) fn cbu16_get_supplementary(lead: u16, trail: u16) -> i32 {
    const SURROGATE_OFFSET: i32 = (0xd800 << 10) + 0xdc00 - 0x10000;
    ((lead as i32) << 10) + trail as i32 - SURROGATE_OFFSET
}

pub(super) fn cbu16_append_unsafe(s: &mut Vec<u16>, c: i32) {
    if c as u32 <= 0xffff {
        s.push(c as u16);
    } else {
        s.push(((c >> 10) + 0xd7c0) as u16);
        s.push((c & 0x3ff | 0xdc00) as u16);
    }
}
