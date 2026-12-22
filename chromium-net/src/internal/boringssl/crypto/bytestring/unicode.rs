// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/bytestring/unicode.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

fn is_valid_code_point(v: u32) -> bool {
    // References in the following are to Unicode 15.0.0.
    //
    // The Unicode space runs from zero to 0x10ffff (3.4 D9).
    //
    // Values 0x...fffe, 0x...ffff, and 0xfdd0-0xfdef are permanently reserved
    // as noncharacters (3.4 D14). See also 23.7. As our APIs are intended for
    // "open interchange", such as ASN.1, we reject them.
    //
    // Surrogate code points are invalid (3.2 C1).
    if v > 0x10ffff || v & 0xfffe == 0xfffe || (v >= 0xfdd0 && v <= 0xfdef) || (v >= 0xd800 && v <= 0xdfff) {
        return false;
    }
    true
}

/// bottom_bits returns a byte with the bottom `n` bits set.
fn bottom_bits(n: u32) -> u8 {
    ((1u32 << n) - 1) as u8
}

/// top_bits returns a byte with the top `n` bits set.
fn top_bits(n: u32) -> u8 {
    !bottom_bits(8 - n)
}

impl CBS<'_> {
    pub fn get_utf8(&mut self, out: &mut u32) -> bool {
        let mut x = 0u8;
        if !self.get_u8(&mut x) {
            return false;
        }
        if x <= 0x7f {
            *out = u32::from(x);
            return true;
        }
        let mut v: u32;
        let lower: u32;
        let n: usize;
        if x & top_bits(3) == top_bits(2) {
            v = u32::from(x & bottom_bits(5));
            n = 1;
            lower = 0x80;
        } else if x & top_bits(4) == top_bits(3) {
            v = u32::from(x & bottom_bits(4));
            n = 2;
            lower = 0x800;
        } else if x & top_bits(5) == top_bits(4) {
            v = u32::from(x & bottom_bits(3));
            n = 3;
            lower = 0x10000;
        } else {
            return false;
        }
        for _ in 0..n {
            if !self.get_u8(&mut x) || x & top_bits(2) != top_bits(1) {
                return false;
            }
            v <<= 6;
            v |= u32::from(x & bottom_bits(6));
        }
        if !is_valid_code_point(v) || v < lower {
            return false;
        }
        *out = v;
        true
    }

    pub fn get_latin1(&mut self, out: &mut u32) -> bool {
        let mut x = 0u8;
        if !self.get_u8(&mut x) {
            return false;
        }
        *out = u32::from(x);
        true
    }

    pub fn get_ucs2_be(&mut self, out: &mut u32) -> bool {
        // Note UCS-2 (used by BMPString) does not support surrogates.
        let mut x = 0u16;
        if !self.get_u16(&mut x) || !is_valid_code_point(u32::from(x)) {
            return false;
        }
        *out = u32::from(x);
        true
    }

    pub fn get_utf32_be(&mut self, out: &mut u32) -> bool {
        self.get_u32(out) && is_valid_code_point(*out)
    }
}

pub fn get_utf8_len(u: u32) -> usize {
    if u <= 0x7f {
        return 1;
    }
    if u <= 0x7ff {
        return 2;
    }
    if u <= 0xffff {
        return 3;
    }
    4
}

impl CBB {
    pub fn add_utf8(&mut self, u: u32) -> bool {
        if !is_valid_code_point(u) {
            return false;
        }
        if u <= 0x7f {
            return self.add_u8(u as u8);
        }
        if u <= 0x7ff {
            return self.add_u8(top_bits(2) | (u >> 6) as u8)
                && self.add_u8(top_bits(1) | (u as u8 & bottom_bits(6)));
        }
        if u <= 0xffff {
            return self.add_u8(top_bits(3) | (u >> 12) as u8)
                && self.add_u8(top_bits(1) | ((u >> 6) as u8 & bottom_bits(6)))
                && self.add_u8(top_bits(1) | (u as u8 & bottom_bits(6)));
        }
        if u <= 0x10ffff {
            return self.add_u8(top_bits(4) | (u >> 18) as u8)
                && self.add_u8(top_bits(1) | ((u >> 12) as u8 & bottom_bits(6)))
                && self.add_u8(top_bits(1) | ((u >> 6) as u8 & bottom_bits(6)))
                && self.add_u8(top_bits(1) | (u as u8 & bottom_bits(6)));
        }
        false
    }

    pub fn add_latin1(&mut self, u: u32) -> bool {
        u <= 0xff && self.add_u8(u as u8)
    }

    pub fn add_ucs2_be(&mut self, u: u32) -> bool {
        u <= 0xffff && is_valid_code_point(u) && self.add_u16(u as u16)
    }

    pub fn add_utf32_be(&mut self, u: u32) -> bool {
        is_valid_code_point(u) && self.add_u32(u)
    }
}
