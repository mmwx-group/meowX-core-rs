// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/utf_string_conversions.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) const ERROR_CODE_POINT: i32 = 0xfffd;

// DoUTFConversion is the main driver of UTFConversion specialized for
// different source encodings. Both drivers append to dest.

pub(super) fn do_utf_conversion8(src: &[u8], dest: &mut Vec<u16>) -> bool {
    let mut success = true;
    let mut i = 0;
    while i < src.len() {
        let mut code_point;
        (code_point, i) = cbu8_next(src, i);
        if !is_valid_codepoint(code_point) {
            success = false;
            code_point = ERROR_CODE_POINT;
        }
        cbu16_append_unsafe(dest, code_point);
    }
    success
}

pub(super) fn do_utf_conversion16(src: &[u16], dest: &mut Vec<u8>) -> bool {
    let mut success = true;
    // The C++ lambda captures the flag. Here it is passed in.
    fn convert_single_char(c: u16, success: &mut bool) -> i32 {
        if !cbu16_is_single(c) || !is_valid_codepoint(c as i32) {
            *success = false;
            return ERROR_CODE_POINT;
        }
        c as i32
    }
    let mut i = 0;
    while i + 1 < src.len() {
        let mut code_point;
        if cbu16_is_lead(src[i]) && cbu16_is_trail(src[i + 1]) {
            code_point = cbu16_get_supplementary(src[i], src[i + 1]);
            if !is_valid_codepoint(code_point) {
                code_point = ERROR_CODE_POINT;
                success = false;
            }
            i += 2;
        } else {
            code_point = convert_single_char(src[i], &mut success);
            i += 1;
        }
        cbu8_append_unsafe(dest, code_point);
    }
    if i < src.len() {
        cbu8_append_unsafe(dest, convert_single_char(src[i], &mut success));
    }
    success
}

// kUtfConversionAsciiFastPath is disabled in the pinned build. The default
// path first checks the entire input for ASCII.
//
// The previous content of dest is replaced.
pub(super) fn utf_conversion<Src: CodeUnit, Dest: CodeUnit>(
    src: &[Src],
    dest: &mut Vec<Dest>,
    size_coefficient: usize,
    convert: fn(&[Src], &mut Vec<Dest>) -> bool,
) -> bool {
    dest.clear();
    if is_string_ascii(src) {
        dest.reserve(src.len());
        for &c in src {
            dest.push(Dest::from_u16(c.to_u16()));
        }
        return true;
    }
    let max_dest_len = src.len() * size_coefficient;
    dest.reserve(max_dest_len);
    convert(src, dest)
}

/// Converts UTF-8 to UTF-16 into `output`, replacing its content. Invalid
/// input is converted to U+FFFD. Returns false if there was any.
pub fn utf8_to_utf16_into(src: &[u8], output: &mut Vec<u16>) -> bool {
    utf_conversion(src, output, 1, do_utf_conversion8)
}

pub fn utf8_to_utf16(utf8: &[u8]) -> Vec<u16> {
    let mut ret = Vec::new();
    // Ignore the success flag of this call, it will do the best it can for
    // invalid input, which is what we want here.
    utf8_to_utf16_into(utf8, &mut ret);
    ret
}

// The Go version names this utf16ToUTF8. It differs from UTF16ToUTF8 only
// in the case of its first letter.
pub(super) fn utf16_to_utf8_into(src: &[u16], output: &mut Vec<u8>) -> bool {
    utf_conversion(src, output, 3, do_utf_conversion16)
}

/// The result is valid UTF-8, with U+FFFD in place of unpaired surrogates.
/// It is returned as bytes, like the other byte strings of this package.
pub fn utf16_to_utf8(utf16: &[u16]) -> Vec<u8> {
    let mut ret = Vec::new();
    // Ignore the success flag of this call, it will do the best it can for
    // invalid input, which is what we want here.
    utf16_to_utf8_into(utf16, &mut ret);
    ret
}
