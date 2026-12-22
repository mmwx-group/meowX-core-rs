// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/utf_string_conversion_utils.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) fn is_valid_codepoint(code_point: i32) -> bool {
    // Excludes code points that are not Unicode scalar values, i.e.
    // surrogate code points ([0xD800, 0xDFFF]). Additionally, excludes
    // code points larger than 0x10FFFF (the highest codepoint allowed).
    // Non-characters and unassigned code points are allowed.
    // https://unicode.org/glossary/#unicode_scalar_value
    (0..0xd800).contains(&code_point) || (0xe000..=0x10ffff).contains(&code_point)
}

// ReadUnicodeCharacter and ReadUnicodeCharacterW read the code point that
// starts at `*char_index` and leave the index on the last code unit they
// consumed, so that a loop can increment it to reach the next character.
// They return the code point and whether it is valid. The code point of an
// invalid sequence is not meaningful.

pub fn read_unicode_character(src: &[u8], char_index: &mut usize) -> (i32, bool) {
    if *char_index >= src.len() {
        return (0, false);
    }
    let (code_point, next) = cbu8_next(src, *char_index);
    // The ICU macro above moves to the next char, we want to point to the
    // last char consumed.
    *char_index = next - 1;
    (code_point, is_valid_codepoint(code_point))
}

pub fn read_unicode_character_w(src: &[u16], char_index: &mut usize) -> (i32, bool) {
    if *char_index >= src.len() {
        return (0, false);
    }
    let code_point;
    if cbu16_is_surrogate(src[*char_index]) {
        if !cbu16_is_surrogate_lead(src[*char_index])
            || *char_index >= src.len() - 1
            || !cbu16_is_trail(src[*char_index + 1])
        {
            // Invalid surrogate pair.
            return (0, false);
        }
        // Valid surrogate pair.
        code_point = cbu16_get_supplementary(src[*char_index], src[*char_index + 1]);
        *char_index += 1;
    } else {
        // Not a surrogate, just one 16-bit word.
        code_point = src[*char_index] as i32;
    }
    (code_point, is_valid_codepoint(code_point))
}
