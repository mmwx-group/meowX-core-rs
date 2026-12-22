// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/lookup_string_in_fixed_set.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

pub(super) const RULE_EXCEPTION: u8 = 1 << 0;
pub(super) const RULE_WILDCARD: u8 = 1 << 1;
pub(super) const RULE_PRIVATE: u8 = 1 << 2;

// Read the next offset from `b`, advance `offset` by that amount and step
// `b` to the following offset, or empty it after the last one.
fn get_next_offset<'a>(b: &mut &'a [u8], offset: &mut &'a [u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let v: &'a [u8] = *b;
    let n: usize;
    let step: usize;
    match v[0] & 0x60 {
        0x60 => {
            n = ((v[0] & 31) as usize) << 16 | (v[1] as usize) << 8 | v[2] as usize;
            step = 3;
        }
        0x40 => {
            n = ((v[0] & 31) as usize) << 8 | v[1] as usize;
            step = 2;
        }
        _ => {
            n = (v[0] & 63) as usize;
            step = 1;
        }
    }
    let o: &'a [u8] = *offset;
    *offset = &o[n..];
    if v[0] & 0x80 != 0 {
        *b = &[];
    } else {
        *b = &v[step..];
    }
    true
}

fn is_eol(v: u8) -> bool {
    v & 0x80 != 0
}

fn is_match(v: u8, key: u8) -> bool {
    v & 0x7f == key
}

fn get_return_value(v: u8) -> Option<u8> {
    if v & 0xe0 == 0x80 {
        return Some(v & 0x1f);
    }
    None
}

pub(super) struct FixedSetIncrementalLookup<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) bytes_starts_with_label_character: bool,
}

impl<'a> FixedSetIncrementalLookup<'a> {
    pub(super) fn new(graph: &'a [u8]) -> Self {
        FixedSetIncrementalLookup {
            bytes: graph,
            bytes_starts_with_label_character: false,
        }
    }

    pub(super) fn advance(&mut self, input: u8) -> bool {
        if self.bytes.is_empty() {
            return false;
        }
        if input >= 0x20 && input < 0x80 {
            if self.bytes_starts_with_label_character {
                let is_last_char_in_label = is_eol(self.bytes[0]);
                if is_match(self.bytes[0], input) {
                    self.bytes = &self.bytes[1..];
                    self.bytes_starts_with_label_character = !is_last_char_in_label;
                    return true;
                }
            } else {
                let mut offset_bytes = self.bytes;
                while get_next_offset(&mut self.bytes, &mut offset_bytes) {
                    let is_last_char_in_label = is_eol(offset_bytes[0]);
                    if is_match(offset_bytes[0], input) {
                        self.bytes = &offset_bytes[1..];
                        self.bytes_starts_with_label_character = !is_last_char_in_label;
                        return true;
                    }
                }
            }
        }
        self.bytes = &[];
        self.bytes_starts_with_label_character = false;
        false
    }

    pub(super) fn get_result_for_current_sequence(&self) -> Option<u8> {
        if self.bytes_starts_with_label_character {
            return get_return_value(self.bytes[0]);
        }
        let mut temp_bytes = self.bytes;
        let mut offset_bytes = self.bytes;
        while get_next_offset(&mut temp_bytes, &mut offset_bytes) {
            if let Some(ret) = get_return_value(offset_bytes[0]) {
                return Some(ret);
            }
        }
        None
    }
}

pub(super) fn lookup_string_in_fixed_set(graph: &[u8], key: &[u8]) -> Option<u8> {
    let mut lookup = FixedSetIncrementalLookup::new(graph);
    for &c in key {
        if !lookup.advance(c) {
            return None;
        }
    }
    lookup.get_result_for_current_sequence()
}

pub(super) struct SuffixMatch<'a> {
    pub(super) tags: u8,
    pub(super) suffix: &'a [u8],
}

// Go returns (suffixMatch, bool) where the bool is "suffix is not empty".
pub(super) fn lookup_suffix_in_reversed_set<'a>(
    graph: &[u8],
    include_private: bool,
    host: &'a [u8],
) -> Option<SuffixMatch<'a>> {
    let mut lookup = FixedSetIncrementalLookup::new(graph);
    let mut result = SuffixMatch {
        tags: 0,
        suffix: &[],
    };
    let mut pos = host.len();
    while pos > 0 && lookup.advance(host[pos - 1]) {
        pos -= 1;
        if pos == 0 || host[pos - 1] == b'.' {
            if let Some(v) = lookup.get_result_for_current_sequence() {
                if v & RULE_PRIVATE != 0 && !include_private {
                    break;
                }
                result = SuffixMatch {
                    tags: v,
                    suffix: &host[pos..],
                };
            }
        }
    }
    if result.suffix.is_empty() {
        return None;
    }
    Some(result)
}
