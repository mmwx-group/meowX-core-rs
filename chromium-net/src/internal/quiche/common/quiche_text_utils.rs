// Copyright 2016 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/quiche_text_utils.h in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

pub(super) const LONGEST_EXPECTED_HEADER_NAME: usize = 37;
pub(super) const CACHE_LINE_SIZE: usize = 64;
pub(super) const HEADER_NAME_INLINE_STORAGE: usize =
    (LONGEST_EXPECTED_HEADER_NAME + CACHE_LINE_SIZE - 1) / CACHE_LINE_SIZE * CACHE_LINE_SIZE;

/// StringPieceCaseHash folds keys for QUICHE's case-insensitive maps and sets.
/// A Rust map hashes and compares the folded bytes; there is no inline
/// buffer to borrow, so `key` returns an owned key.
#[derive(Default)]
pub struct StringPieceCaseHash;

impl StringPieceCaseHash {
    pub fn key(&self, data: &[u8]) -> Vec<u8> {
        let mut lower = vec![0u8; data.len()];
        for i in 0..data.len() {
            let mut c = data[i];
            if c.is_ascii_uppercase() {
                c |= 32;
            }
            lower[i] = c;
        }
        lower
    }
}

/// to_lower folds ASCII letters and leaves non-ASCII bytes unchanged.
pub fn to_lower(data: &[u8]) -> Vec<u8> {
    ascii_str_to_lower(data)
}

pub fn contains_upper_case(data: &[u8]) -> bool {
    for i in 0..data.len() {
        if ascii_is_upper(data[i]) {
            return true;
        }
    }
    false
}

pub fn is_all_digits(data: &[u8]) -> bool {
    for i in 0..data.len() {
        if !ascii_is_digit(data[i]) {
            return false;
        }
    }
    true
}
