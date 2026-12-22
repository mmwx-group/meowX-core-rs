// Copyright 2020 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/padding_utils.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492 internal/net/tools/naive/padding_utils.go).

use std::sync::OnceLock;

use crate::internal::quiche::http2::hpack::hpack_huffman_code_vector;

fn nonindex_codes() -> &'static [u8; 17] {
    // Separate clients can create their delegates concurrently.
    static NONINDEX_CODES: OnceLock<[u8; 17]> = OnceLock::new();
    NONINDEX_CODES.get_or_init(|| {
        let mut codes = [0; 17];
        let mut i = 0;
        for symbol in hpack_huffman_code_vector() {
            if (0x20..=0x7f).contains(&symbol.id) && symbol.length >= 8 {
                if i >= codes.len() {
                    break;
                }
                codes[i] = symbol.id as u8;
                i += 1;
            }
        }
        assert_eq!(i, codes.len(), "missing HPACK nonindex codes");
        codes
    })
}

pub(super) fn fill_nonindex_header_value(mut unique_bits: u64, span: &mut [u8]) {
    let nonindex_codes = nonindex_codes();
    let first = span.len().min(16);
    for b in &mut span[..first] {
        *b = nonindex_codes[(unique_bits & 0b1111) as usize];
        unique_bits >>= 4;
    }
    for b in &mut span[first..] {
        *b = nonindex_codes[16];
    }
}
