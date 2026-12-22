// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_tag.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

pub(super) fn quic_tag_to_string(mut tag: u32) -> String {
    if tag == 0 {
        return "0".to_string();
    }
    let mut chars = [0u8; 4];
    let mut ascii = true;
    let orig_tag = tag;
    for i in 0..chars.len() {
        chars[i] = tag as u8;
        if (chars[i] == 0 || chars[i] == 0xff) && i == chars.len() - 1 {
            chars[i] = b' ';
        }
        if chars[i] < 0x20 || chars[i] > 0x7e {
            ascii = false;
            break;
        }
        tag >>= 8;
    }
    if ascii {
        return chars.iter().map(|&c| c as char).collect();
    }
    orig_tag.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) const fn make_quic_tag(a: u8, b: u8, c: u8, d: u8) -> u32 {
    a as u32 | (b as u32) << 8 | (c as u32) << 16 | (d as u32) << 24
}
