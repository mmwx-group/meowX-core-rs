// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/varint/hpack_varint_encoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

/// HpackVarintEncoder::Encode: encodes |varint|, appending encoded data to
/// |*output|. Appends between 1 and 11 bytes in total.
pub fn encode_varint(high_bits: u8, prefix_length: u8, mut varint: u64, output: &mut Vec<u8>) {
    let prefix_mask = ((1u32 << prefix_length) - 1) as u8;
    if varint < prefix_mask as u64 {
        // The integer fits into the prefix in its entirety.
        let first_byte = high_bits | varint as u8;
        output.push(first_byte);
        return;
    }
    // Extension bytes are needed.
    let first_byte = high_bits | prefix_mask;
    output.push(first_byte);
    varint -= prefix_mask as u64;
    while varint >= 128 {
        // Encode the next seven bits, with continuation bit set to one.
        output.push(0x80 | (varint % 128) as u8);
        varint >>= 7;
    }
    // Encode final seven bits, with continuation bit set to zero.
    output.push(varint as u8);
}
