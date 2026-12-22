// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/base64.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::modp_b64;

pub(super) fn base64_encode_append_modp_b64(input: &[u8], output: &mut Vec<u8>) {
    if input.len() > modp_b64::MAX_INPUT_LEN {
        panic!("base64 input too large");
    }
    let encode_data_len = modp_b64::encode_data_len(input.len());
    if encode_data_len > isize::MAX as usize - output.len() {
        panic!("base64 output too large");
    }
    let after_size = output.len() + encode_data_len;
    output.resize(after_size, 0);
    let write = &mut output[after_size - encode_data_len..];
    let written_size = modp_b64::encode_data(write, input);
    if written_size != write.len() {
        panic!("incorrect base64 length");
    }
}

/// The result only holds characters of the base64 alphabet, so it is a
/// `String`. The input is arbitrary bytes.
pub fn base64_encode(input: &[u8]) -> String {
    let mut output = Vec::new();
    base64_encode_append(input, &mut output);
    String::from_utf8(output).expect("base64 output is ASCII")
}

pub fn base64_encode_append(input: &[u8], output: &mut Vec<u8>) {
    // kSimdutfBase64Encode is disabled in the pinned build.
    base64_encode_append_modp_b64(input, output)
}
