// Copyright (c) 2005, 2006 Nick Galbreath. See licenses/modp_b64.txt.
// Rust translation of third_party/modp_b64/modp_b64.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! modp_b64 implements the encoder used by Chromium's Base64Encode.

use super::*;

// The length of the output must fit in a signed, pointer-sized integer.
pub const MAX_INPUT_LEN: usize = (isize::MAX as usize - 1) / 4 * 3;

pub fn encode_data_len(n: usize) -> usize {
    (n + 2) / 3 * 4
}

/// encode_data writes into an encode_data_len(input.len())-byte destination
/// and returns the number of bytes written.
pub fn encode_data(dest: &mut [u8], input: &[u8]) -> usize {
    let mut i = 0;
    let mut p = 0;

    if input.len() > 2 {
        while i < input.len() - 2 {
            let (t1, t2, t3) = (input[i], input[i + 1], input[i + 2]);
            dest[p] = E0[t1 as usize];
            dest[p + 1] = E1[(((t1 & 0x03) << 4) | ((t2 >> 4) & 0x0f)) as usize];
            dest[p + 2] = E1[(((t2 & 0x0f) << 2) | ((t3 >> 6) & 0x03)) as usize];
            dest[p + 3] = E2[t3 as usize];
            p += 4;
            i += 3;
        }
    }
    match input.len() - i {
        0 => {}
        1 => {
            let t1 = input[i];
            dest[p] = E0[t1 as usize];
            dest[p + 1] = E1[((t1 & 0x03) << 4) as usize];
            dest[p + 2] = CHAR_PAD;
            dest[p + 3] = CHAR_PAD;
            p += 4;
        }
        _ => {
            // 2
            let (t1, t2) = (input[i], input[i + 1]);
            dest[p] = E0[t1 as usize];
            dest[p + 1] = E1[(((t1 & 0x03) << 4) | ((t2 >> 4) & 0x0f)) as usize];
            dest[p + 2] = E2[((t2 & 0x0f) << 2) as usize];
            dest[p + 3] = CHAR_PAD;
            p += 4;
        }
    }
    p
}
