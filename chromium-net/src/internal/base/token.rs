// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/token.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use std::io;

/// Token stores the high and low words in the order used by base::Token.
/// The derived ordering compares the high word first, like `less`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Token(pub [u64; 2]);

impl Token {
    pub(super) fn is_zero(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0
    }

    pub fn less(self, other: Token) -> bool {
        if self.0[0] != other.0[0] {
            return self.0[0] < other.0[0];
        }
        self.0[1] < other.0[1]
    }
}

pub fn create_random_token() -> io::Result<Token> {
    let mut raw = [0u8; 16];
    rand_bytes(None, &mut raw)?;
    // RandBytes fills the two native words in the pinned AArch64 build.
    let mut high = [0u8; 8];
    let mut low = [0u8; 8];
    high.copy_from_slice(&raw[..8]);
    low.copy_from_slice(&raw[8..]);
    let token = Token([u64::from_le_bytes(high), u64::from_le_bytes(low)]);
    if token.is_zero() {
        return Err(io::Error::other("base: empty random token"));
    }
    Ok(token)
}
