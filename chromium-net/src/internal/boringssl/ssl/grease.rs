// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/handshake.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) const GREASE_CIPHER: usize = 0;
pub(super) const GREASE_GROUP: usize = 1;
pub(super) const GREASE_EXTENSION1: usize = 2;
pub(super) const GREASE_EXTENSION2: usize = 3;
pub(super) const GREASE_VERSION: usize = 4;
pub(super) const GREASE_TICKET_EXTENSION: usize = 5;
pub(super) const GREASE_ECH_CONFIG_ID: usize = 6;
pub(super) const GREASE_SIGNATURE_ALGORITHM: usize = 7;

impl Handshake {
    pub(super) fn grease_index_to_value(&self, index: usize) -> u16 {
        let v = (self.grease_seed[index] & 0xf0 | 0x0a) as u16;
        v | v << 8
    }

    pub(super) fn grease_value(&self, index: usize) -> u16 {
        let mut v = self.grease_index_to_value(index);
        if index == GREASE_EXTENSION2 && v == self.grease_index_to_value(GREASE_EXTENSION1) {
            v ^= 0x1010;
        }
        v
    }
}
