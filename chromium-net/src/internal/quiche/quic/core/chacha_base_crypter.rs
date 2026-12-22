// Copyright (c) 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/chacha_base_{encrypter,decrypter}.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use ring::aead::quic::{HeaderProtectionKey, CHACHA20};

use super::*;

#[derive(Default)]
pub(super) struct ChaChaBaseCrypter {
    pne_key: Option<HeaderProtectionKey>,
}

impl HeaderProtector for ChaChaBaseCrypter {
    fn get_key_size(&self) -> usize {
        CHACHA20.key_len()
    }

    fn set_header_protection_key(&mut self, key: &[u8]) -> Result<(), QuicError> {
        if key.len() != self.get_key_size() {
            return Err(QuicError::new("quic: invalid key size for header protection"));
        }
        self.pne_key = HeaderProtectionKey::new(&CHACHA20, key).ok();
        Ok(())
    }

    fn generate_header_protection_mask(&self, sample: &[u8]) -> Option<[u8; HP_MASK_LEN]> {
        self.pne_key.as_ref()?.new_mask(sample).ok()
    }

    /// crypto/chacha20_poly1305_tls_{encrypter,decrypter}.cc
    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }
    fn integrity_limit(&self) -> u64 {
        68719476736
    }
}
