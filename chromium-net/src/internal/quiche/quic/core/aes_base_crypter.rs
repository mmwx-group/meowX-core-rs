// Copyright (c) 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/aes_base_{encrypter,decrypter}.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use ring::aead::quic::{HeaderProtectionKey, AES_128, AES_256};

use super::*;

pub(super) struct AesBaseCrypter {
    key_size: usize,
    pne_key: Option<HeaderProtectionKey>,
}

impl AesBaseCrypter {
    pub(super) fn new(key_size: usize) -> AesBaseCrypter {
        AesBaseCrypter { key_size, pne_key: None }
    }
}

impl HeaderProtector for AesBaseCrypter {
    fn get_key_size(&self) -> usize {
        self.key_size
    }

    fn set_header_protection_key(&mut self, key: &[u8]) -> Result<(), QuicError> {
        if key.len() != self.get_key_size() {
            return Err(QuicError::new("quic: invalid key size for header protection"));
        }
        let algorithm = if key.len() == 32 { &AES_256 } else { &AES_128 };
        self.pne_key = HeaderProtectionKey::new(algorithm, key).ok();
        match self.pne_key {
            Some(_) => Ok(()),
            None => Err(QuicError::new(format!("crypto/aes: invalid key size {}", key.len()))),
        }
    }

    fn generate_header_protection_mask(&self, sample: &[u8]) -> Option<[u8; HP_MASK_LEN]> {
        self.pne_key.as_ref()?.new_mask(sample).ok()
    }

    /// QUICHE bounds incoming and outgoing packet sizes to 2048 bytes.
    fn confidentiality_limit(&self) -> u64 {
        268435456
    }
    fn integrity_limit(&self) -> u64 {
        144115188075855872
    }
}
