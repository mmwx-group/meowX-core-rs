// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/aead_base_{encrypter,decrypter}.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use ring::aead::{Aad, LessSafeKey, Nonce, Tag, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};

use super::*;
use crate::internal::boringssl::crypto::digest::{new_sha256, new_sha384, HashFunc};

pub(super) const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub(super) const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
pub(super) const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
pub(super) const AUTH_TAG_SIZE: usize = 16;
/// One byte for the type and four for the longest packet number. The AES mask
/// has 16 bytes in Go, which never reads the rest.
pub(super) const HP_MASK_LEN: usize = 5;

/// QuicCrypter and the cipher-specific methods of QuicEncrypter and
/// QuicDecrypter. Each direction owns its own keys and context.
pub(super) trait HeaderProtector {
    fn get_key_size(&self) -> usize;
    fn set_header_protection_key(&mut self, key: &[u8]) -> Result<(), QuicError>;
    fn generate_header_protection_mask(&self, sample: &[u8]) -> Option<[u8; HP_MASK_LEN]>;
    fn confidentiality_limit(&self) -> u64;
    fn integrity_limit(&self) -> u64;
}

/// cipher.AEAD in Go. Like crypto/aead, it takes the bulk ciphers from ring:
/// the user chose it for its assembly.
struct Aead(LessSafeKey);

impl Aead {
    fn new(suite: u16, key: &[u8]) -> Result<Aead, QuicError> {
        let algorithm = match suite {
            TLS_CHACHA20_POLY1305_SHA256 => &CHACHA20_POLY1305,
            TLS_AES_256_GCM_SHA384 => &AES_256_GCM,
            _ => &AES_128_GCM,
        };
        let key = UnboundKey::new(algorithm, key).map_err(|_| QuicError::new("quic: invalid key size"))?;
        Ok(Aead(LessSafeKey::new(key)))
    }

    /// `inout` holds the plaintext followed by room for the tag.
    fn seal_in_place(&self, nonce: &[u8], associated_data: &[u8], inout: &mut [u8]) -> bool {
        let (body, tag) = inout.split_at_mut(inout.len() - AUTH_TAG_SIZE);
        let Ok(nonce) = Nonce::try_assume_unique_for_key(nonce) else { return false };
        let Ok(sealed) = self.0.seal_in_place_separate_tag(nonce, Aad::from(associated_data), body) else {
            return false;
        };
        tag.copy_from_slice(sealed.as_ref());
        true
    }

    /// `output` has the length of the plaintext and is cleared on error.
    fn open(&self, nonce: &[u8], associated_data: &[u8], ciphertext: &[u8], output: &mut [u8]) -> bool {
        let (body, tag) = ciphertext.split_at(ciphertext.len() - AUTH_TAG_SIZE);
        output.copy_from_slice(body);
        let (Ok(nonce), Ok(tag)) = (Nonce::try_assume_unique_for_key(nonce), Tag::try_from(tag)) else {
            output.fill(0);
            return false;
        };
        let opened =
            self.0.open_in_place_separate_tag(nonce, Aad::from(associated_data), tag, output, 0..).is_ok();
        if !opened {
            output.fill(0);
        }
        opened
    }
}

pub(super) struct PacketCrypter {
    header_protector: Box<dyn HeaderProtector>,
    pub(super) suite: u16,
    pub(super) hash: HashFunc,
    pub(super) iv: [u8; 12],
    aead: Option<Aead>,
}

/// crypto/quic_{encrypter,decrypter}.cc::CreateFromCipherSuite. Both
/// directions use IETF nonces, a 16-byte tag and matching TLS 1.3 PRFs.
pub(super) fn create_from_cipher_suite(suite: u16) -> Result<PacketCrypter, QuicError> {
    let (hash, header_protector): (HashFunc, Box<dyn HeaderProtector>) = match suite {
        TLS_AES_128_GCM_SHA256 => (new_sha256, Box::new(AesBaseCrypter::new(16))),
        TLS_AES_256_GCM_SHA384 => (new_sha384, Box::new(AesBaseCrypter::new(32))),
        TLS_CHACHA20_POLY1305_SHA256 => (new_sha256, Box::new(ChaChaBaseCrypter::default())),
        _ => return Err(QuicError::new("quic: unsupported cipher suite")),
    };
    Ok(PacketCrypter { header_protector, suite, hash, iv: [0; 12], aead: None })
}

impl PacketCrypter {
    pub(super) fn get_key_size(&self) -> usize {
        self.header_protector.get_key_size()
    }

    pub(super) fn set_header_protection_key(&mut self, key: &[u8]) -> Result<(), QuicError> {
        self.header_protector.set_header_protection_key(key)
    }

    pub(super) fn generate_header_protection_mask(&self, sample: &[u8]) -> Option<[u8; HP_MASK_LEN]> {
        self.header_protector.generate_header_protection_mask(sample)
    }

    pub(super) fn confidentiality_limit(&self) -> u64 {
        self.header_protector.confidentiality_limit()
    }

    pub(super) fn integrity_limit(&self) -> u64 {
        self.header_protector.integrity_limit()
    }

    pub(super) fn set_key(&mut self, key: &[u8]) -> Result<(), QuicError> {
        if key.len() != self.get_key_size() {
            return Err(QuicError::new("quic: invalid key size"));
        }
        // As in EVP_AEAD_CTX_cleanup, release the previous context before init.
        self.aead = None;
        self.aead = Some(Aead::new(self.suite, key)?);
        Ok(())
    }

    pub(super) fn set_iv(&mut self, iv: &[u8]) -> bool {
        if iv.len() != self.iv.len() {
            return false;
        }
        self.iv.copy_from_slice(iv);
        true
    }

    /// Shared by AeadBaseEncrypter::EncryptPacket and AeadBaseDecrypter::DecryptPacket.
    /// The proxy always takes the IETF nonce construction branch.
    fn nonce(&self, packet_number: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        const PACKET_NUMBER_SIZE: usize = 8;
        let prefix_len = nonce.len() - PACKET_NUMBER_SIZE;
        for i in 0..PACKET_NUMBER_SIZE {
            nonce[prefix_len + i] ^= (packet_number >> ((PACKET_NUMBER_SIZE - i - 1) * 8)) as u8;
        }
        nonce
    }

    /// Encrypt also serves the Retry pseudo-packet, which has an explicit
    /// nonce and authenticated data but no plaintext. The plaintext is
    /// `inout[..plaintext_size]`; the ciphertext replaces it.
    pub(super) fn encrypt(
        &self,
        nonce: &[u8],
        associated_data: &[u8],
        inout: &mut [u8],
        plaintext_size: usize,
    ) -> bool {
        let ciphertext_size = self.ciphertext_size(plaintext_size);
        let Some(aead) = &self.aead else { return false };
        if nonce.len() != self.iv.len() || inout.len() < ciphertext_size {
            return false;
        }
        aead.seal_in_place(nonce, associated_data, &mut inout[..ciphertext_size])
    }

    /// Go passes the plaintext as a slice of the output. Returns the length of
    /// the ciphertext at the start of `inout`.
    pub(super) fn encrypt_packet(
        &self,
        packet_number: u64,
        associated_data: &[u8],
        inout: &mut [u8],
        plaintext_size: usize,
    ) -> Option<usize> {
        let ciphertext_size = self.ciphertext_size(plaintext_size);
        if inout.len() < ciphertext_size {
            return None;
        }
        let nonce = self.nonce(packet_number);
        if !self.encrypt(&nonce, associated_data, inout, plaintext_size) {
            return None;
        }
        Some(ciphertext_size)
    }

    /// Returns the length of the plaintext at the start of `output`.
    pub(super) fn decrypt_packet(
        &self,
        packet_number: u64,
        associated_data: &[u8],
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> Option<usize> {
        if ciphertext.len() < AUTH_TAG_SIZE {
            return None;
        }
        // IETF QUIC installs final keys only. Bound the AEAD output just as
        // EVP_AEAD_CTX_open does.
        let nonce = self.nonce(packet_number);
        let aead = self.aead.as_ref()?;
        let plaintext_size = ciphertext.len() - AUTH_TAG_SIZE;
        if output.len() < plaintext_size {
            return None;
        }
        if !aead.open(&nonce, associated_data, ciphertext, &mut output[..plaintext_size]) {
            return None;
        }
        Some(plaintext_size)
    }

    pub(super) fn max_plaintext_size(&self, ciphertext_size: usize) -> usize {
        ciphertext_size.saturating_sub(AUTH_TAG_SIZE)
    }

    pub(super) fn ciphertext_size(&self, plaintext_size: usize) -> usize {
        plaintext_size + AUTH_TAG_SIZE
    }

    /// The decrypter consumes exactly one sample from the packet reader.
    pub(super) fn read_header_protection_mask(&self, sample_reader: &mut QuicDataReader) -> Option<[u8; HP_MASK_LEN]> {
        let mut sample: &[u8] = &[];
        if !sample_reader.read_string_piece(&mut sample, HP_SAMPLE_LEN as u64) {
            return None;
        }
        self.generate_header_protection_mask(sample)
    }
}
