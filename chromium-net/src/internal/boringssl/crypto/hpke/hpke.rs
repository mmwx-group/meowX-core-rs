// Copyright 2020 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/hpke/hpke.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package hpke implements the RFC 9180 base-mode sender used by ECH.

use std::fmt;

use crate::internal::boringssl::crypto::aead;
use crate::internal::boringssl::crypto::curve25519;
use crate::internal::boringssl::crypto::digest::new_sha256;
use crate::internal::boringssl::crypto::fipsmodule::sha::SHA256_DIGEST_LENGTH;
use crate::internal::boringssl::crypto::hkdf;
use crate::internal::boringssl::crypto::internal::rand_bytes;

pub const DHKEM_X25519_HKDF_SHA256: u16 = 0x0020;
pub const HKDF_SHA256: u16 = 0x0001;
pub const AES_128_GCM: u16 = 0x0001;
pub const AES_256_GCM: u16 = 0x0002;
pub const CHACHA20_POLY1305: u16 = 0x0003;

/// The errors Go creates with `errors.New` in this package, and those of the AEAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPeerKey,
    UnsupportedAead,
    SequenceNumberOverflow,
    Aead(aead::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidPeerKey => "HPKE: invalid peer key",
            Error::UnsupportedAead => "HPKE: unsupported AEAD",
            Error::SequenceNumberOverflow => "HPKE: sequence number overflow",
            Error::Aead(err) => return err.fmt(f),
        })
    }
}

impl std::error::Error for Error {}

/// Context is an HPKE sender. Start from `Context::default()` and call `setup_sender`; `seal` and
/// `max_overhead` panic before that has succeeded.
#[derive(Default)]
pub struct Context {
    pub(super) aead_id: u16,
    pub(super) aead_ctx: Option<Box<dyn aead::Context>>,
    pub(super) base_nonce: Vec<u8>,
    pub(super) seq: u64,
}

const HPKE_VERSION_ID: &[u8] = b"HPKE-v1";

fn labeled_extract(salt: &[u8], suite_id: &[u8], label: &str, ikm: &[u8]) -> Vec<u8> {
    let mut labeled_ikm = HPKE_VERSION_ID.to_vec();
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label.as_bytes());
    labeled_ikm.extend_from_slice(ikm);
    hkdf::extract(new_sha256, &labeled_ikm, salt)
}

fn labeled_expand(prk: &[u8], suite_id: &[u8], label: &str, info: &[u8], length: usize) -> Vec<u8> {
    let mut labeled_info = (length as u16).to_be_bytes().to_vec();
    labeled_info.extend_from_slice(HPKE_VERSION_ID);
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label.as_bytes());
    labeled_info.extend_from_slice(info);
    // The callers ask for a key, a nonce or a digest.
    hkdf::expand(new_sha256, prk, &labeled_info, length).expect("length is within HKDF's limit")
}

fn kem_suite_id() -> Vec<u8> {
    let mut suite_id = b"KEM".to_vec();
    suite_id.extend_from_slice(&DHKEM_X25519_HKDF_SHA256.to_be_bytes());
    suite_id
}

fn dhkem_extract_and_expand(dh: &[u8], kem_context: &[u8]) -> Vec<u8> {
    let suite_id = kem_suite_id();
    let prk = labeled_extract(&[], &suite_id, "eae_prk", dh);
    labeled_expand(&prk, &suite_id, "shared_secret", kem_context, SHA256_DIGEST_LENGTH)
}

/// Returns `enc` and the shared secret.
fn x25519_encap_with_seed(
    peer_public_key: &[u8],
    seed: &[u8; curve25519::PRIVATE_KEY_LEN],
) -> Result<([u8; curve25519::PUBLIC_VALUE_LEN], Vec<u8>), Error> {
    let mut public = [0u8; curve25519::PUBLIC_VALUE_LEN];
    curve25519::public_from_private(&mut public, seed);
    let mut dh = [0u8; curve25519::SHARED_KEY_LEN];
    let Ok(peer_public_key) = <&[u8; curve25519::PUBLIC_VALUE_LEN]>::try_from(peer_public_key) else {
        return Err(Error::InvalidPeerKey);
    };
    if !curve25519::x25519(&mut dh, seed, peer_public_key) {
        return Err(Error::InvalidPeerKey);
    }
    let mut kem_context = public.to_vec();
    kem_context.extend_from_slice(peer_public_key);
    Ok((public, dhkem_extract_and_expand(&dh, &kem_context)))
}

/// Go's `AEAD(id)`: the algorithm for an HPKE AEAD ID, or `None` if it is not supported.
pub fn aead(id: u16) -> Option<&'static aead::Algorithm> {
    match id {
        AES_128_GCM => Some(aead::aes_128_gcm()),
        AES_256_GCM => Some(aead::aes_256_gcm()),
        CHACHA20_POLY1305 => Some(aead::chacha20_poly1305()),
        _ => None,
    }
}

const MODE_BASE: u8 = 0;

impl Context {
    fn full_suite_id(&self) -> Vec<u8> {
        let mut suite_id = b"HPKE".to_vec();
        suite_id.extend_from_slice(&DHKEM_X25519_HKDF_SHA256.to_be_bytes());
        suite_id.extend_from_slice(&HKDF_SHA256.to_be_bytes());
        suite_id.extend_from_slice(&self.aead_id.to_be_bytes());
        suite_id
    }

    fn key_schedule(&mut self, shared_secret: &[u8], info: &[u8]) -> Result<(), Error> {
        let suite_id = self.full_suite_id();
        let psk_id_hash = labeled_extract(&[], &suite_id, "psk_id_hash", &[]);
        let info_hash = labeled_extract(&[], &suite_id, "info_hash", info);
        let mut context = vec![MODE_BASE];
        context.extend_from_slice(&psk_id_hash);
        context.extend_from_slice(&info_hash);
        let secret = labeled_extract(shared_secret, &suite_id, "secret", &[]);

        let Some(algorithm) = aead(self.aead_id) else {
            return Err(Error::UnsupportedAead);
        };
        let key = labeled_expand(&secret, &suite_id, "key", &context, algorithm.key_length());
        let aead_ctx = algorithm.init_with_direction(&key, aead::Direction::Seal).map_err(Error::Aead)?;
        self.aead_ctx = Some(aead_ctx);
        self.base_nonce =
            labeled_expand(&secret, &suite_id, "base_nonce", &context, algorithm.nonce_length());
        // The ECH sender never exports key material.
        Ok(())
    }

    /// setup_sender sets the context up to encrypt to `peer_public_key` and returns the
    /// encapsulated key to send to the peer.
    pub fn setup_sender(
        &mut self,
        aead_id: u16,
        peer_public_key: &[u8],
        info: &[u8],
    ) -> Result<[u8; curve25519::PUBLIC_VALUE_LEN], Error> {
        let mut seed = [0u8; curve25519::PRIVATE_KEY_LEN];
        rand_bytes(&mut seed);
        self.setup_sender_with_seed(aead_id, peer_public_key, info, &seed)
    }

    pub(super) fn setup_sender_with_seed(
        &mut self,
        aead_id: u16,
        peer_public_key: &[u8],
        info: &[u8],
        seed: &[u8; curve25519::PRIVATE_KEY_LEN],
    ) -> Result<[u8; curve25519::PUBLIC_VALUE_LEN], Error> {
        *self = Context { aead_id, ..Context::default() };
        let (enc, secret) = x25519_encap_with_seed(peer_public_key, seed)?;
        self.key_schedule(&secret, info)?;
        Ok(enc)
    }

    fn nonce(&self, out: &mut [u8]) {
        let n = out.len();
        out[n - 8..].copy_from_slice(&self.seq.to_be_bytes());
        for i in 0..n {
            out[i] ^= self.base_nonce[i];
        }
    }

    /// seal writes the ciphertext of `in_` and the tag to the start of `out` and returns their
    /// total length. `out` must have room for `in_.len() + max_overhead()` bytes.
    pub fn seal(&mut self, out: &mut [u8], in_: &[u8], ad: &[u8]) -> Result<usize, Error> {
        if self.seq == u64::MAX {
            return Err(Error::SequenceNumberOverflow);
        }
        let mut nonce = [0u8; aead::MAX_NONCE_LENGTH];
        let n = self.aead_ctx.as_ref().expect("HPKE sender is not set up").nonce_size();
        self.nonce(&mut nonce[..n]);
        let aead_ctx = self.aead_ctx.as_mut().expect("HPKE sender is not set up");
        let written = aead_ctx.seal_into(out, &nonce[..n], in_, ad).map_err(Error::Aead)?;
        self.seq += 1;
        Ok(written)
    }

    pub fn max_overhead(&self) -> usize {
        self.aead_ctx.as_ref().expect("HPKE sender is not set up").overhead()
    }

    pub fn aead_id(&self) -> u16 {
        self.aead_id
    }
}
