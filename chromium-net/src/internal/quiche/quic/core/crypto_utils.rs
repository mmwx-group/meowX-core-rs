// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/crypto_utils.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::digest::{new_sha256, HashFunc};
use crate::internal::boringssl::crypto::hkdf;
use crate::internal::boringssl::crypto::internal::crypto_memcmp;

const SHA256_SIZE: usize = 32;

pub(super) fn hkdf_expand_label(prf: HashFunc, secret: &[u8], label: &str, length: usize) -> Option<Vec<u8>> {
    const PREFIX: &str = "tls13 ";
    const MAX_LABEL_LENGTH: usize = 10;
    let mut buf = [0u8; 2 + 1 + PREFIX.len() + MAX_LABEL_LENGTH + 1];
    let mut w = QuicDataWriter::new(&mut buf);
    if !w.write_uint16(length as u16)
        || !w.write_uint8((PREFIX.len() + label.len()) as u8)
        || !w.write_bytes(PREFIX.as_bytes())
        || !w.write_bytes(label.as_bytes())
        || !w.write_uint8(0)
    {
        return None;
    }
    hkdf::expand(prf, secret, w.data(), length)
}

fn get_label_for_version(predicate: &str) -> String {
    // net/quic/quic_context.h selects the RFC v1 label prefix.
    const MAX_VERSION_LABEL_LENGTH: usize = 10;
    let mut buf = [0u8; MAX_VERSION_LABEL_LENGTH];
    let mut w = QuicDataWriter::new(&mut buf);
    w.write_bytes(b"quic ");
    w.write_bytes(predicate.as_bytes());
    String::from_utf8_lossy(w.data()).into_owned()
}

/// A nil key in Go fails the length check in SetKey or SetHeaderProtectionKey.
fn key_or_empty(key: Option<Vec<u8>>) -> Vec<u8> {
    key.unwrap_or_default()
}

impl PacketCrypter {
    pub(super) fn initialize_crypter_secrets(&mut self, pp_secret: &[u8]) -> Result<(), QuicError> {
        self.set_key_and_iv(pp_secret)?;
        let header_protection_key = self.generate_header_protection_key(pp_secret);
        self.set_header_protection_key(&key_or_empty(header_protection_key))
    }

    pub(super) fn set_key_and_iv(&mut self, pp_secret: &[u8]) -> Result<(), QuicError> {
        // Enforce the length guaranteed by BoringSSL's traffic secret callback.
        if pp_secret.len() != (self.hash)().size() {
            return Err(QuicError::new("quic: invalid traffic secret length"));
        }
        let version_label = get_label_for_version("key");
        let key = hkdf_expand_label(self.hash, pp_secret, &version_label, self.get_key_size());
        let version_label = get_label_for_version("iv");
        let iv = hkdf_expand_label(self.hash, pp_secret, &version_label, self.iv.len());
        self.set_key(&key_or_empty(key))?;
        if !self.set_iv(&key_or_empty(iv)) {
            return Err(QuicError::new("quic: invalid IV size"));
        }
        Ok(())
    }

    pub(super) fn generate_header_protection_key(&self, pp_secret: &[u8]) -> Option<Vec<u8>> {
        let version_label = get_label_for_version("hp");
        hkdf_expand_label(self.hash, pp_secret, &version_label, self.get_key_size())
    }

    pub(super) fn generate_next_key_phase_secret(&self, current_secret: &[u8]) -> Option<Vec<u8>> {
        let version_label = get_label_for_version("ku");
        hkdf_expand_label(self.hash, current_secret, &version_label, current_secret.len())
    }
}

/// InitialSaltForVersion and RetryIntegrityKeysForVersion have one
/// reachable entry under net::SupportedQuicVersionForProxying().
const RFC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, //
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

const RFC_V1_RETRY_INTEGRITY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, //
    0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

const RFC_V1_RETRY_INTEGRITY_NONCE: [u8; 12] =
    [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];

/// PopulateInitialObfuscators derives client encryption and server
/// decryption material independently from the destination connection ID.
pub(super) fn populate_initial_obfuscators(
    cid: &ConnectionID,
    encrypter: Option<&mut PacketCrypter>,
    decrypter: Option<&mut PacketCrypter>,
) -> Result<(), QuicError> {
    let prf: HashFunc = new_sha256;
    let salt = &RFC_V1_INITIAL_SALT;
    let handshake_secret = hkdf::extract(prf, cid.data(), salt);
    const ENCRYPTION_LABEL: &str = "client in";
    const DECRYPTION_LABEL: &str = "server in";
    if let Some(encrypter) = encrypter {
        let encryption_secret = hkdf_expand_label(prf, &handshake_secret, ENCRYPTION_LABEL, SHA256_SIZE);
        encrypter.initialize_crypter_secrets(&key_or_empty(encryption_secret))?;
    }
    if let Some(decrypter) = decrypter {
        let decryption_secret = hkdf_expand_label(prf, &handshake_secret, DECRYPTION_LABEL, SHA256_SIZE);
        decrypter.initialize_crypter_secrets(&key_or_empty(decryption_secret))?;
    }
    Ok(())
}

pub(super) fn create_initial_obfuscators(cid: &ConnectionID) -> Result<(PacketCrypter, PacketCrypter), QuicError> {
    let mut encrypter = create_from_cipher_suite(TLS_AES_128_GCM_SHA256)?;
    let mut decrypter = create_from_cipher_suite(TLS_AES_128_GCM_SHA256)?;
    populate_initial_obfuscators(cid, Some(&mut encrypter), Some(&mut decrypter))?;
    Ok((encrypter, decrypter))
}

pub(super) fn validate_retry_integrity_tag(original: &ConnectionID, retry_without_tag: &[u8], tag: &[u8]) -> bool {
    let mut computed = [0u8; RETRY_INTEGRITY_TAG_LENGTH];
    if tag.len() != computed.len() {
        return false;
    }
    let mut pseudo_packet = [0u8; MAX_INCOMING_PACKET_SIZE + 256];
    let mut w = QuicDataWriter::new(&mut pseudo_packet);
    if !w.write_length_prefixed_connection_id(original) {
        return false;
    }
    if !w.write_bytes(retry_without_tag) {
        return false;
    }
    let (key, nonce) = (&RFC_V1_RETRY_INTEGRITY_KEY, &RFC_V1_RETRY_INTEGRITY_NONCE);
    let Ok(mut crypter) = create_from_cipher_suite(TLS_AES_128_GCM_SHA256) else {
        return false;
    };
    if crypter.set_key(key).is_err() {
        return false;
    }
    let associated_data = w.data();
    if !crypter.encrypt(nonce, associated_data, &mut computed, 0) {
        return false;
    }
    if crypto_memcmp(&computed, tag) != 0 {
        return false;
    }
    true
}

pub(super) fn validate_chosen_version(
    version_information_chosen_version: u32,
    session_version: ParsedQuicVersion,
) -> Result<(), String> {
    if version_information_chosen_version != create_quic_version_label(session_version) {
        return Err(format!(
            "Detected version mismatch: version_information contained {} instead of {}",
            quic_version_label_to_string(version_information_chosen_version),
            parsed_quic_version_to_string(session_version)
        ));
    }
    Ok(())
}

pub(super) fn validate_server_versions(
    version_information_other_versions: &[u32],
    session_version: ParsedQuicVersion,
    client_original_supported_versions: &[ParsedQuicVersion],
) -> Result<(), String> {
    if client_original_supported_versions.is_empty() {
        return Ok(());
    }
    let parsed_other_versions = parse_quic_version_label_vector(version_information_other_versions);
    let mut expected_version = VERSION_UNSUPPORTED;
    for &client_version in client_original_supported_versions {
        for &parsed_version in &parsed_other_versions {
            if parsed_version == client_version {
                expected_version = client_version;
                break;
            }
        }
        if expected_version != VERSION_UNSUPPORTED {
            break;
        }
    }
    if expected_version != session_version {
        return Err(format!(
            "Downgrade attack detected: used {} but ServerVersions({})[{}] ClientOriginalVersions({})[{}]",
            parsed_quic_version_to_string(session_version),
            version_information_other_versions.len(),
            quic_version_label_vector_to_string(version_information_other_versions, ",", 30),
            client_original_supported_versions.len(),
            parsed_quic_version_vector_to_string(client_original_supported_versions, ",", 30)
        ));
    }
    Ok(())
}
