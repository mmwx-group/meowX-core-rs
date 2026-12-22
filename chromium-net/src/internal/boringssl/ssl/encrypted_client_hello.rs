// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/encrypted_client_hello.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::curve25519;
use crate::internal::boringssl::crypto::hpke;
use crate::internal::boringssl::crypto::internal::rand_bytes;

/// Returns zero if none is supported.
pub(super) fn select_ech_cipher_suite(cipher_suites: &[u8], no_aes_hardware: bool) -> u16 {
    let mut aead = 0;
    let mut cbs = CBS::new(cipher_suites);
    while cbs.len() != 0 {
        let (mut kdf_id, mut aead_id) = (0, 0);
        if !cbs.get_u16(&mut kdf_id) || !cbs.get_u16(&mut aead_id) {
            return 0;
        }
        if kdf_id != hpke::HKDF_SHA256 || hpke::aead(aead_id).is_none() {
            continue;
        }
        if aead == 0 || (no_aes_hardware && aead_id == hpke::CHACHA20_POLY1305) {
            aead = aead_id;
        }
    }
    aead
}

pub(super) fn random_size(min: usize, max: usize) -> usize {
    // size_t is 64 bits on the target build.
    let mut value = [0; 8];
    rand_bytes(&mut value);
    (u64::from_le_bytes(value) % (max - min + 1) as u64) as usize + min
}

impl Handshake {
    /// Sets up `ech_hpke_ctx`, `inner_transcript` and `selected_ech_config` if a config is
    /// usable. Returns the encapsulated key, which is empty otherwise.
    pub(super) fn select_ech_config(&mut self, c: &Connection) -> Result<Vec<u8>, Error> {
        let cfg = c.handshake_config();
        if self.max_version < TLS13 {
            if cfg.reject_unusable_ech_config {
                return Err(SSL_R_UNUSABLE_ECH_CONFIG_LIST.into());
            }
            return Ok(Vec::new());
        }
        if !cfg.client_ech_config_list.is_empty() {
            let (mut cbs, mut child) = (CBS::new(&cfg.client_ech_config_list), CBS::default());
            if !cbs.get_u16_length_prefixed(&mut child) || child.len() == 0 || cbs.len() != 0 {
                return Err(SSL_R_INVALID_ECH_CONFIG_LIST.into());
            }
            while child.len() != 0 {
                let mut config = EchConfig::default();
                let mut supported = false;
                parse_ech_config(&mut child, &mut config, &mut supported, false)?;
                if !supported || config.kem_id != hpke::DHKEM_X25519_HKDF_SHA256 {
                    continue;
                }
                let aead = select_ech_cipher_suite(&config.cipher_suites, cfg.no_aes_hardware);
                if aead == 0 {
                    continue;
                }
                let info = [&b"tls ech\x00"[..], &config.raw].concat();
                let ctx = self.ech_hpke_ctx.insert(hpke::Context::default());
                let enc = ctx.setup_sender(aead, &config.public_key, &info)?;
                self.inner_transcript.init();
                self.selected_ech_config = Some(config);
                return Ok(enc.to_vec());
            }
        }
        if cfg.reject_unusable_ech_config {
            return Err(SSL_R_UNUSABLE_ECH_CONFIG_LIST.into());
        }
        Ok(Vec::new())
    }

    /// setup_ech_grease is used when the resolver has no HTTPS RR with ECHConfigList.
    pub(super) fn setup_ech_grease(&mut self, c: &Connection) -> Result<(), Error> {
        let cfg = c.handshake_config();
        if self.max_version < TLS13 || !cfg.enable_ech_grease {
            return Ok(());
        }
        let kdf_id = hpke::HKDF_SHA256;
        let mut aead_id = hpke::AES_128_GCM;
        if cfg.no_aes_hardware {
            aead_id = hpke::CHACHA20_POLY1305;
        }
        let config_id = self.grease_seed[GREASE_ECH_CONFIG_ID];
        let mut enc = [0; curve25519::PUBLIC_VALUE_LEN];
        let mut unused = [0; curve25519::PRIVATE_KEY_LEN];
        curve25519::key_pair(&mut enc, &mut unused);
        let size = random_size(128 / 32, 224 / 32);
        let payload_len = 32 * size + 16; // Both HPKE AEADs have a 16-byte tag.
        let (mut cbb, mut enc_cbb, mut payload_cbb) = (CBB::default(), CBB::default(), CBB::default());
        if !cbb.init(256)
            || !cbb.add_u16(kdf_id)
            || !cbb.add_u16(aead_id)
            || !cbb.add_u8(config_id)
            || !cbb.add_u16_length_prefixed(&mut enc_cbb)
            || !enc_cbb.add_bytes(&enc)
            || !cbb.add_u16_length_prefixed(&mut payload_cbb)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        match payload_cbb.add_space(payload_len) {
            Some(mut payload) => rand_bytes(&mut payload),
            None => return Err(ERR_R_INTERNAL_ERROR.into()),
        }
        if !cbb.finish_array(&mut self.ech_client_outer) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        Ok(())
    }

    /// RFC 9849 sections 5.1 and 6.1. Only the reconstructed message, with
    /// the real session ID and full extensions, enters the inner transcript.
    ///
    /// `enc` is empty in the second ClientHello.
    pub(super) fn encrypt_client_hello(&mut self, c: &Connection, enc: &[u8]) -> Result<(), Error> {
        let Some(selected) = &self.selected_ech_config else {
            return self.setup_ech_grease(c);
        };
        let maximum_name_length = usize::from(selected.maximum_name_length);
        let config_id = selected.config_id;

        let (mut cbb, mut encoded_cbb, mut body) = (CBB::default(), CBB::default(), CBB::default());
        let mut hello_inner = Vec::new();
        if !init_message(&mut cbb, &mut body, MT_CLIENT_HELLO)
            || !encoded_cbb.init(256)
            || !self.write_client_hello_without_extensions(c, &mut body, ClientHelloInner, false)
            || !self.write_client_hello_without_extensions(c, &mut encoded_cbb, ClientHelloInner, true)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        self.add_client_hello_extensions(c, &mut body, Some(&mut encoded_cbb), ClientHelloInner)?;
        if !cbb.finish_array(&mut hello_inner) || !self.inner_transcript.update(&hello_inner) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let mut padding_len = 0;
        if !c.hostname.is_empty() {
            let hostname_len = c.hostname.len();
            if hostname_len <= maximum_name_length {
                padding_len = maximum_name_length - hostname_len;
            }
        } else {
            padding_len = 9 + maximum_name_length;
        }
        padding_len += 31 - ((encoded_cbb.len() + padding_len - 1) % 32);
        let mut encoded = Vec::new();
        if !encoded_cbb.add_zeros(padding_len) || !encoded_cbb.finish_array(&mut encoded) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        // ClientHelloOuterAAD carries a zero-filled payload of the same length.
        let hpke_ctx = self.ech_hpke_ctx.as_ref().expect("TLS: missing ECH HPKE context");
        let payload_len = encoded.len() + hpke_ctx.max_overhead();
        let (mut enc_cbb, mut payload_cbb) = (CBB::default(), CBB::default());
        if !cbb.init(256)
            || !cbb.add_u16(hpke::HKDF_SHA256)
            || !cbb.add_u16(hpke_ctx.aead_id())
            || !cbb.add_u8(config_id)
            || !cbb.add_u16_length_prefixed(&mut enc_cbb)
            || !enc_cbb.add_bytes(enc)
            || !cbb.add_u16_length_prefixed(&mut payload_cbb)
            || !payload_cbb.add_zeros(payload_len)
            || !cbb.finish_array(&mut self.ech_client_outer)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        let mut aad = CBB::default();
        if !aad.init(256) || !self.write_client_hello_without_extensions(c, &mut aad, ClientHelloOuter, false)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        self.add_client_hello_extensions(c, &mut aad, None, ClientHelloOuter)?;
        let payload_offset = self.ech_client_outer.len() - payload_len;
        let payload = &mut self.ech_client_outer[payload_offset..];
        let hpke_ctx = self.ech_hpke_ctx.as_mut().expect("TLS: missing ECH HPKE context");
        let n = hpke_ctx.seal(payload, &encoded, &aad.data())?;
        if n != payload_len {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        Ok(())
    }
}

impl Config {
    pub fn set_ech_config_list(&mut self, list: &[u8]) -> bool {
        if !is_valid_ech_config_list(CBS::new(list)).unwrap_or(false) {
            return false;
        }
        self.client_ech_config_list = list.to_vec();
        true
    }
}

// These look at `self.hs`: they are for callers outside the handshake.
impl Connection {
    /// The verifier gets the name as an argument, see `VerifyPeerFn`. Go returns an empty
    /// string instead of `None`.
    pub fn get_ech_name_override(&self) -> Option<&str> {
        self.hs.as_ref()?.ech_name_override(self)
    }

    /// Only release retry configs after authenticating the public name and Finished.
    pub fn get_ech_retry_configs(&self) -> Vec<u8> {
        match &self.hs {
            Some(hs) if hs.ech_authenticated_reject => hs.ech_retry_configs.clone(),
            _ => vec![(EXT_ECH >> 8) as u8, (EXT_ECH & 0xff) as u8, 0xff, 0xff, 0xff],
        }
    }

    pub fn ech_accepted(&self) -> bool {
        if self.in_early_data() {
            return self.hs.as_ref().is_some_and(|hs| hs.selected_ech_config.is_some());
        }
        self.ech_status == EchAccepted
    }
}
