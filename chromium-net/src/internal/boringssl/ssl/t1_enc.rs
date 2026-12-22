// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/t1_enc.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::aead::Direction;
use crate::internal::boringssl::crypto::hkdf;

impl Connection {
    /// Returns the lengths of the MAC secret, the key and the IV.
    pub(super) fn get_key_block_lengths(&self, suite: &CipherSuite) -> Result<(usize, usize, usize), Error> {
        let (algorithm, mac_secret_len, iv_len) = suite.get_evp_aead(self.version);
        let Some(algorithm) = algorithm else {
            return Err(SSL_R_CIPHER_OR_HASH_UNAVAILABLE.into());
        };
        let mut key_len = algorithm.key_length();
        if mac_secret_len > 0 {
            if key_len < mac_secret_len + iv_len {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
            key_len -= mac_secret_len + iv_len;
        }
        Ok((mac_secret_len, key_len, iv_len))
    }

    pub(super) fn generate_key_block(&self, session: &Session, n: usize) -> SecretBytes {
        hkdf::tls1_prf(
            session.hash_func(),
            &session.secret,
            "key expansion",
            &self.server_random,
            &self.client_random,
            n,
        )
        .into()
    }

    pub(super) fn configure_aead(
        &mut self,
        direction: Direction,
        key_block_cache: &mut SecretBytes,
        session: &Session,
    ) -> Result<(), Error> {
        let suite = session.suite();
        let (mac_secret_len, key_len, iv_len) = self.get_key_block_lengths(suite)?;

        let key_block_size = 2 * (mac_secret_len + key_len + iv_len);
        if key_block_cache.is_empty() {
            *key_block_cache = self.generate_key_block(session, key_block_size);
        }
        if key_block_cache.len() != key_block_size {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let key_block = &key_block_cache[..];
        let (mac_secret, key, iv);
        if direction == Direction::Seal {
            mac_secret = &key_block[..mac_secret_len];
            key = &key_block[2 * mac_secret_len..2 * mac_secret_len + key_len];
            iv = &key_block[2 * mac_secret_len + 2 * key_len..2 * mac_secret_len + 2 * key_len + iv_len];
        } else {
            mac_secret = &key_block[mac_secret_len..2 * mac_secret_len];
            key = &key_block[2 * mac_secret_len + key_len..2 * mac_secret_len + 2 * key_len];
            iv = &key_block[2 * mac_secret_len + 2 * key_len + iv_len..];
        }

        let aead_ctx = create_aead(direction, self.version, suite, key, mac_secret, iv)?;

        if direction == Direction::Open {
            return self.set_read_state(EncryptionApplication, aead_ctx, &[]);
        }
        self.set_write_state(EncryptionApplication, aead_ctx, &[])
    }
}

impl Handshake {
    pub(super) fn change_cipher_state(&mut self, c: &mut Connection, direction: Direction) -> Result<(), Error> {
        // `Handshake::session`, borrowing only the field, as the key block is modified.
        let session = c.session.clone();
        let session = self.new_session.as_ref().or(session.as_deref()).expect("TLS: missing session");
        c.configure_aead(direction, &mut self.key_block, session)
    }

    pub(super) fn generate_master_secret(&self, c: &Connection, premaster: &[u8]) -> Option<SecretBytes> {
        if self.extended_master_secret {
            let hash = self.transcript.get_hash()?;
            return Some(
                hkdf::tls1_prf(
                    self.transcript.hash_func(),
                    premaster,
                    "extended master secret",
                    &hash,
                    &[],
                    48,
                )
                .into(),
            );
        }
        Some(
            hkdf::tls1_prf(
                self.transcript.hash_func(),
                premaster,
                "master secret",
                &c.client_random,
                &c.server_random,
                48,
            )
            .into(),
        )
    }
}
