// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/tls_method.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

impl Connection {
    pub(super) fn on_handshake_complete(&mut self) {
        if self.hs_buf.is_empty() {
            self.hs_buf = Vec::new();
        }
    }

    pub(super) fn set_read_state(
        &mut self,
        level: EncryptionLevel,
        aead: AeadContext,
        secret: &[u8],
    ) -> Result<(), Error> {
        if self.has_unprocessed_handshake_data() {
            return Err(self.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA));
        }
        if self.is_quic() {
            self.quic().set_read_secret(level, aead.suite().id, secret)?;
            if level == EncryptionEarlyData {
                return Ok(());
            }
            self.read_level = level;
        }
        self.read_seq = 0;
        self.read_aead = aead;
        Ok(())
    }

    pub(super) fn set_write_state(
        &mut self,
        level: EncryptionLevel,
        aead: AeadContext,
        secret: &[u8],
    ) -> Result<(), Error> {
        self.flush_pending_hs_data()?;
        if self.is_quic() {
            self.quic().set_write_secret(level, aead.suite().id, secret)?;
            if level == EncryptionEarlyData {
                return Ok(());
            }
            self.write_level = level;
        }
        self.write_seq = 0;
        self.write_aead = aead;
        Ok(())
    }
}
