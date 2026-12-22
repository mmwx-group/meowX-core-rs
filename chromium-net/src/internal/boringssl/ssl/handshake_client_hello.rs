// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/handshake_client.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::aead::Direction;
use crate::internal::boringssl::crypto::bytestring::CBB;
use crate::internal::boringssl::crypto::internal::rand_bytes;

impl Handshake {
    pub(super) fn get_client_disabled(&self) -> (AuthType, KeyExchange) {
        // No TLS 1.2 PSK callback is configured.
        (A_PSK, K_PSK)
    }

    pub(super) fn write_client_cipher_list(&self, c: &Connection, out: &mut CBB, typ: ClientHelloType) -> bool {
        let (mask_a, mask_k) = self.get_client_disabled();
        let mut child = CBB::default();
        if !out.add_u16_length_prefixed(&mut child) {
            return false;
        }

        if c.ctx().grease_enabled && !child.add_u16(self.grease_value(GREASE_CIPHER)) {
            return false;
        }

        let config = c.handshake_config();
        if self.max_version >= TLS13 {
            for cipher in &config.tls13_cipher_list.ciphers {
                if !child.add_u16(cipher.id) {
                    return false;
                }
            }
        }

        if self.min_version < TLS13 && typ != ClientHelloInner {
            let mut any_enabled = false;
            for cipher in &config.cipher_list.ciphers {
                if cipher.mkey & mask_k != 0 || cipher.auth & mask_a != 0 {
                    continue;
                }
                if cipher.min_version() > self.max_version || cipher.max_version() < self.min_version {
                    continue;
                }
                any_enabled = true;
                if !child.add_u16(cipher.id) {
                    return false;
                }
            }
            if !any_enabled && self.max_version < TLS13 {
                return false;
            }
        }

        out.flush()
    }

    pub(super) fn write_client_hello_without_extensions(
        &self,
        c: &Connection,
        body: &mut CBB,
        typ: ClientHelloType,
        empty_session_id: bool,
    ) -> bool {
        let mut sid = CBB::default();
        let random = if typ == ClientHelloInner { &self.inner_client_random } else { &c.client_random };
        if !body.add_u16(self.client_version)
            || !body.add_bytes(random)
            || !body.add_u8_length_prefixed(&mut sid)
        {
            return false;
        }
        if !c.handshake_complete() && !empty_session_id && !sid.add_bytes(&self.session_id) {
            return false;
        }
        self.write_client_cipher_list(c, body, typ) && body.add_u8(1) && body.add_u8(0)
    }

    pub(super) fn add_client_hello(&mut self, c: &mut Connection) -> Result<(), Error> {
        let (mut cbb, mut body) = (CBB::default(), CBB::default());
        let typ = if self.selected_ech_config.is_some() { ClientHelloOuter } else { ClientHelloUnencrypted };
        if !init_message(&mut cbb, &mut body, MT_CLIENT_HELLO)
            || !self.write_client_hello_without_extensions(c, &mut body, typ, false)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        self.add_client_hello_extensions(c, &mut body, None, typ)?;
        c.finish_and_add_message(Some(self), &mut cbb)
    }

    pub(super) fn should_offer_early_data(&self, c: &Connection) -> EarlyDataReason {
        if !c.enable_early_data {
            return EarlyDataDisabled;
        }
        if self.max_version < TLS13 {
            return EarlyDataProtocolVersion;
        }
        let Some(s) = &c.session else {
            return EarlyDataNoSessionOffered;
        };
        if s.version < TLS13 || s.ticket_max_early_data == 0 {
            return EarlyDataUnsupportedForSession;
        }
        if !s.early_alpn.is_empty() {
            if !self.is_alpn_protocol_allowed(c, s.early_alpn.as_bytes()) {
                return EarlyDataALPNMismatch;
            }
            if s.has_application_settings {
                let settings = self.get_local_application_settings(c, &s.early_alpn);
                if settings.is_none_or(|settings| settings != s.local_application_settings) {
                    return EarlyDataALPSMismatch;
                }
            }
        }
        EarlyDataAccepted
    }

    pub(super) fn done_writing_client_hello(&mut self) {
        self.ech_client_outer = Vec::new();
        self.cookie = Vec::new();
        self.key_share_bytes = Vec::new();
    }

    pub(super) fn do_start_connect(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        c.session_reused = false;
        // SSL_set_tlsext_host_name enforces TLSEXT_MAXLEN_host_name.
        self.get_version_range(c)?;
        let ech_enc = self.select_ech_config(c)?;
        self.client_version = TLS12;
        let mut st = SessionNotResumable;
        if let Some(s) = &c.session {
            st = s.session_type();
            if !self.supports_version(s.version)
                || (self.selected_ech_config.is_some() && s.version < TLS13)
                || st == SessionNotResumable
                || !s.time_valid(c.unix_time())
                || c.is_quic() != s.is_quic
                || c.handshake_complete()
            {
                c.set_session_internal(None);
                st = SessionNotResumable;
            }
        }
        rand_bytes(&mut c.client_random);
        if self.selected_ech_config.is_some() {
            rand_bytes(&mut self.inner_client_random);
        }
        let compatibility_mode = self.max_version >= TLS13 && !c.is_quic();
        if st == SessionID {
            self.session_id = c.session.as_ref().expect("TLS: missing session").session_id.clone();
        } else if st == SessionTicket || compatibility_mode {
            self.session_id = vec![0; MAX_SESSION_ID_LENGTH];
            rand_bytes(&mut self.session_id);
        }
        let reason = self.should_offer_early_data(c);
        if reason != EarlyDataAccepted {
            c.early_data_reason = reason;
        } else {
            self.early_data_offered = true;
        }
        self.setup_pre_shared_keys(c);
        self.setup_key_shares(c, 0)?;
        self.setup_extension_permutation(c)?;
        self.encrypt_client_hello(c, &ech_enc)?;
        self.add_client_hello(c)?;
        self.state = StateEnterEarlyData;
        Ok(HsFlush)
    }

    pub(super) fn do_enter_early_data(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if !self.early_data_offered {
            self.state = StateReadServerHello;
            return Ok(HsOK);
        }
        self.early_session = c.session.clone();
        c.version = self.early_session.as_ref().expect("TLS: missing early session").version;
        self.is_early_version = true;
        self.state = StateEarlyReverifyServerCertificate;
        Ok(HsOK)
    }

    pub(super) fn do_early_reverify_server_certificate(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if c.ctx().reverify_on_resume {
            if let Err(err) = self.reverify_peer_cert(c, false) {
                if err == ErrWantCertificateVerify {
                    self.state = StateEarlyReverifyServerCertificate;
                    return Ok(HsCertificateVerify);
                }
                return Err(err);
            }
        }
        c.add_change_cipher_spec()?;
        let early_session = self.early_session.clone().expect("TLS: missing early session");
        if !self.init_early_key_schedule(&early_session) || !self.derive_early_secret() {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        c.set_traffic_key(EncryptionEarlyData, Direction::Seal, &early_session, &self.early_traffic_secret)?;
        self.in_early_data = true;
        c.can_early_write = true;
        self.state = StateReadServerHello;
        Ok(HsEarlyReturn)
    }
}
