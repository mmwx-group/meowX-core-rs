// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/tls13_client.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::mem;

use super::*;
use crate::internal::boringssl::crypto::aead::Direction;
use crate::internal::boringssl::crypto::bytestring::CBS;
use crate::internal::boringssl::crypto::digest;
use crate::internal::boringssl::crypto::internal::crypto_memcmp;

pub(super) static TLS13_ZEROES: [u8; digest::MAX_MD_SIZE] = [0; digest::MAX_MD_SIZE];

pub(super) fn is_hello_retry_request(server_hello: &ParsedServerHello<'_>) -> bool {
    server_hello.random.mem_equal(&HELLO_RETRY_REQUEST)
}

impl Handshake {
    pub(super) fn close_early_data(&mut self, c: &mut Connection, level: EncryptionLevel) -> Result<(), Error> {
        c.can_early_write = false;
        if c.is_quic() {
            if c.write_level != level {
                return Err(internal_error("wrong level after early data"));
            }
            return Ok(());
        }
        if level == EncryptionInitial {
            return c.set_write_state(EncryptionInitial, AeadContext::default(), &[]);
        }
        let secret = &self.client_handshake_secret;
        c.set_traffic_key(EncryptionHandshake, Direction::Seal, self.new_session(), secret)
    }

    pub(super) fn parse_server_hello_tls13<'a>(
        &self,
        out_alert: &mut u8,
        msg: &'a Message,
    ) -> Result<ParsedServerHello<'a>, Error> {
        let server_hello = parse_server_hello(out_alert, msg)?;
        if server_hello.legacy_version != TLS12
            || server_hello.compression_method != 0
            || !server_hello.session_id.mem_equal(&self.session_id)
            || server_hello.extensions.len() == 0
        {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
        }
        Ok(server_hello)
    }

    pub(super) fn check_ech_confirmation(
        &self,
        out_alert: &mut u8,
        server_hello: &ParsedServerHello<'_>,
    ) -> Result<bool, Error> {
        let is_hrr = is_hello_retry_request(server_hello);
        let offset;
        if is_hrr {
            let mut ech = want_extension(EXT_ECH);
            parse_extensions(server_hello.extensions, out_alert, true, &mut [&mut ech])?;
            if !ech.present {
                return Ok(false);
            }
            if ech.data.len() != ECH_CONFIRMATION_SIGNAL_LEN {
                *out_alert = SSL_AD_DECODE_ERROR;
                return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
            }
            offset = server_hello.raw.len() - server_hello.extensions.len() + ech.offset;
        } else {
            offset = ech_confirmation_signal_hello_offset();
        }
        if self.selected_ech_config.is_none() {
            return Ok(false);
        }
        let (random, transcript, raw) = (&self.inner_client_random, &self.inner_transcript, server_hello.raw);
        let Some(expected) = ech_accept_confirmation(random, transcript, is_hrr, raw, offset) else {
            *out_alert = SSL_AD_INTERNAL_ERROR;
            return Err(ERR_R_INTERNAL_ERROR.into());
        };
        let signal = &raw[offset..offset + ECH_CONFIRMATION_SIGNAL_LEN];
        Ok(crypto_memcmp(signal, &expected) == 0)
    }

    pub(super) fn do_read_hello_retry_request(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };

        if !self.early_data_offered {
            c.add_change_cipher_spec()?;
        }

        let mut alert = SSL_AD_DECODE_ERROR;
        let server_hello = match self.parse_server_hello_tls13(&mut alert, &msg) {
            Ok(server_hello) => server_hello,
            Err(err) => {
                c.send_alert(ALERT_FATAL, alert);
                return Err(err);
            }
        };

        let config = c.handshake_config().clone();
        let cipher = get_cipher_by_value(server_hello.cipher_suite).filter(|cipher| {
            cipher.min_version() <= c.version
                && cipher.max_version() >= c.version
                && config.tls13_cipher_list.contains(server_hello.cipher_suite)
        });
        let Some(cipher) = cipher else {
            return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CIPHER_RETURNED));
        };
        self.new_cipher = Some(cipher);

        let is_hrr = is_hello_retry_request(&server_hello);
        if !self.transcript.init_hash(cipher)
            || (is_hrr && !self.transcript.update_for_hello_retry_request())
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        if self.selected_ech_config.is_some() {
            let inner = &mut self.inner_transcript;
            if !inner.init_hash(cipher) || (is_hrr && !inner.update_for_hello_retry_request()) {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
        }
        let accepted = match self.check_ech_confirmation(&mut alert, &server_hello) {
            Ok(accepted) => accepted,
            Err(err) => {
                c.send_alert(ALERT_FATAL, alert);
                return Err(err);
            }
        };
        if self.selected_ech_config.is_some() {
            c.ech_status = if accepted { EchAccepted } else { EchRejected };
        }

        if !is_hrr {
            self.state13 = State13ReadServerHello;
            return Ok(HsOK);
        }

        let mut cookie = want_extension(EXT_COOKIE);
        let mut key_share = want_extension(EXT_KEY_SHARE);
        let mut supported_versions = want_extension(EXT_SUPPORTED_VERSIONS);
        let mut ech_unused = want_extension(EXT_ECH);
        ech_unused.allowed = self.selected_ech_config.is_some() || config.enable_ech_grease;
        let wanted = &mut [&mut cookie, &mut key_share, &mut supported_versions, &mut ech_unused];
        if let Err(err) = parse_extensions(server_hello.extensions, &mut alert, false, wanted) {
            c.send_alert(ALERT_FATAL, alert);
            return Err(err);
        }

        if !cookie.present && !key_share.present {
            return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_EMPTY_HELLO_RETRY_REQUEST));
        }

        if cookie.present {
            let mut cookie_value = CBS::default();
            if !cookie.data.get_u16_length_prefixed(&mut cookie_value)
                || cookie_value.len() == 0
                || cookie.data.len() != 0
            {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
            }
            self.cookie = cookie_value.data().to_vec();
        }

        if key_share.present {
            let mut group_id = 0;
            if !key_share.data.get_u16(&mut group_id) || key_share.data.len() != 0 {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
            }
            if !self.check_group_id(c, group_id) {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CURVE));
            }
            for hs_key_share in &self.key_shares {
                if hs_key_share.group_id() == group_id {
                    return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CURVE));
                }
            }
            self.setup_key_shares(c, group_id)?;
        }

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        if c.ech_status == EchAccepted && !self.inner_transcript.update(&msg.raw) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let cipher_md = cipher.handshake_digest();
        self.pre_shared_keys.retain(|psk| psk.digest() == cipher_md);

        if c.has_unprocessed_handshake_data() {
            return Err(c.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA));
        }

        c.next_message(Some(self));
        c.used_hello_retry_request = true;
        self.state13 = State13SendSecondClientHello;

        if self.in_early_data {
            c.early_data_reason = EarlyDataHelloRetryRequest;
            self.close_early_data(c, EncryptionInitial)?;
            return Ok(HsEarlyDataRejected);
        }
        Ok(HsOK)
    }

    pub(super) fn do_send_second_client_hello(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if c.ech_status == EchAccepted {
            self.encrypt_client_hello(c, &[])?;
        }
        self.add_client_hello(c)?;
        self.done_writing_client_hello();
        self.state13 = State13ReadServerHello;
        Ok(HsFlush)
    }

    pub(super) fn check_session(
        &self,
        c: &Connection,
        out_alert: &mut u8,
        session: &Session,
    ) -> Result<(), Error> {
        if session.version != c.version {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(fail(*out_alert, SSL_R_OLD_SESSION_VERSION_NOT_RETURNED));
        }
        if session.suite().prf != self.new_cipher().prf {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(fail(*out_alert, SSL_R_OLD_SESSION_PRF_HASH_MISMATCH));
        }
        Ok(())
    }

    pub(super) fn do_read_server_hello_tls13(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };

        let mut alert = SSL_AD_DECODE_ERROR;
        let server_hello = match self.parse_server_hello_tls13(&mut alert, &msg) {
            Ok(server_hello) => server_hello,
            Err(err) => {
                c.send_alert(ALERT_FATAL, alert);
                return Err(err);
            }
        };

        if is_hello_retry_request(&server_hello) {
            return Err(c.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_MESSAGE));
        }

        if self.new_cipher().id != server_hello.cipher_suite {
            return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CIPHER_RETURNED));
        }

        if c.ech_status == EchAccepted {
            if c.used_hello_retry_request {
                let accepted = match self.check_ech_confirmation(&mut alert, &server_hello) {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        c.send_alert(ALERT_FATAL, alert);
                        return Err(err);
                    }
                };
                if !accepted {
                    return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_INCONSISTENT_ECH_NEGOTIATION));
                }
            }
            self.transcript = mem::take(&mut self.inner_transcript);
            self.extensions_sent = self.inner_extensions_sent;
            c.client_random = self.inner_client_random;
        }
        c.server_random.copy_from_slice(server_hello.random.data());
        let mut key_share = want_extension(EXT_KEY_SHARE);
        key_share.allowed = !self.key_shares.is_empty();
        let mut pre_shared_key = want_extension(EXT_PRE_SHARED_KEY);
        pre_shared_key.allowed = !self.pre_shared_keys.is_empty() && c.ech_status != EchRejected;
        let mut supported_versions = want_extension(EXT_SUPPORTED_VERSIONS);
        let wanted = &mut [&mut key_share, &mut pre_shared_key, &mut supported_versions];
        if let Err(err) = parse_extensions(server_hello.extensions, &mut alert, false, wanted) {
            c.send_alert(ALERT_FATAL, alert);
            return Err(err);
        }

        let mut version = 0;
        if !supported_versions.present
            || !supported_versions.data.get_u16(&mut version)
            || supported_versions.data.len() != 0
            || version != c.version
        {
            return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_SECOND_SERVERHELLO_VERSION_MISMATCH));
        }

        if !key_share.present {
            return Err(c.send_fatal(SSL_AD_MISSING_EXTENSION, SSL_R_MISSING_KEY_SHARE));
        }

        // do_read_hello_retry_request initialized this hash from self.new_cipher.
        let mut psk_secret = &TLS13_ZEROES[..self.transcript.digest_len()];

        alert = SSL_AD_DECODE_ERROR;
        let session;
        if pre_shared_key.present {
            session = match self.parse_server_pre_shared_key(&mut alert, &mut pre_shared_key.data) {
                Ok(session) => session,
                Err(err) => {
                    c.send_alert(ALERT_FATAL, alert);
                    return Err(err);
                }
            };
            if let Err(err) = self.check_session(c, &mut alert, &session) {
                c.send_alert(ALERT_FATAL, alert);
                return Err(err);
            }
            psk_secret = &session.secret;
            c.session_reused = true;
            let mut new_session = session.duplicate(SESSION_DUP_AUTH_ONLY);
            c.set_session_internal(None);
            new_session.renew_timeout(c.unix_time(), c.ctx().session_psk_dhe_timeout);
            self.new_session = Some(new_session);
        } else {
            self.get_new_session(c);
        }

        self.new_session_mut().suite = self.new_cipher;

        if !self.tls13_init_key_schedule(psk_secret) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        alert = SSL_AD_DECODE_ERROR;
        let shared_secret = match self.parse_server_key_share(&mut alert, &mut key_share.data) {
            Ok(shared_secret) => shared_secret,
            Err(err) => {
                c.send_alert(ALERT_FATAL, alert);
                return Err(err);
            }
        };

        if !self.advance_key_schedule(&shared_secret)
            || !self.hash_message(&msg)
            || !self.derive_handshake_secrets()
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let level = EncryptionHandshake;
        if !self.in_early_data || c.is_quic() {
            c.set_traffic_key(level, Direction::Seal, self.new_session(), &self.client_handshake_secret)?;
        }
        c.set_traffic_key(level, Direction::Open, self.new_session(), &self.server_handshake_secret)?;

        c.next_message(Some(self));
        self.state13 = State13ReadEncryptedExtensions;
        Ok(HsOK)
    }

    pub(super) fn do_read_encrypted_extensions(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        c.check_message_type(&msg, MT_ENCRYPTED_EXTENSIONS)?;
        let mut exts = CBS::default();
        let mut body = msg.body();
        if !body.get_u16_length_prefixed(&mut exts) || body.len() != 0 {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }
        if let Err(err) = self.parse_server_hello_extensions(c, exts) {
            return Err(errors_join(err, SSL_R_PARSE_TLSEXT));
        }

        if c.early_data_accepted {
            let early_session = self.early_session.clone().expect("TLS: missing early session");
            if early_session.suite != self.new_session().suite {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_CIPHER_MISMATCH_ON_EARLY_DATA));
            }
            if early_session.early_alpn != c.alpn {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_ALPN_MISMATCH_ON_EARLY_DATA));
            }
            let new_session = self.new_session_mut();
            if new_session.has_application_settings {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_UNEXPECTED_EXTENSION_ON_EARLY_DATA));
            }
            new_session.has_application_settings = early_session.has_application_settings;
            new_session.local_application_settings = early_session.local_application_settings.clone();
            new_session.peer_application_settings = early_session.peer_application_settings.clone();
        }

        self.new_session_mut().early_alpn = c.alpn.clone();

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        c.next_message(Some(self));
        self.state13 = State13ReadCertificateRequest;

        if self.in_early_data && !c.early_data_accepted {
            self.close_early_data(c, EncryptionHandshake)?;
            return Ok(HsEarlyDataRejected);
        }
        Ok(HsOK)
    }
}
