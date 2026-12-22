// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/handshake_client.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::aead::Direction;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::fipsmodule::sha;
use crate::internal::boringssl::crypto::internal::rand_bytes;
use crate::internal::boringssl::crypto::rsa;

impl Handshake {
    pub(super) fn do_send_client_certificate(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if !self.cert_request {
            self.state = StateSendClientKeyExchange;
            return Ok(HsOK);
        }
        let cb = c.handshake_config().client_cert_requested.clone();
        if let Some(cb) = cb.filter(|_| c.ech_status != EchRejected) {
            if let Err(err) = cb() {
                if err == ErrWantX509Lookup {
                    self.state = StateSendClientCertificate;
                    return Ok(HsX509Lookup);
                }
                return Err(c.send_fatal(SSL_AD_INTERNAL_ERROR, errors_join(err, SSL_R_CERT_CB_ERROR)));
            }
        }
        self.transcript.free_buffer();
        self.send_tls12_certificate(c)?;
        self.state = StateSendClientKeyExchange;
        Ok(HsOK)
    }

    pub(super) fn do_send_client_key_exchange(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let (mut cbb, mut body) = (CBB::default(), CBB::default());
        if !init_message(&mut cbb, &mut body, MT_CLIENT_KEY_EXCHANGE) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let mut pms;
        let alg_k = self.new_cipher().mkey;
        if self.new_cipher().uses_certificate_auth() {
            let leaf = CBS::new(&self.new_session().certs[0]);
            let mut intended_use = KEY_USAGE_DIGITAL_SIGNATURE;
            if alg_k & K_RSA != 0 {
                intended_use = KEY_USAGE_ENCIPHERMENT;
            }
            cert_check_key_usage(leaf, intended_use)?;
        }

        if alg_k & K_RSA != 0 {
            let Some(key) = self.peer_pub_key.as_ref().and_then(|key| key.get0_rsa()) else {
                return Err(ERR_R_INTERNAL_ERROR.into());
            };
            pms = SecretBytes::from(vec![0; 48]);
            pms[0] = (self.client_version >> 8) as u8;
            pms[1] = self.client_version as u8;
            rand_bytes(&mut pms[2..]);

            let mut enc_pms = CBB::default();
            let mut enc_pms_len = 0;
            if !body.add_u16_length_prefixed(&mut enc_pms)
                || !enc_pms
                    .reserve(key.size())
                    .is_some_and(|mut ptr| rsa::encrypt_pkcs1(key, &mut enc_pms_len, &mut ptr, &pms))
                || !enc_pms.did_write(enc_pms_len)
                || !body.flush()
            {
                return Err(Error::new("TLS: encrypting RSA premaster secret"));
            }
        } else if alg_k & K_ECDHE != 0 {
            let mut child = CBB::default();
            if !body.add_u8_length_prefixed(&mut child) {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }

            let kem = create_key_share(self.new_session().group_id).and_then(|kem| kem.into_ecdhe());
            let mut alert = SSL_AD_DECODE_ERROR;
            let Some(mut kem) = kem else {
                return Err(c.send_fatal(alert, Error::new("invalid ECDHE group")));
            };
            pms = match kem.encap(&mut child, &mut alert, &self.peer_key) {
                Ok(pms) => pms,
                Err(err) => return Err(c.send_fatal(alert, err)),
            };
            if !body.flush() {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
            self.peer_key = Vec::new();
        } else {
            return Err(c.send_fatal(SSL_AD_HANDSHAKE_FAILURE, ERR_R_INTERNAL_ERROR));
        }

        c.finish_and_add_message(Some(self), &mut cbb)?;

        let Some(secret) = self.generate_master_secret(c, &pms) else {
            return Err(ERR_R_INTERNAL_ERROR.into());
        };
        let extended_master_secret = self.extended_master_secret;
        let new_session = self.new_session_mut();
        new_session.secret = secret;
        new_session.extended_master_secret = extended_master_secret;
        self.state = StateSendClientCertificateVerify;
        Ok(HsOK)
    }

    pub(super) fn do_send_client_certificate_verify(&mut self, _: &mut Connection) -> Result<HsWait, Error> {
        // No client credential is configured by Naive.
        self.state = StateSendClientFinished;
        Ok(HsOK)
    }

    pub(super) fn do_send_client_finished(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        c.add_change_cipher_spec()?;
        self.change_cipher_state(c, Direction::Seal)?;
        self.send_finished(c)?;
        self.state = StateFinishFlight;
        Ok(HsFlush)
    }

    pub(super) fn can_false_start(&self, c: &Connection) -> bool {
        let cipher = self.new_cipher();
        if c.version != TLS12 || cipher.mkey != K_ECDHE || cipher.mac != MAC_AEAD {
            return false;
        }
        c.ech_status != EchRejected && !c.alpn.is_empty()
    }

    pub(super) fn do_finish_flight(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if c.session.is_some() {
            self.state = StateFinishClientHandshake;
            return Ok(HsOK);
        }
        if !self.record_handshake_hashes_for_channel_id(c) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        self.state = StateReadSessionTicket;
        if c.enable_false_start && self.can_false_start(c) && !c.handshake_complete() {
            self.in_false_start = true;
            c.can_early_write = true;
            return Ok(HsEarlyReturn);
        }
        Ok(HsOK)
    }

    pub(super) fn do_read_session_ticket(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if !self.ticket_expected {
            self.state = StateProcessChangeCipherSpec;
            return Ok(HsReadChangeCipherSpec);
        }

        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        c.check_message_type(&msg, MT_NEW_SESSION_TICKET)?;

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let mut new_session_ticket = msg.body();
        let mut ticket = CBS::default();
        let mut ticket_lifetime_hint = 0;
        if !new_session_ticket.get_u32(&mut ticket_lifetime_hint)
            || !new_session_ticket.get_u16_length_prefixed(&mut ticket)
            || new_session_ticket.len() != 0
        {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }

        if ticket.len() == 0 {
            self.ticket_expected = false;
            c.next_message(Some(self));
            self.state = StateProcessChangeCipherSpec;
            return Ok(HsReadChangeCipherSpec);
        }

        if let Some(session) = &c.session {
            self.new_session = Some(session.duplicate(SESSION_INCLUDE_NON_AUTH));
        }

        let new_session = self.new_session_mut();
        new_session.rebase_time(c.unix_time());
        new_session.ticket = ticket.data().to_vec();
        new_session.ticket_lifetime_hint = ticket_lifetime_hint;

        new_session.session_id = sha::sha256(ticket.data()).to_vec();

        c.next_message(Some(self));
        self.state = StateProcessChangeCipherSpec;
        Ok(HsReadChangeCipherSpec)
    }

    pub(super) fn do_process_change_cipher_spec(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        self.change_cipher_state(c, Direction::Open)?;
        self.state = StateReadServerFinished;
        Ok(HsOK)
    }

    pub(super) fn do_read_server_finished(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let wait = self.get_finished(c)?;
        if wait != HsOK {
            return Ok(wait);
        }
        self.state = if c.session.is_some() { StateSendClientFinished } else { StateFinishClientHandshake };
        Ok(HsOK)
    }
}
