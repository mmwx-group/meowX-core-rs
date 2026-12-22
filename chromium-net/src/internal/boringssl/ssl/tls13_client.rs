// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/tls13_client.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::boringssl::crypto::aead::Direction;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::fipsmodule::sha;

impl Handshake {
    pub(super) fn do_read_certificate_request_tls13(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        // using_certificate only excludes resumed sessions here. This client
        // has no imported PSK credentials.
        if c.session_reused {
            if c.ctx().reverify_on_resume && !c.early_data_accepted {
                self.state13 = State13ServerCertificateReverify;
            } else {
                self.state13 = State13ReadServerFinished;
            }
            return Ok(HsOK);
        }
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        if msg.typ != MT_CERTIFICATE_REQUEST {
            self.state13 = State13ReadServerCertificate;
            return Ok(HsOK);
        }
        let mut sig_algs = want_extension(EXT_SIGNATURE_ALGORITHMS);
        let mut ca = want_extension(EXT_CERTIFICATE_AUTHORITIES);
        let mut body = msg.body();
        let (mut context, mut exts, mut algorithms) = (CBS::default(), CBS::default(), CBS::default());
        let mut alert = SSL_AD_DECODE_ERROR;
        if !body.get_u8_length_prefixed(&mut context)
            || context.len() != 0
            || !body.get_u16_length_prefixed(&mut exts)
            || body.len() != 0
        {
            return Err(c.send_fatal(alert, SSL_R_DECODE_ERROR));
        }
        if let Err(err) = parse_extensions(exts, &mut alert, true, &mut [&mut sig_algs, &mut ca]) {
            c.send_alert(ALERT_FATAL, alert);
            return Err(errors_join(err, SSL_R_DECODE_ERROR));
        }
        if !sig_algs.present || !sig_algs.data.get_u16_length_prefixed(&mut algorithms) {
            return Err(c.send_fatal(alert, SSL_R_DECODE_ERROR));
        }
        if let Err(err) = self.parse_peer_sig_algs(c, algorithms) {
            return Err(c.send_fatal(alert, errors_join(err, SSL_R_DECODE_ERROR)));
        }
        if ca.present {
            match parse_ca_list(&mut alert, &mut ca.data) {
                Ok(ca_names) => self.ca_names = Some(ca_names),
                Err(err) => {
                    self.ca_names = None;
                    c.send_alert(ALERT_FATAL, alert);
                    return Err(errors_join(err, SSL_R_ERROR_PARSING_EXTENSION));
                }
            }
            if self.ca_names.as_ref().is_none_or(Vec::is_empty) || ca.data.len() != 0 {
                return Err(c.send_fatal(alert, SSL_R_ERROR_PARSING_EXTENSION));
            }
        } else {
            self.ca_names = Some(Vec::new());
        }
        self.cert_request = true;

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        c.next_message(Some(self));
        self.state13 = State13ReadServerCertificate;
        Ok(HsOK)
    }

    pub(super) fn do_read_server_certificate_tls13(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        if msg.typ != MT_COMPRESSED_CERTIFICATE {
            c.check_message_type(&msg, MT_CERTIFICATE)?;
        }
        self.process_certificate(c, &msg)?;

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        c.next_message(Some(self));
        self.state13 = State13ReadServerCertificateVerify;
        Ok(HsOK)
    }

    pub(super) fn do_read_server_certificate_verify(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        if let Err(err) = self.verify_peer_cert(c) {
            if err == ErrWantCertificateVerify {
                self.state13 = State13ReadServerCertificateVerify;
                return Ok(HsCertificateVerify);
            }
            return Err(err);
        }
        c.check_message_type(&msg, MT_CERTIFICATE_VERIFY)?;
        self.process_certificate_verify(c, &msg)?;

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        c.next_message(Some(self));
        self.state13 = State13ReadServerFinished;
        Ok(HsOK)
    }

    pub(super) fn do_server_certificate_reverify(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if let Err(err) = self.reverify_peer_cert(c, true) {
            if err == ErrWantCertificateVerify {
                self.state13 = State13ServerCertificateReverify;
                return Ok(HsCertificateVerify);
            }
            return Err(err);
        }
        self.state13 = State13ReadServerFinished;
        Ok(HsOK)
    }

    pub(super) fn do_read_server_finished_tls13(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        c.check_message_type(&msg, MT_FINISHED)?;
        self.tls13_process_finished(c, &msg)?;

        if !self.hash_message(&msg)
            || !self.advance_key_schedule(&TLS13_ZEROES[..self.transcript.digest_len()])
            || !self.derive_application_secrets(c)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        if c.has_unprocessed_handshake_data() {
            return Err(c.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA));
        }
        c.next_message(Some(self));
        self.state13 = State13SendEndOfEarlyData;
        Ok(HsOK)
    }

    pub(super) fn do_send_end_of_early_data(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if c.early_data_accepted {
            if !c.is_quic() {
                let (mut cbb, mut body) = (CBB::default(), CBB::default());
                if !init_message(&mut cbb, &mut body, MT_END_OF_EARLY_DATA) {
                    return Err(ERR_R_INTERNAL_ERROR.into());
                }
                c.finish_and_add_message(Some(self), &mut cbb)?;
            }
            self.close_early_data(c, EncryptionHandshake)?;
        }
        self.state13 = State13SendClientEncryptedExtensions;
        Ok(HsOK)
    }

    pub(super) fn do_send_client_encrypted_extensions(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if self.new_session().has_application_settings && !c.early_data_accepted {
            let (mut cbb, mut body, mut exts, mut ext) =
                (CBB::default(), CBB::default(), CBB::default(), CBB::default());
            let mut typ = EXT_ALPS_OLD;
            if c.handshake_config().use_new_alps_codepoint {
                typ = EXT_ALPS;
            }
            if !init_message(&mut cbb, &mut body, MT_ENCRYPTED_EXTENSIONS)
                || !body.add_u16_length_prefixed(&mut exts)
                || !exts.add_u16(typ)
                || !exts.add_u16_length_prefixed(&mut ext)
                || !ext.add_bytes(&self.new_session().local_application_settings)
            {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
            c.finish_and_add_message(Some(self), &mut cbb)?;
        }
        self.state13 = State13SendClientCertificate;
        Ok(HsOK)
    }

    pub(super) fn do_send_client_certificate_tls13(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if !self.cert_request {
            self.state13 = State13CompleteSecondFlight;
            return Ok(HsOK);
        }
        let cb = c.handshake_config().client_cert_requested.clone();
        if let Some(cb) = cb.filter(|_| c.ech_status != EchRejected) {
            if let Err(err) = cb() {
                if err == ErrWantX509Lookup {
                    self.state13 = State13SendClientCertificate;
                    return Ok(HsX509Lookup);
                }
                return Err(c.send_fatal(SSL_AD_INTERNAL_ERROR, errors_join(err, SSL_R_CERT_CB_ERROR)));
            }
        }
        self.tls13_add_certificate(c)?;
        self.state13 = State13SendClientCertificateVerify;
        Ok(HsOK)
    }

    pub(super) fn do_send_client_certificate_verify_tls13(&mut self, _: &mut Connection) -> Result<HsWait, Error> {
        // Naive supplies no client credential.
        self.state13 = State13CompleteSecondFlight;
        Ok(HsOK)
    }

    pub(super) fn do_complete_second_flight(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        self.tls13_add_finished(c)?;
        let level = EncryptionApplication;
        c.set_traffic_key(level, Direction::Seal, self.new_session(), &self.client_traffic_secret_0)?;
        c.set_traffic_key(level, Direction::Open, self.new_session(), &self.server_traffic_secret_0)?;
        if !self.derive_resumption_secret() {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        self.state13 = State13Done;
        Ok(HsFlush)
    }

    pub(super) fn tls13_client_handshake(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        loop {
            let wait = match self.state13 {
                State13ReadHelloRetryRequest => self.do_read_hello_retry_request(c),
                State13SendSecondClientHello => self.do_send_second_client_hello(c),
                State13ReadServerHello => self.do_read_server_hello_tls13(c),
                State13ReadEncryptedExtensions => self.do_read_encrypted_extensions(c),
                State13ReadCertificateRequest => self.do_read_certificate_request_tls13(c),
                State13ReadServerCertificate => self.do_read_server_certificate_tls13(c),
                State13ReadServerCertificateVerify => self.do_read_server_certificate_verify(c),
                State13ServerCertificateReverify => self.do_server_certificate_reverify(c),
                State13ReadServerFinished => self.do_read_server_finished_tls13(c),
                State13SendEndOfEarlyData => self.do_send_end_of_early_data(c),
                State13SendClientEncryptedExtensions => self.do_send_client_encrypted_extensions(c),
                State13SendClientCertificate => self.do_send_client_certificate_tls13(c),
                State13SendClientCertificateVerify => self.do_send_client_certificate_verify_tls13(c),
                State13CompleteSecondFlight => self.do_complete_second_flight(c),
                State13Done => return Ok(HsOK),
            }?;
            if wait != HsOK {
                return Ok(wait);
            }
        }
    }
}

impl Connection {
    pub(super) fn process_new_session_ticket(&mut self, msg: &Message) -> Result<(), Error> {
        if self.write_shutdown != SHUTDOWN_NONE {
            return Ok(());
        }

        let session = self.create_session_with_ticket(msg.body())?;

        if let Some(new_session) = &mut self.new_session {
            new_session(session);
        }
        Ok(())
    }

    /// This runs after the handshake. `body` belongs to a `Message`, not to `self`.
    pub(super) fn create_session_with_ticket(&mut self, body: CBS<'_>) -> Result<Rc<Session>, Error> {
        let established = self.established.as_ref().expect("TLS: missing established session");
        let mut session = established.duplicate(SESSION_INCLUDE_NON_AUTH);
        session.rebase_time(self.unix_time());

        let mut body = body;
        let mut server_timeout = 0;
        let (mut ticket_nonce, mut ticket, mut extensions) = (CBS::default(), CBS::default(), CBS::default());
        if !body.get_u32(&mut server_timeout)
            || !body.get_u32(&mut session.ticket_age_add)
            || !body.get_u8_length_prefixed(&mut ticket_nonce)
            || !body.get_u16_length_prefixed(&mut ticket)
            || ticket.len() == 0
        {
            return Err(self.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }
        session.ticket = ticket.data().to_vec();
        if !body.get_u16_length_prefixed(&mut extensions) || body.len() != 0 {
            return Err(self.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }

        if session.timeout > server_timeout {
            session.timeout = server_timeout;
        }

        if !session.derive_session_psk(ticket_nonce.data()) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let mut early_data = want_extension(EXT_EARLY_DATA);
        let mut flags = want_extension(EXT_TLS_FLAGS);
        let mut alert = SSL_AD_DECODE_ERROR;
        if let Err(err) = parse_extensions(extensions, &mut alert, true, &mut [&mut early_data, &mut flags]) {
            self.send_alert(ALERT_FATAL, alert);
            return Err(err);
        }

        if early_data.present {
            if !early_data.data.get_u32(&mut session.ticket_max_early_data) || early_data.data.len() != 0 {
                return Err(self.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
            }
            if self.is_quic() && session.ticket_max_early_data != 0xffffffff {
                return Err(self.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_DECODE_ERROR));
            }
        }

        if flags.present {
            let parsed = match parse_flags_extension_request(flags.data, &mut alert) {
                Ok(parsed) => parsed,
                Err(err) => {
                    self.send_alert(ALERT_FATAL, alert);
                    return Err(err);
                }
            };
            if parsed & FLAG_RESUMPTION_ACROSS_NAMES != 0 {
                session.resumable_across_names = true;
            }
        }

        session.session_id = sha::sha256(ticket.data()).to_vec();
        session.ticket_age_add_valid = true;
        session.not_resumable = false;
        Ok(Rc::new(session))
    }
}
