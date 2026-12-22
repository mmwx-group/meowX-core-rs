// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/handshake_client.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

pub(super) const NAMED_CURVE_TYPE: u8 = 3;

impl Handshake {
    pub(super) fn do_read_server_certificate(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if !self.new_cipher().uses_certificate_auth() {
            self.state = StateReadCertificateStatus;
            return Ok(HsOK);
        }
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        c.check_message_type(&msg, MT_CERTIFICATE)?;

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let mut body = msg.body();
        let mut alert = SSL_AD_DECODE_ERROR;
        if let Err(err) = self.parse_cert_chain(&mut alert, &mut body) {
            c.send_alert(ALERT_FATAL, alert);
            return Err(err);
        }
        if !self.new_session().has_peer_cred() || body.len() != 0 {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }
        if let Err(err) = self.check_leaf_certificate(c) {
            return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, err));
        }

        c.next_message(Some(self));
        self.state = StateReadCertificateStatus;
        Ok(HsOK)
    }

    pub(super) fn do_read_certificate_status(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if !self.certificate_status_expected {
            self.state = StateVerifyServerCertificate;
            return Ok(HsOK);
        }
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        if msg.typ != MT_CERTIFICATE_STATUS {
            self.state = StateVerifyServerCertificate;
            return Ok(HsOK);
        }

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let mut certificate_status = msg.body();
        let mut ocsp_response = CBS::default();
        let mut status_type = 0;
        if !certificate_status.get_u8(&mut status_type)
            || status_type != STATUS_TYPE_OCSP
            || !certificate_status.get_u24_length_prefixed(&mut ocsp_response)
            || ocsp_response.len() == 0
            || certificate_status.len() != 0
        {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }

        self.new_session_mut().ocsp = ocsp_response.data().to_vec();

        c.next_message(Some(self));
        self.state = StateVerifyServerCertificate;
        Ok(HsOK)
    }

    pub(super) fn do_verify_server_certificate(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if !self.new_cipher().uses_certificate_auth() {
            self.state = StateReadServerKeyExchange;
            return Ok(HsOK);
        }
        if let Err(err) = self.verify_peer_cert(c) {
            if err == ErrWantCertificateVerify {
                self.state = StateVerifyServerCertificate;
                return Ok(HsCertificateVerify);
            }
            return Err(err);
        }
        self.state = StateReadServerKeyExchange;
        Ok(HsOK)
    }

    pub(super) fn do_reverify_server_certificate(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if let Err(err) = self.reverify_peer_cert(c, true) {
            if err == ErrWantCertificateVerify {
                self.state = StateReverifyServerCertificate;
                return Ok(HsCertificateVerify);
            }
            return Err(err);
        }
        self.state = StateReadSessionTicket;
        Ok(HsOK)
    }

    pub(super) fn do_read_server_key_exchange(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        if msg.typ != MT_SERVER_KEY_EXCHANGE {
            if self.new_cipher().requires_server_key_exchange() {
                return Err(c.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_MESSAGE));
            }
            self.state = StateReadCertificateRequest;
            return Ok(HsOK);
        }

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let alg_k = self.new_cipher().mkey;
        let mut server_key_exchange = msg.body();

        if alg_k & K_ECDHE != 0 {
            let mut group_type = 0;
            let mut group_id = 0;
            let mut point = CBS::default();
            if !server_key_exchange.get_u8(&mut group_type)
                || group_type != NAMED_CURVE_TYPE
                || !server_key_exchange.get_u16(&mut group_id)
                || !server_key_exchange.get_u8_length_prefixed(&mut point)
            {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
            }
            if !self.check_group_id(c, group_id) {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CURVE));
            }
            self.new_session_mut().group_id = group_id;
            self.peer_key = point.data().to_vec();
        } else {
            // get_client_disabled excludes TLS 1.2 PSKs, including ECDHE-PSK.
            return Err(c.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_MESSAGE));
        }

        let parameter = &msg.body().data()[..msg.body().len() - server_key_exchange.len()];

        if self.new_cipher().uses_certificate_auth() {
            let mut signature_algorithm = 0;
            if !server_key_exchange.get_u16(&mut signature_algorithm) {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
            }
            let mut alert = SSL_AD_DECODE_ERROR;
            if let Err(err) = self.check_peer_sig_alg(c, &mut alert, signature_algorithm) {
                c.send_alert(ALERT_FATAL, alert);
                return Err(err);
            }
            self.new_session_mut().peer_signature_algorithm = signature_algorithm;

            let mut signature = CBS::default();
            if !server_key_exchange.get_u16_length_prefixed(&mut signature)
                || server_key_exchange.len() != 0
            {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
            }

            let mut transcript = CBB::default();
            let mut transcript_data = Vec::new();
            if !transcript.init(2 * c.client_random.len() + parameter.len())
                || !transcript.add_bytes(&c.client_random)
                || !transcript.add_bytes(&c.server_random)
                || !transcript.add_bytes(parameter)
                || !transcript.finish_array(&mut transcript_data)
            {
                return Err(c.send_fatal(SSL_AD_INTERNAL_ERROR, ERR_R_INTERNAL_ERROR));
            }
            let peer_pub_key = self.peer_pub_key.as_ref();
            if !public_key_verify(
                c.version,
                signature.data(),
                signature_algorithm,
                peer_pub_key,
                &transcript_data,
            ) {
                return Err(c.send_fatal(SSL_AD_DECRYPT_ERROR, SSL_R_BAD_SIGNATURE));
            }
        } else if server_key_exchange.len() > 0 {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_EXTRA_DATA_IN_MESSAGE));
        }

        c.next_message(Some(self));
        self.state = StateReadCertificateRequest;
        Ok(HsOK)
    }

    pub(super) fn do_read_certificate_request(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if !self.new_cipher().uses_certificate_auth() {
            self.state = StateReadServerHelloDone;
            return Ok(HsOK);
        }
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        if msg.typ == MT_SERVER_HELLO_DONE {
            self.transcript.free_buffer();
            self.state = StateReadServerHelloDone;
            return Ok(HsOK);
        }
        c.check_message_type(&msg, MT_CERTIFICATE_REQUEST)?;

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let mut body = msg.body();
        let mut types = CBS::default();
        if !body.get_u8_length_prefixed(&mut types) {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }
        self.certificate_types = types.data().to_vec();

        if c.version >= TLS12 {
            let mut supported_signature_algorithms = CBS::default();
            if !body.get_u16_length_prefixed(&mut supported_signature_algorithms) {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
            }
            if let Err(err) = self.parse_peer_sig_algs(c, supported_signature_algorithms) {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, errors_join(err, SSL_R_DECODE_ERROR)));
            }
        }

        let mut alert = SSL_AD_DECODE_ERROR;
        let ca_names = match parse_ca_list(&mut alert, &mut body) {
            Ok(ca_names) => ca_names,
            Err(err) => {
                c.send_alert(ALERT_FATAL, alert);
                return Err(err);
            }
        };
        if body.len() != 0 {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }

        self.cert_request = true;
        self.ca_names = Some(ca_names);

        c.next_message(Some(self));
        self.state = StateReadServerHelloDone;
        Ok(HsOK)
    }

    pub(super) fn do_read_server_hello_done(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        c.check_message_type(&msg, MT_SERVER_HELLO_DONE)?;

        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        if msg.body().len() != 0 {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }
        if c.has_unprocessed_handshake_data() {
            return Err(c.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA));
        }

        c.next_message(Some(self));
        self.state = StateSendClientCertificate;
        Ok(HsOK)
    }
}
