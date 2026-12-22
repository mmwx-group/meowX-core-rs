// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/handshake_client.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;

impl Handshake {
    pub(super) fn do_tls13(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let wait = self.tls13_client_handshake(c)?;
        if wait == HsOK {
            self.state = StateFinishClientHandshake;
        }
        Ok(wait)
    }

    pub(super) fn do_finish_client_handshake(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        if c.ech_status == EchRejected {
            self.ech_authenticated_reject = true;
            return Err(c.send_fatal(SSL_AD_ECH_REQUIRED, SSL_R_ECH_REJECTED));
        }
        c.on_handshake_complete();
        let new_session = self.new_session.take();
        let has_new_session = new_session.is_some();
        if let Some(new_session) = new_session {
            let mut established = new_session.duplicate(SESSION_DUP_ALL);
            if !c.handshake_complete() {
                established.not_resumable = false;
            }
            c.established = Some(Rc::new(established));
        } else {
            c.established = c.session.clone();
        }
        self.handshake_finalized = true;
        c.handshake_complete = true;
        if has_new_session {
            c.update_cache();
        }
        self.state = StateDone;
        Ok(HsOK)
    }

    pub(super) fn client_handshake(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        loop {
            let wait = match self.state {
                StateStartConnect => self.do_start_connect(c),
                StateEnterEarlyData => self.do_enter_early_data(c),
                StateEarlyReverifyServerCertificate => self.do_early_reverify_server_certificate(c),
                StateReadServerHello => self.do_read_server_hello(c),
                StateTLS13 => self.do_tls13(c),
                StateReadServerCertificate => self.do_read_server_certificate(c),
                StateReadCertificateStatus => self.do_read_certificate_status(c),
                StateVerifyServerCertificate => self.do_verify_server_certificate(c),
                StateReverifyServerCertificate => self.do_reverify_server_certificate(c),
                StateReadServerKeyExchange => self.do_read_server_key_exchange(c),
                StateReadCertificateRequest => self.do_read_certificate_request(c),
                StateReadServerHelloDone => self.do_read_server_hello_done(c),
                StateSendClientCertificate => self.do_send_client_certificate(c),
                StateSendClientKeyExchange => self.do_send_client_key_exchange(c),
                StateSendClientCertificateVerify => self.do_send_client_certificate_verify(c),
                StateSendClientFinished => self.do_send_client_finished(c),
                StateFinishFlight => self.do_finish_flight(c),
                StateReadSessionTicket => self.do_read_session_ticket(c),
                StateProcessChangeCipherSpec => self.do_process_change_cipher_spec(c),
                StateReadServerFinished => self.do_read_server_finished(c),
                StateFinishClientHandshake => self.do_finish_client_handshake(c),
                StateDone => return Ok(HsOK),
            }?;
            if wait != HsOK {
                return Ok(wait);
            }
        }
    }
}
