// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/handshake.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) fn peer_certificates_equal(a: &Session, b: &Session) -> bool {
    if a.has_peer_cred() != b.has_peer_cred() {
        return false;
    }
    a.certs == b.certs
}

impl Handshake {
    pub(super) fn verify_peer_cert(&mut self, c: &mut Connection) -> Result<(), Error> {
        if let Some(prev) = c.established.clone() {
            if !peer_certificates_equal(self.new_session(), &prev) {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_SERVER_CERT_CHANGED));
            }
            let new_session = self.new_session_mut();
            new_session.ocsp = prev.ocsp.clone();
            new_session.scts = prev.scts.clone();
            new_session.verify_result = prev.verify_result;
            return Ok(());
        }
        if let Err(err) = self.verify_peer(c, self.new_session.as_ref()) {
            if err == ErrWantCertificateVerify {
                return Err(err);
            }
            self.new_session_mut().verify_result = X509_V_ERR_APPLICATION_VERIFICATION;
            let err = errors_join(err, SSL_R_CERTIFICATE_VERIFY_FAILED);
            return Err(c.send_fatal(SSL_AD_CERTIFICATE_UNKNOWN, err));
        }
        self.new_session_mut().verify_result = X509_V_OK;
        Ok(())
    }

    pub(super) fn reverify_peer_cert(&mut self, c: &mut Connection, send_alert: bool) -> Result<(), Error> {
        let Err(err) = self.verify_peer(c, self.session(c)) else {
            return Ok(());
        };
        if err == ErrWantCertificateVerify {
            return Err(err);
        }
        let err = errors_join(err, SSL_R_CERTIFICATE_VERIFY_FAILED);
        if send_alert {
            return Err(c.send_fatal(SSL_AD_CERTIFICATE_UNKNOWN, err));
        }
        Err(err)
    }

    pub(super) fn verify_peer(&self, c: &Connection, s: Option<&Session>) -> Result<(), Error> {
        let config = c.handshake_config();
        let (Some(verify_peer), Some(s)) = (&config.verify_peer, s.filter(|s| !s.certs.is_empty())) else {
            return Err(Error::new("TLS: missing certificate verifier or peer certificates"));
        };
        verify_peer(&s.certs, &s.ocsp, &s.scts, self.ech_name_override(c))
    }

    /// `Connection::get_ech_name_override` for use while a handshake method runs.
    pub(super) fn ech_name_override(&self, c: &Connection) -> Option<&str> {
        if c.ech_status != EchRejected {
            return None;
        }
        self.selected_ech_config.as_ref().map(|config| config.public_name.as_str())
    }
}
