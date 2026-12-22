// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/tls_handshaker.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::boringssl::ssl;

/// The numeric values of Handshake and ZeroRTT differ in QUICHE and
/// BoringSSL. Do not convert encryption levels with a cast.
pub(super) fn quic_level(l: ssl::EncryptionLevel) -> EncryptionLevel {
    match l {
        ssl::EncryptionLevel::EncryptionInitial => EncryptionLevel::Initial,
        ssl::EncryptionLevel::EncryptionEarlyData => EncryptionLevel::EarlyData,
        ssl::EncryptionLevel::EncryptionHandshake => EncryptionLevel::Handshake,
        ssl::EncryptionLevel::EncryptionApplication => EncryptionLevel::Application,
    }
}

pub(super) fn boring_level(l: EncryptionLevel) -> ssl::EncryptionLevel {
    match l {
        EncryptionLevel::Initial => ssl::EncryptionLevel::EncryptionInitial,
        EncryptionLevel::EarlyData => ssl::EncryptionLevel::EncryptionEarlyData,
        EncryptionLevel::Handshake => ssl::EncryptionLevel::EncryptionHandshake,
        EncryptionLevel::Application => ssl::EncryptionLevel::EncryptionApplication,
        EncryptionLevel::LevelCount => ssl::EncryptionLevel::EncryptionInitial,
    }
}

/// The TLS library and the transport have an error type each. An error that
/// crosses the callback boundary keeps its net code or its text.
pub(super) fn to_ssl_error(err: QuicError) -> ssl::Error {
    match err {
        QuicError::Net(code) => ssl::Error::Net(code),
        err => ssl::Error::new(err.to_string()),
    }
}

pub(super) fn from_ssl_error(err: ssl::Error) -> QuicError {
    match err {
        ssl::Error::Net(code) => QuicError::Net(code),
        err => QuicError::new(err.to_string()),
    }
}

fn internal_error(details: &str) -> QuicError {
    new_connection_close_frame(Q_INTERNAL_ERROR, 0, details, 0).into()
}

/// ProofVerifierCallbackImpl resumes TLS on the same sequence as VerifyCert.
#[derive(Default)]
pub(super) struct ProofVerifierCallbackImpl {
    parent: RefCell<Weak<TLSClientHandshaker>>,
    stop: RefCell<Option<crypto::CancelVerifyPeer>>,
}

impl ProofVerifierCallbackImpl {
    fn run(&self, result: Result<(), ssl::Error>) {
        let Some(h) = self.parent.take().upgrade() else {
            return;
        };
        *h.verify_result.borrow_mut() = result;
        h.expected_ssl_error.set(ssl::SslError::ErrWantRead);
        h.proof_verify_callback.take();
        self.stop.take();
        let result = h.advance_handshake();
        if let Some(s) = h.session() {
            if let Err(err) = result {
                s.fail(err, false);
            }
            s.signal();
        }
    }

    pub(super) fn cancel(&self) {
        self.parent.take();
        if let Some(stop) = self.stop.take() {
            stop();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TLSAlert {
    pub(super) level: EncryptionLevel,
    pub(super) desc: u8,
}

/// TlsConnection's callbacks lead to its delegate.
pub(super) struct HandshakerCallbacks(Weak<TLSClientHandshaker>);

impl HandshakerCallbacks {
    pub(super) fn new(h: &Rc<TLSClientHandshaker>) -> Rc<HandshakerCallbacks> {
        Rc::new(HandshakerCallbacks(Rc::downgrade(h)))
    }

    fn delegate(&self) -> Result<Rc<TLSClientHandshaker>, ssl::Error> {
        self.0.upgrade().ok_or(ssl::Error::Closed)
    }
}

impl ssl::QUICMethod for HandshakerCallbacks {
    fn set_read_secret(&self, level: ssl::EncryptionLevel, suite: u16, secret: &[u8]) -> Result<(), ssl::Error> {
        self.delegate()?.set_read_secret(level, suite, secret).map_err(to_ssl_error)
    }

    fn set_write_secret(&self, level: ssl::EncryptionLevel, suite: u16, secret: &[u8]) -> Result<(), ssl::Error> {
        self.delegate()?.set_write_secret(level, suite, secret).map_err(to_ssl_error)
    }

    fn add_handshake_data(&self, level: ssl::EncryptionLevel, data: &[u8]) -> Result<(), ssl::Error> {
        self.delegate()?.add_handshake_data(level, data).map_err(to_ssl_error)
    }

    /// TlsHandshaker::FlushFlight is empty. TlsConnection::FlushFlightCallback
    /// reports success to BoringSSL.
    fn flush_flight(&self) -> Result<(), ssl::Error> {
        Ok(())
    }

    fn send_alert(&self, level: ssl::EncryptionLevel, alert: u8) -> Result<(), ssl::Error> {
        self.delegate()?.last_tls_alert.set(Some(TLSAlert { level: quic_level(level), desc: alert }));
        Ok(())
    }
}

/// A crypter for one direction, and its header protection key.
fn new_crypter(suite: u16, secret: &[u8]) -> Result<(PacketCrypter, Vec<u8>), QuicError> {
    let mut crypter = create_from_cipher_suite(suite)?;
    crypter.set_key_and_iv(secret)?;
    let header_protection_key = crypter.generate_header_protection_key(secret).unwrap_or_default();
    crypter.set_header_protection_key(&header_protection_key)?;
    Ok((crypter, header_protection_key))
}

/// Header protection does not change during a 1-RTT key update.
fn new_one_rtt_crypter(suite: u16, secret: &[u8], header_protection_key: &[u8]) -> Option<Rc<PacketCrypter>> {
    let mut crypter = create_from_cipher_suite(suite).ok()?;
    crypter.set_key_and_iv(secret).ok()?;
    crypter.set_header_protection_key(header_protection_key).ok()?;
    Some(Rc::new(crypter))
}

impl TLSClientHandshaker {
    /// ErrWantCertificateVerify represents ssl_verify_retry. BoringSSL calls back
    /// into VerifyCert on each retry, including while the verifier is still busy.
    pub(super) fn verify_cert(
        &self,
        chain: &[Vec<u8>],
        ocsp: &[u8],
        scts: &[u8],
        ech_name_override: Option<&str>,
    ) -> Result<(), ssl::Error> {
        const WANT_VERIFY: ssl::SslError = ssl::SslError::ErrWantCertificateVerify;
        let retry = Err(ssl::Error::Ssl(WANT_VERIFY));
        if *self.verify_result.borrow() != retry || self.expected_ssl_error.get() == WANT_VERIFY {
            return self.verify_result.replace(retry);
        }
        self.verifier_called.set(true);
        // BoringSSL has already checked the chain and supplied the OCSP and SCT
        // bytes. A pending verifier takes its own copy before returning.
        let runner = self.session().and_then(|s| s.alarm_factory.borrow().task_runner.clone());
        let Some(verifier) = self.proof_verifier.borrow().clone() else {
            return Err(ssl::Error::Closed);
        };
        let callback = Rc::new(ProofVerifierCallbackImpl {
            parent: RefCell::new(self.weak_self.clone()),
            stop: RefCell::default(),
        });
        let run = callback.clone();
        let params = crypto::VerifyPeerParams { runner: runner.as_ref(), chain, ocsp, scts, ech_name_override };
        match verifier(params, Box::new(move |result| run.run(result))) {
            crypto::VerifyPeerStatus::Complete(result) => result,
            crypto::VerifyPeerStatus::Pending(stop) => {
                *callback.stop.borrow_mut() = Some(stop);
                *self.proof_verify_callback.borrow_mut() = Some(callback);
                self.expected_ssl_error.set(WANT_VERIFY);
                retry
            }
        }
    }

    pub(super) fn set_write_secret_at_level(
        &self,
        level: EncryptionLevel,
        suite: u16,
        write_secret: &[u8],
    ) -> Result<(), QuicError> {
        let (encrypter, header_protection_key) = new_crypter(suite, write_secret)?;
        if level == EncryptionLevel::Application {
            *self.latest_write_secret.borrow_mut() = write_secret.to_vec();
            *self.one_rtt_write_header_protection_key.borrow_mut() = header_protection_key;
        }

        self.live_session().on_new_encryption_key_available(level, encrypter)
    }

    pub(super) fn set_read_secret(
        &self,
        ssl_level: ssl::EncryptionLevel,
        suite: u16,
        read_secret: &[u8],
    ) -> Result<(), QuicError> {
        let s = self.live_session();
        s.check_error()?;
        let level = quic_level(ssl_level);
        let (decrypter, header_protection_key) = new_crypter(suite, read_secret)?;
        if level == EncryptionLevel::Application {
            *self.latest_read_secret.borrow_mut() = read_secret.to_vec();
            *self.one_rtt_read_header_protection_key.borrow_mut() = header_protection_key;
        }

        s.on_new_decryption_key_available(level, decrypter)
    }

    pub(super) fn advance_keys_and_create_current_one_rtt_decrypter(&self) -> Option<Rc<PacketCrypter>> {
        let s = self.live_session();
        let mut read_secret = self.latest_read_secret.borrow_mut();
        let mut write_secret = self.latest_write_secret.borrow_mut();
        let header_protection_key = self.one_rtt_read_header_protection_key.borrow();
        if read_secret.is_empty()
            || write_secret.is_empty()
            || header_protection_key.is_empty()
            || self.one_rtt_write_header_protection_key.borrow().is_empty()
        {
            s.fail(internal_error("1-RTT secret(s) not set yet."), false);
            return None;
        }
        let cipher = s.framer.decrypter(EncryptionLevel::Application)?;
        *read_secret = cipher.generate_next_key_phase_secret(&read_secret)?;
        *write_secret = cipher.generate_next_key_phase_secret(&write_secret)?;
        new_one_rtt_crypter(cipher.suite, &read_secret, &header_protection_key)
    }

    pub(super) fn create_current_one_rtt_encrypter(&self) -> Option<Rc<PacketCrypter>> {
        let s = self.live_session();
        let write_secret = self.latest_write_secret.borrow();
        let header_protection_key = self.one_rtt_write_header_protection_key.borrow();
        if write_secret.is_empty() || header_protection_key.is_empty() {
            s.fail(internal_error("1-RTT write secret not set yet."), false);
            return None;
        }
        let cipher = s.framer.encrypter(EncryptionLevel::Application)?;
        new_one_rtt_crypter(cipher.suite, &write_secret, &header_protection_key)
    }

    pub(super) fn add_handshake_data(&self, level: ssl::EncryptionLevel, data: &[u8]) -> Result<(), QuicError> {
        let l = quic_level(level);
        if l == EncryptionLevel::Handshake && self.state.get() < HandshakeState::HandshakeProcessed {
            self.state.set(HandshakeState::HandshakeProcessed);
        }
        self.live_session().crypto_stream.write_crypto_data(l, data)
    }

    /// HandleData is TlsHandshaker::ProcessInput. The level is already converted
    /// to BoringSSL's enum at the QUIC callback boundary.
    pub fn handle_data(&self, level: ssl::EncryptionLevel, data: &[u8]) -> Result<(), QuicError> {
        if let Some(err) = &*self.parser_error.borrow() {
            return Err(err.clone());
        }
        if let Err(err) = self.with_conn(|conn| conn.provide_quic_data(level, data)) {
            let mut parser_error =
                new_connection_close_frame(Q_INVALID_CRYPTO_MESSAGE_TYPE, 0, "TLS stack failed to receive data", 0);
            parser_error.cause = Some(from_ssl_error(err));
            let parser_error = QuicError::from(parser_error);
            *self.parser_error.borrow_mut() = Some(parser_error.clone());
            return Err(parser_error);
        }
        self.advance_handshake()
    }

    fn check_session_error(&self) -> Result<(), QuicError> {
        self.session().map_or(Ok(()), |s| s.check_error())
    }

    fn do_handshake(&self) -> Result<(), ssl::Error> {
        let result = self.with_conn(|conn| conn.do_handshake());
        // Go reads this inside VerifyCert, while the SSL object is running.
        if self.verifier_called.replace(false) {
            self.matched_trust_anchor_id.set(self.conn_state(|conn| conn.peer_matched_trust_anchor()));
        }
        result
    }

    pub(super) fn advance_handshake(&self) -> Result<(), QuicError> {
        self.check_session_error()?;
        if self.one_rtt_keys_available() {
            return self.process_post_handshake_message();
        }
        self.last_tls_alert.set(None);
        let mut result = self.do_handshake();
        self.check_session_error()?;
        // An early success can leave an already supplied ServerHello unread.
        // Retry once. WANT_READ while still in early data is the usual result.
        if result.is_ok() && self.in_early_data() {
            self.on_enter_early_data()?;
            result = self.do_handshake();
            self.check_session_error()?;
            if result.is_ok() && self.in_early_data() {
                let details = "TLS handshake failed: Still in early data after retry";
                return Err(new_connection_close_frame(Q_HANDSHAKE_FAILED, 0, details, 0).into());
            }
        }
        let Err(err) = result else {
            return self.finish_handshake();
        };
        if err == ssl::Error::Ssl(self.expected_ssl_error.get()) {
            return Ok(());
        }
        // TlsClientHandshaker::ShouldCloseConnectionOnUnexpectedError resumes
        // the handshake only after the transport has dealt with rejected data.
        if err == ssl::Error::Ssl(ssl::SslError::ErrEarlyDataRejected) {
            return self.handle_zero_rtt_reject();
        }
        Err(self.tls_error(err))
    }

    /// The BoringSSL port returns an error instead of a thread-local stack.
    pub(super) fn tls_error(&self, err: ssl::Error) -> QuicError {
        let mut e = match self.last_tls_alert.get() {
            Some(alert) => {
                let details = format!(
                    "TLS handshake failure ({}) {}: {}. SSLErrorStack:{}",
                    alert.level,
                    alert.desc,
                    ssl::alert_desc_string_long(alert.desc),
                    err
                );
                let code = tls_alert_to_quic_error_code(alert.desc);
                new_connection_close_frame(code, 0x100 + alert.desc as u64, details, 0)
            }
            None => {
                let details = format!("TLS handshake failed. SSLErrorStack:{err}");
                new_connection_close_frame(Q_HANDSHAKE_FAILED, 0, details, 0)
            }
        };
        e.cause = Some(from_ssl_error(err));
        e.into()
    }

    pub(super) fn buffer_size_limit_for_level(&self, level: EncryptionLevel) -> u64 {
        if level != EncryptionLevel::Application && self.conn.borrow().as_ref().is_some_and(|conn| !conn.in_init()) {
            return 0;
        }
        ssl::quic_max_handshake_flight_len(boring_level(level)) as u64
    }
}
