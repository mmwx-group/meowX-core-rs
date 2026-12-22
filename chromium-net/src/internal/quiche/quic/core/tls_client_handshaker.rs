// Copyright (c) 2017 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/tls_client_handshaker.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{time_now, TimeTicks};
use crate::internal::boringssl::ssl;
use crate::internal::net::base::ERR_QUIC_HANDSHAKE_FAILED;
use crate::internal::quiche::common::is_valid_sni;

/// TLSClientHandshaker owns QUIC resumption state. All TLS and session
/// callbacks run on the connection sequence.
///
/// The SSL object leaves its cell while it runs, because its callbacks
/// reenter this object and the session.
pub struct TLSClientHandshaker {
    pub(super) weak_self: Weak<TLSClientHandshaker>,

    // TlsHandshaker
    pub(super) proof_verify_callback: RefCell<Option<Rc<ProofVerifierCallbackImpl>>>,
    pub(super) verify_result: RefCell<Result<(), ssl::Error>>,
    pub(super) expected_ssl_error: Cell<ssl::SslError>,
    pub(super) parser_error: RefCell<Option<QuicError>>,
    pub(super) latest_read_secret: RefCell<Vec<u8>>,
    pub(super) latest_write_secret: RefCell<Vec<u8>>,
    pub(super) one_rtt_read_header_protection_key: RefCell<Vec<u8>>,
    pub(super) one_rtt_write_header_protection_key: RefCell<Vec<u8>>,
    pub(super) last_tls_alert: Cell<Option<TLSAlert>>,

    // TlsClientHandshaker
    /// None for a stand-alone TLS exchange.
    pub(super) session: Option<Weak<Session>>,
    pub(super) server_id: RefCell<crypto::ServerID>,
    pub(super) proof_verifier: RefCell<Option<crypto::VerifyPeerAsync>>,
    pub(super) session_cache: RefCell<Option<Rc<RefCell<crypto::ClientSessionCache>>>>,
    pub(super) state: Cell<HandshakeState>,
    pub(super) encryption_established: Cell<bool>,
    pub(super) initial_keys_dropped: Cell<bool>,
    pub(super) crypto_negotiated_params: RefCell<crypto::NegotiatedParameters>,
    pub(super) cached_state: RefCell<Option<crypto::ResumptionState>>,
    // TlsClientConnection
    pub(super) conn: RefCell<Option<ssl::QUICConn>>,
    /// h.handshakeConfig == nil: ConfigureSSL has run.
    pub(super) configured: Cell<bool>,
    pub(super) closed: Cell<bool>,
    pub(super) ssl_config: RefCell<crypto::SSLConfig>,
    pub(super) cached_tls_sessions: RefCell<[Option<Rc<ssl::Session>>; 2]>,
    pub(super) received_transport_params: RefCell<Option<Rc<TransportParameters>>>,
    pub(super) received_application_state: RefCell<Option<Vec<u8>>>,
    pub(super) verifier_called: Cell<bool>,
    pub(super) matched_trust_anchor_id: Cell<bool>,
    pub(super) server_sent_padding: Cell<bool>,

    // The HTTP/3 handle observes these after the TLS callbacks return.
    pub(super) early_accepted: Cell<bool>,
    pub(super) early_state: RefCell<Option<Vec<u8>>>,
}

impl crypto::TransportParameters for TransportParameters {
    fn clone_parameters(&self) -> Rc<dyn crypto::TransportParameters> {
        Rc::new(self.clone())
    }

    fn equal(&self, other: &dyn crypto::TransportParameters) -> bool {
        other.as_any().downcast_ref::<TransportParameters>().is_some_and(|other| self == other)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn handshake_failed(details: impl Into<Vec<u8>>) -> QuicError {
    new_connection_close_frame(Q_HANDSHAKE_FAILED, 0, details, 0).into()
}

impl TLSClientHandshaker {
    pub fn new(session: Option<Weak<Session>>) -> Rc<TLSClientHandshaker> {
        Rc::new_cyclic(|weak_self: &Weak<TLSClientHandshaker>| TLSClientHandshaker {
            weak_self: weak_self.clone(),
            proof_verify_callback: RefCell::default(),
            verify_result: RefCell::new(Err(ssl::Error::Ssl(ssl::SslError::ErrWantCertificateVerify))),
            expected_ssl_error: Cell::new(ssl::SslError::ErrWantRead),
            parser_error: RefCell::default(),
            latest_read_secret: RefCell::default(),
            latest_write_secret: RefCell::default(),
            one_rtt_read_header_protection_key: RefCell::default(),
            one_rtt_write_header_protection_key: RefCell::default(),
            last_tls_alert: Cell::default(),
            session,
            server_id: RefCell::default(),
            proof_verifier: RefCell::default(),
            session_cache: RefCell::default(),
            state: Cell::default(),
            encryption_established: Cell::default(),
            initial_keys_dropped: Cell::default(),
            crypto_negotiated_params: RefCell::default(),
            cached_state: RefCell::default(),
            conn: RefCell::default(),
            configured: Cell::default(),
            closed: Cell::default(),
            ssl_config: RefCell::default(),
            cached_tls_sessions: RefCell::default(),
            received_transport_params: RefCell::default(),
            received_application_state: RefCell::default(),
            verifier_called: Cell::default(),
            matched_trust_anchor_id: Cell::default(),
            server_sent_padding: Cell::default(),
            early_accepted: Cell::default(),
            early_state: RefCell::default(),
        })
    }

    pub(super) fn session(&self) -> Option<Rc<Session>> {
        self.session.as_ref().and_then(Weak::upgrade)
    }

    /// The session owns the crypto stream, so it outlives every call made here.
    pub(super) fn live_session(&self) -> Rc<Session> {
        self.session().expect("the session owns the crypto stream")
    }

    /// Runs the SSL object. A callback may close the handshaker.
    pub(super) fn with_conn(
        &self,
        run: impl FnOnce(&mut ssl::QUICConn) -> Result<(), ssl::Error>,
    ) -> Result<(), ssl::Error> {
        let conn = self.conn.borrow_mut().take();
        let Some(mut conn) = conn else {
            return Err(ssl::Error::Closed);
        };
        let result = run(&mut conn);
        if self.closed.get() {
            conn.close();
        } else {
            *self.conn.borrow_mut() = Some(conn);
        }
        result
    }

    /// Reads the SSL object. After close every field has its zero value.
    pub(super) fn conn_state<T: Default>(&self, read: impl FnOnce(&ssl::QUICConn) -> T) -> T {
        self.conn.borrow().as_ref().map(read).unwrap_or_default()
    }

    pub(super) fn in_early_data(&self) -> bool {
        self.conn_state(|conn| conn.in_early_data())
    }

    /// TlsClientHandshaker constructs its TlsClientConnection before applying
    /// the group preferences, client key shares and ALPS codepoint to SSL.
    pub fn initialize(
        &self,
        cfg: Option<&crypto::ClientConfig>,
        callbacks: Rc<dyn ssl::QUICMethod>,
    ) -> Result<(), QuicError> {
        let failed = QuicError::Net(ERR_QUIC_HANDSHAKE_FAILED);
        let Some(cfg) = cfg else {
            return Err(failed);
        };
        let (Some(tls), Some(verify_peer_async)) = (&cfg.tls, &cfg.verify_peer_async) else {
            return Err(failed);
        };
        *self.server_id.borrow_mut() = cfg.server_id.clone();
        *self.proof_verifier.borrow_mut() = Some(verify_peer_async.clone());
        *self.session_cache.borrow_mut() = cfg.session_cache.clone();

        let mut conn = construct_tls_client_connection(tls.clone(), self.weak_self.clone(), callbacks)
            .map_err(|err| self.tls_error(err))?;
        *self.ssl_config.borrow_mut() = cfg.ssl_config.clone();
        if let Some(config) = conn.config_mut() {
            if !cfg.preferred_groups.is_empty() {
                config.set_group_ids(&cfg.preferred_groups);
            }
            if !cfg.client_key_shares.is_empty() {
                config.set_client_key_shares(&cfg.client_key_shares);
            }
            config.use_new_alps_codepoint = cfg.alps_use_new_codepoint;
        }
        *self.conn.borrow_mut() = Some(conn);
        Ok(())
    }

    pub(super) fn crypto_connect(&self) -> Result<(), QuicError> {
        self.configure_ssl(None)?;
        self.start()
    }

    /// ConfigureSSL is the setup part of CryptoConnect. Standalone exchanges
    /// may supply serialized transport parameters before calling Start.
    pub fn configure_ssl(&self, params: Option<Vec<u8>>) -> Result<Option<crypto::ResumptionState>, QuicError> {
        let mut conn = self.conn.borrow_mut();
        let Some(conn) = conn.as_mut().filter(|_| !self.configured.replace(true)) else {
            return Err(QuicError::Net(ERR_QUIC_HANDSHAKE_FAILED));
        };
        let ssl_config = self.ssl_config.take();
        let server_id = self.server_id.borrow().clone();

        conn.set_connect_state();
        let name = &server_id.host;
        if !name.is_empty() && is_valid_sni(name.as_bytes()) && !conn.set_tls_ext_host_name(name) {
            return Err(QuicError::Net(ERR_QUIC_HANDSHAKE_FAILED));
        }
        let Some(config) = conn.config_mut() else {
            return Err(QuicError::Net(ERR_QUIC_HANDSHAKE_FAILED));
        };
        config.permute_extensions = true;
        if !set_alpn(config) {
            return Err(handshake_failed("Client failed to set ALPN"));
        }
        let params = match params {
            None if self.session.is_some() => self.set_transport_parameters().ok(),
            params => params,
        };
        if !params.is_some_and(|params| config.set_quic_transport_params(&params)) {
            return Err(handshake_failed("Client failed to set Transport Parameters"));
        }

        let cached_state = self
            .session_cache
            .borrow()
            .as_ref()
            .and_then(|cache| cache.borrow_mut().lookup(&server_id, time_now().unix() as u64));
        *self.cached_state.borrow_mut() = cached_state.clone();
        if let Some(cached_state) = &cached_state {
            conn.set_session(cached_state.tls_session.clone());
            if let Some(s) = self.session().filter(|_| !cached_state.token.is_empty()) {
                s.set_source_address_token_to_send(&cached_state.token);
            }
        }
        let Some(config) = conn.config_mut() else {
            return Err(QuicError::Net(ERR_QUIC_HANDSHAKE_FAILED));
        };
        config.enable_ech_grease = ssl_config.ech_grease_enabled;
        config.reject_unusable_ech_config = ssl_config.reject_unusable_ech_config;
        let list = &ssl_config.ech_config_list;
        if !list.is_empty() && !config.set_ech_config_list(list) {
            return Err(handshake_failed("Client failed to set ECHConfigList"));
        }
        if ssl_config.trust_anchor_ids.is_some_and(|ids| !config.set_requested_trust_anchors(&ids)) {
            return Err(handshake_failed("Client failed to set TLS Trust Anchor IDs"));
        }
        Ok(cached_state)
    }

    /// Start runs the first SSL_do_handshake.
    pub fn start(&self) -> Result<(), QuicError> {
        self.with_conn(|conn| conn.init()).map_err(|err| self.tls_error(err))?;
        self.advance_handshake()
    }

    fn prepare_zero_rtt_config(&self, cached_state: Option<crypto::ResumptionState>) -> Result<(), QuicError> {
        let s = self.live_session();
        let failed = || handshake_failed("Client failed to parse cached Transport Parameters.");
        let cached_state = cached_state.ok_or_else(failed)?;
        let transport_params = cached_state.transport_params.ok_or_else(failed)?;
        let params = transport_params.as_any().downcast_ref::<TransportParameters>().ok_or_else(failed)?;
        s.process_transport_parameters(params, true).map_err(|_| failed())?;
        s.on_chromium_config_negotiated()?;
        let early_state = cached_state.application_state;
        *self.early_state.borrow_mut() = early_state.clone();
        if let Some(app) = s.application() {
            if !early_state.is_some_and(|state| app.resume_application_state(&state)) {
                return Err(handshake_failed("Client failed to parse cached application state."));
            }
        }
        Ok(())
    }

    pub(super) fn set_transport_parameters(&self) -> Result<Vec<u8>, QuicError> {
        let s = self.live_session();
        let mut params = TransportParameters::new(false);
        let version = create_quic_version_label(SUPPORTED_QUIC_VERSION_FOR_PROXYING);
        params.version_information =
            Some(VersionInformation { chosen_version: version, other_versions: vec![version] });
        s.fill_transport_parameters(&mut params);
        serialize_transport_parameters(&params, &s.creator.random)
    }

    fn process_transport_parameters(&self) -> Result<(), QuicError> {
        let raw = self.conn_state(|conn| conn.peer_transport_parameters().to_vec());
        if raw.is_empty() {
            return Err(handshake_failed("Server's transport parameters are missing"));
        }
        let params = parse_transport_parameters(&raw, true)
            .map_err(|err| handshake_failed(format!("Unable to parse server's transport parameters: {err}")))?;
        let params = Rc::new(params);
        *self.received_transport_params.borrow_mut() = Some(params.clone());
        if let Some(versions) = &params.version_information {
            validate_chosen_version(versions.chosen_version, SUPPORTED_QUIC_VERSION_FOR_PROXYING)
                .map_err(|err| handshake_failed(err.to_string()))?;
            // This proxy offers a single version and never retries with a fallback.
            validate_server_versions(&versions.other_versions, SUPPORTED_QUIC_VERSION_FOR_PROXYING, &[])
                .map_err(|err| handshake_failed(err.to_string()))?;
        }
        // A stand-alone TLS reference exchange has no session delegate.
        let Some(s) = self.session() else {
            return Ok(());
        };
        s.process_transport_parameters(&params, false).map_err(|err| handshake_failed(err.to_string()))?;
        s.on_chromium_config_negotiated()
    }

    pub(super) fn is_crypto_frame_expected_for_encryption_level(&self, level: EncryptionLevel) -> bool {
        level != EncryptionLevel::EarlyData
    }

    pub(super) fn get_encryption_level_to_send_crypto_data_of_space(
        &self,
        space: PacketNumberSpace,
    ) -> EncryptionLevel {
        match space {
            PacketNumberSpace::InitialData => EncryptionLevel::Initial,
            PacketNumberSpace::HandshakeData => EncryptionLevel::Handshake,
            _ => EncryptionLevel::LevelCount,
        }
    }

    pub(super) fn one_rtt_keys_available(&self) -> bool {
        self.state.get() >= HandshakeState::HandshakeComplete
    }

    pub(super) fn on_handshake_packet_sent(&self, now: TimeTicks) {
        if self.initial_keys_dropped.replace(true) {
            return;
        }
        let s = self.live_session();
        s.discard_old_encryption_key(EncryptionLevel::Initial, now);
        s.discard_old_decryption_key(EncryptionLevel::Initial);
    }

    pub(super) fn set_write_secret(
        &self,
        level: ssl::EncryptionLevel,
        suite: u16,
        write_secret: &[u8],
    ) -> Result<(), QuicError> {
        let s = self.live_session();
        s.check_error()?;
        let encryption_level = quic_level(level);
        if encryption_level == EncryptionLevel::Application || encryption_level == EncryptionLevel::EarlyData {
            self.encryption_established.set(true);
        }
        self.set_write_secret_at_level(encryption_level, suite, write_secret)?;
        if encryption_level == EncryptionLevel::Application {
            s.discard_old_encryption_key(EncryptionLevel::EarlyData, s.last_received_packet_info.get().now);
        }
        Ok(())
    }

    pub(super) fn on_handshake_done_received(&self, now: TimeTicks) -> Result<(), QuicError> {
        if !self.one_rtt_keys_available() {
            let details = "Unexpected handshake done received";
            return Err(new_connection_close_frame(Q_HANDSHAKE_FAILED, 0, details, F_HANDSHAKE_DONE).into());
        }
        self.on_handshake_confirmed(now);
        Ok(())
    }

    pub(super) fn on_new_token_received(&self, token: &[u8]) {
        if token.is_empty() {
            return;
        }
        if let Some(cache) = &*self.session_cache.borrow() {
            cache.borrow_mut().on_new_token_received(&self.server_id.borrow(), token);
        }
    }

    pub(super) fn on_handshake_confirmed(&self, now: TimeTicks) {
        if self.state.get() >= HandshakeState::HandshakeConfirmed {
            return;
        }
        let s = self.live_session();
        self.state.set(HandshakeState::HandshakeConfirmed);
        s.discard_old_encryption_key(EncryptionLevel::Handshake, now);
        s.discard_old_decryption_key(EncryptionLevel::Handshake);
    }

    pub(super) fn finish_handshake(&self) -> Result<(), QuicError> {
        self.fill_negotiated_params();
        self.early_accepted.set(self.conn_state(|conn| conn.early_data_accepted()));
        self.process_transport_parameters()?;
        let received_alpn = self.conn_state(|conn| conn.negotiated_protocol().to_string());
        if received_alpn.is_empty() {
            return Err(handshake_failed("Server did not select ALPN"));
        }
        if received_alpn != alpn_for_version(SUPPORTED_QUIC_VERSION_FOR_PROXYING) {
            return Err(handshake_failed("Client received mismatched ALPN"));
        }
        let session = self.session();
        let alps_data = self.conn_state(|conn| conn.peer_application_settings());
        if let Some(s) = session.as_ref().filter(|_| !alps_data.is_empty()) {
            s.on_alps_data(&alps_data)?;
        }
        self.server_sent_padding.set(self.conn_state(|conn| conn.server_sent_requested_padding()));
        self.state.set(HandshakeState::HandshakeComplete);
        if let Some(s) = session {
            s.on_chromium_tls_handshake_complete();
        }
        Ok(())
    }

    pub(super) fn on_enter_early_data(&self) -> Result<(), QuicError> {
        self.fill_negotiated_params();
        if self.session.is_none() {
            return Ok(());
        }
        self.prepare_zero_rtt_config(self.cached_state.borrow().clone())
    }

    fn fill_negotiated_params(&self) {
        let conn = self.conn.borrow();
        let Some(conn) = &*conn else {
            return;
        };
        let mut params = self.crypto_negotiated_params.borrow_mut();
        let cipher = conn.cipher_suite();
        if cipher != 0 {
            params.cipher_suite = cipher;
        }
        params.key_exchange_group = conn.curve_id();
        params.peer_signature_algorithm = conn.peer_signature_algorithm();
        params.encrypted_client_hello = conn.ech_accepted();
    }

    pub(super) fn process_post_handshake_message(&self) -> Result<(), QuicError> {
        self.with_conn(|conn| conn.process_quic_post_handshake()).map_err(|err| {
            let mut e = new_connection_close_frame(Q_HANDSHAKE_FAILED, 0, "Unexpected post-handshake data", 0);
            e.cause = Some(from_ssl_error(err));
            e.into()
        })
    }

    pub(super) fn handle_zero_rtt_reject(&self) -> Result<(), QuicError> {
        self.encryption_established.set(false);
        if let Some(s) = self.session() {
            s.on_zero_rtt_rejected();
        }
        if let Some(conn) = &mut *self.conn.borrow_mut() {
            conn.reset_early_data_reject();
        }
        if let Some(cache) = &*self.session_cache.borrow() {
            cache.borrow_mut().clear_early_data(&self.server_id.borrow());
        }
        self.advance_handshake()
    }

    fn insert_into_cache(&self, session: Rc<ssl::Session>) {
        let cache = self.session_cache.borrow();
        let params = self.received_transport_params.borrow();
        if let (Some(cache), Some(params)) = (&*cache, &*params) {
            let application_state = self.received_application_state.borrow();
            cache.borrow_mut().insert(&self.server_id.borrow(), session, &**params, application_state.as_deref());
        }
    }

    pub(super) fn insert_session(&self, session: Rc<ssl::Session>) {
        if self.received_transport_params.borrow().is_none() {
            return;
        }
        if self.session_cache.borrow().is_none() {
            return;
        }
        // HTTP/3 always has application state, but its SETTINGS can arrive
        // after NewSessionTicket. Retain the two most recent tickets.
        if self.received_application_state.borrow().is_none() {
            let mut cached = self.cached_tls_sessions.borrow_mut();
            if cached[0].is_some() {
                cached[1] = cached[0].take();
            }
            cached[0] = Some(session);
            return;
        }
        self.insert_into_cache(session);
    }

    pub(super) fn set_server_application_state_for_resumption(&self, application_state: &[u8]) {
        *self.received_application_state.borrow_mut() = Some(application_state.to_vec());
        if self.session_cache.borrow().is_some() && self.cached_tls_sessions.borrow()[0].is_some() {
            let [latest, previous] = self.cached_tls_sessions.take();
            for session in [previous, latest].into_iter().flatten() {
                self.insert_into_cache(session);
            }
        }
    }

    /// Close also covers cancellation between construction and CryptoConnect.
    pub fn close(&self) {
        self.closed.set(true);
        let callback = self.proof_verify_callback.take();
        if let Some(callback) = callback {
            callback.cancel();
        }
        self.proof_verifier.take();
        *self.verify_result.borrow_mut() = Ok(());
        let conn = self.conn.take();
        if let Some(mut conn) = conn {
            conn.close();
        }
        self.configured.set(true);
        self.ssl_config.take();
        self.session_cache.take();
        self.cached_state.take();
        self.parser_error.take();
        self.last_tls_alert.set(None);
        self.cached_tls_sessions.take();
        self.received_transport_params.take();
        self.received_application_state.take();
        self.latest_read_secret.take();
        self.latest_write_secret.take();
        self.one_rtt_read_header_protection_key.take();
        self.one_rtt_write_header_protection_key.take();
    }
}

/// SetALPN implements TlsClientHandshaker::SetAlpn. QuicSession::GetAlpnsToOffer
/// returns the ALPN of the connection version. This client offers only RFC v1.
pub fn set_alpn(config: &mut ssl::Config) -> bool {
    let alpns = [alpn_for_version(SUPPORTED_QUIC_VERSION_FOR_PROXYING)];
    if alpns.iter().any(|alpn_string| alpn_string.len() > 255) {
        return false;
    }
    let mut alpn = [0; 1024];
    let mut alpn_writer = QuicDataWriter::new(&mut alpn);
    for alpn_string in &alpns {
        if !alpn_writer.write_uint8(alpn_string.len() as u8) || !alpn_writer.write_bytes(alpn_string.as_bytes()) {
            return false;
        }
    }
    if config.set_alpn_protos(alpn_writer.data()) != 0 {
        return false;
    }

    alpns.iter().all(|alpn_string| config.add_application_settings(alpn_string, &[]))
}
