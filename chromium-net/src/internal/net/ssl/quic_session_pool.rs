// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashSet;
use std::rc::Rc;

use super::*;
use crate::internal::quiche::quic::core::crypto as qcrypto;

/// QUICCryptoConfig holds the verifier, session cache and SSL_CTX of
/// one QuicCryptoClientConfig. The session pool owns its lifetime.
pub struct QUICCryptoConfig {
    client: Rc<NativeClientContext>,
    proof: Rc<ProofVerifierChromium>,
    pub(super) config: qcrypto::ClientConfig,
}

impl NativeClientContext {
    /// NewQUICCryptoConfig takes ownership of a fresh set of hostnames. It
    /// never shares the caller's origin map or another partition's verifier.
    pub fn new_quic_crypto_config(self: &Rc<Self>, allowed_hosts: HashSet<String>) -> QUICCryptoConfig {
        let mut config = qcrypto::ClientConfig {
            session_cache: Some(Rc::default()),
            tls: create_client_ssl_ctx(!default_aes_hardware()).map(Rc::new),
            ..Default::default()
        };
        config.preferred_groups = self.get_supported_groups(false);
        let shares = self.get_supported_groups(true);
        if !shares.is_empty() {
            config.client_key_shares = shares;
        }

        config.alps_use_new_codepoint = true;
        configure_quic_crypto_client_config(&mut config);
        QUICCryptoConfig {
            client: self.clone(),
            proof: ProofVerifierChromium::new(self.verifier.clone(), allowed_hosts, self.certificate_time.clone()),
            config,
        }
    }
}

/// net/quic/quic_context.cc. The client has no SSL key logger.
pub(super) fn configure_quic_crypto_client_config(config: &mut qcrypto::ClientConfig) {
    if let Some(tls) = &mut config.tls {
        configure_certificate_compression(Rc::get_mut(tls).expect("QUIC: shared SSL_CTX"));
    }
}

impl QUICCryptoConfig {
    /// ForServer binds a single TLS handshaker to its server ID.
    pub fn for_server(&self, server_name: &str, port: u16) -> Option<qcrypto::ClientConfig> {
        self.for_endpoint(server_name, port, &[])
    }

    /// ForEndpoint also supplies the metadata from this session's resolution.
    pub fn for_endpoint(&self, server_name: &str, port: u16, ech_config_list: &[u8]) -> Option<qcrypto::ClientConfig> {
        self.config.tls.as_ref()?;
        // Share the SSL_CTX and ticket cache within this partition. Each handshake
        // gets private group preferences and applies them to its own SSL.
        let mut config = self.config.clone();
        config.server_id = qcrypto::ServerID::new(server_name, port);
        config.ssl_config = self.client.get_quic_ssl_config(self.client.get_ech_mode(server_name), ech_config_list);
        config.verify_peer_async = Some(self.proof.bind_verify_cert_chain(server_name));
        Some(config)
    }
}
