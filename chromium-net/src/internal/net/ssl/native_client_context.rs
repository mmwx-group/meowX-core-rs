// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust bindings for net/http/http_network_session.cc and net/socket/ssl_client_socket.cc in
// NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492 internal/net/ssl/ssl_client_context.go).
//
// Rust-only file name: ssl_client_context.rs holds the binding for a TLS
// implementation of the host. This is the counterpart that connects the
// translated TLS state machine to trust policy and session caches.

use std::cell::RefCell;
use std::ops::Deref;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::base::{EchMode, HostConn, HostPortPair, HostStream};
use crate::internal::net::cert;

pub struct NativeClientContext {
    pub runner: Rc<SingleThreadTaskRunner>,
    /// For HostTls::connect, which only has a plain reference.
    pub(super) weak_self: Weak<NativeClientContext>,
    pub(super) ssl_config_service: Option<Rc<dyn ConfigService>>,
    pub(super) verifier: Option<Rc<cert::Verifier>>,
    pub(super) cache: Option<RefCell<ClientSessionCache>>,
    pub(super) ssl_context_config: SslContextConfig,
    /// Optional verifier clock, independent of BoringSSL sessions.
    pub(super) certificate_time: Option<cert::Clock>,
}

impl Deref for NativeClientContext {
    type Target = SslContextConfig;

    fn deref(&self) -> &SslContextConfig {
        &self.ssl_context_config
    }
}

impl NativeClientContext {
    /// Without a verifier every handshake fails when the server presents its
    /// certificate.
    pub fn new(
        runner: &Rc<SingleThreadTaskRunner>,
        service: Option<Rc<dyn ConfigService>>,
        verifier: Option<Rc<cert::Verifier>>,
    ) -> Rc<NativeClientContext> {
        NativeClientContext::new_with(runner, service, verifier, |_| {})
    }

    /// `configure` stands in for the assignments Go's tests make to the
    /// fields of a new context.
    pub(super) fn new_with(
        runner: &Rc<SingleThreadTaskRunner>,
        service: Option<Rc<dyn ConfigService>>,
        verifier: Option<Rc<cert::Verifier>>,
        configure: impl FnOnce(&mut NativeClientContext),
    ) -> Rc<NativeClientContext> {
        Rc::new_cyclic(|weak| {
            let ssl_context_config = match &service {
                Some(service) => service.get_ssl_context_config(),
                None => SslContextConfig::new(),
            };
            let mut c = NativeClientContext {
                runner: runner.clone(),
                weak_self: weak.clone(),
                ssl_config_service: service,
                verifier,
                cache: Some(RefCell::new(ClientSessionCache::new())),
                ssl_context_config,
                certificate_time: None,
            };
            configure(&mut c);
            c
        })
    }

    /// The TCP connect job takes its own copy of the context's selected IDs.
    /// Keep the borrowed slice inside this package.
    pub fn select_all_trust_anchor_ids(&self) -> Vec<u8> {
        self.ssl_context_config.select_all_trust_anchor_ids().to_vec()
    }

    pub(super) fn get_ech_mode(&self, hostname: &str) -> EchMode {
        if let Some(service) = &self.ssl_config_service {
            return service.get_ech_mode(hostname);
        }
        EchMode::EchOpportunistic
    }

    /// CreateSSLClientSocket takes ownership of the transport. Its caller
    /// connects the TLS socket and must close it even if the handshake fails.
    pub fn create_ssl_client_socket(
        self: &Rc<Self>,
        conn: HostConn,
        host_and_port: HostPortPair,
        config: SocketConfig,
    ) -> Rc<SslClientSocketImpl> {
        let stream = HostStream::new(conn, &self.runner);
        SslClientSocketImpl::new(self, Some(stream), host_and_port, config)
    }
}

/// EVP_has_aes_hardware in e_aes.cc.inc: x86 needs AES-NI, PCLMUL and SSSE3, ARM the AES and PMULL
/// instructions. It decides the order of the cipher suites and the ECH AEAD preference, so it must
/// be what Chrome finds on this device. The Go baseline assumes the features on these targets.
pub(super) fn default_aes_hardware() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let capable =
        is_x86_feature_detected!("aes") && is_x86_feature_detected!("pclmulqdq") && is_x86_feature_detected!("ssse3");
    #[cfg(target_arch = "aarch64")]
    let capable = std::arch::is_aarch64_feature_detected!("aes") && std::arch::is_aarch64_feature_detected!("pmull");
    // Rust has no stable way to ask on 32-bit ARM, so this is Go's assumption.
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    let capable = cfg!(target_arch = "arm");
    capable
}
