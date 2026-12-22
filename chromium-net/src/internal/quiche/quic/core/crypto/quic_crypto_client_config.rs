// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/quic_crypto_client_config.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! QUIC client configuration and resumable session state.

use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl;

/// ServerID uses QuicServerId's default cache key. Unlike the authority
/// used for a URL, it preserves the host exactly, including any IPv6 brackets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ServerID {
    pub host: String,
    pub port: u16,
    pub(super) cache_key: String,
}

impl ServerID {
    pub fn new(host: impl Into<String>, port: u16) -> ServerID {
        let host = host.into();
        let cache_key = format!("{host}:{port}");
        ServerID { host, port, cache_key }
    }
}

/// TransportParameters is the copy and comparison interface used by
/// QuicClientSessionCache. The QUIC core owns the concrete parameter type.
pub trait TransportParameters {
    fn clone_parameters(&self) -> Rc<dyn TransportParameters>;
    fn equal(&self, other: &dyn TransportParameters) -> bool;
    /// For Go's type assertion on the interface.
    fn as_any(&self) -> &dyn Any;
}

#[derive(Clone, Default)]
pub struct ResumptionState {
    pub tls_session: Option<Rc<ssl::Session>>,
    pub transport_params: Option<Rc<dyn TransportParameters>>,
    pub application_state: Option<Vec<u8>>,
    pub token: Vec<u8>,
}

/// Runs on the initiating network sequence.
pub type VerifyPeerCallback = Box<dyn FnOnce(Result<(), ssl::Error>)>;

/// Cancels a pending verification. It also runs on that sequence.
pub type CancelVerifyPeer = Box<dyn FnOnce()>;

/// The arguments of ProofVerifier::VerifyCertChain.
pub struct VerifyPeerParams<'a> {
    pub runner: Option<&'a Rc<SingleThreadTaskRunner>>,
    pub chain: &'a [Vec<u8>],
    pub ocsp: &'a [u8],
    pub scts: &'a [u8],
    /// The public name after an ECH rejection, see `ssl::VerifyPeerFn`.
    pub ech_name_override: Option<&'a str>,
}

/// VerifyPeerStatus is QuicAsyncStatus.
pub enum VerifyPeerStatus {
    /// The verifier drops the callback without running it.
    Complete(Result<(), ssl::Error>),
    /// ssl.ErrWantCertificateVerify in Go.
    Pending(CancelVerifyPeer),
}

/// VerifyPeerAsync represents ProofVerifier::VerifyCertChain. A pending
/// verification copies what it needs from the parameters, and either runs
/// the callback later or is cancelled.
pub type VerifyPeerAsync = Rc<dyn Fn(VerifyPeerParams<'_>, VerifyPeerCallback) -> VerifyPeerStatus>;

/// SSLConfig carries the session-specific QuicSSLConfig choices separately
/// from the shared SSL_CTX defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SSLConfig {
    pub ech_grease_enabled: bool,
    pub reject_unusable_ech_config: bool,
    pub ech_config_list: Vec<u8>,
    /// Present but empty requests the extension with an empty list.
    pub trust_anchor_ids: Option<Vec<u8>>,
}

#[derive(Clone, Default)]
pub struct ClientConfig {
    pub verify_peer_async: Option<VerifyPeerAsync>,
    pub session_cache: Option<Rc<RefCell<ClientSessionCache>>>,
    pub tls: Option<Rc<ssl::Context>>,
    pub preferred_groups: Vec<u16>,
    pub client_key_shares: Vec<u16>,
    pub alps_use_new_codepoint: bool,
    pub server_id: ServerID,
    pub ssl_config: SSLConfig,
}
