// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_handler.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;

use super::*;
use crate::internal::net::base;
use crate::internal::url;

/// All proxy challenge handlers parse the first challenge. Only the
/// preemptive Basic handler receives credentials in this outbound.
///
/// The methods with a default body are the ones Go inherits by embedding
/// `authHandlerBase`. `Any` lets a holder of the trait object find the
/// concrete handler (Go: a type assertion).
pub(super) trait AuthHandler: Any {
    /// The part of the state shared by all schemes (C++: the members of the
    /// base class).
    fn base(&self) -> &AuthHandlerBase;
    fn base_mut(&mut self) -> &mut AuthHandlerBase;

    /// Called by `init_from_challenge` to parse the scheme specific part.
    /// It is expected to set the scheme, realm, score, and properties. The
    /// realm may be empty.
    fn init(
        &mut self,
        challenge: &AuthChallengeTokenizer<'_>,
        network_anonymization_key: &base::NetworkAnonymizationKey,
    ) -> bool;

    fn init_from_challenge(
        &mut self,
        challenge: &AuthChallengeTokenizer<'_>,
        target: AuthTarget,
        network_anonymization_key: &base::NetworkAnonymizationKey,
        scheme_host_port: &url::SchemeHostPort,
    ) -> bool {
        let h = self.base_mut();
        h.scheme_host_port = scheme_host_port.clone();
        h.target = target;
        h.score_value = -1;
        h.properties = -1;
        h.challenge_value = challenge.challenge.to_vec();
        self.init(challenge, network_anonymization_key)
    }

    fn handle_another_challenge_impl(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
    ) -> AuthorizationResult;

    /// GenerateAuthTokenImpl is reached only for preemptive Basic. A proxy
    /// challenge does not install credentials or restart the CONNECT.
    ///
    /// The default is what Go returns for a handler without a token generator.
    fn generate_auth_token_impl(
        &self,
        _credentials: Option<&base::AuthCredentials>,
        _request: &RequestInfo,
        _auth_token: &mut String,
    ) -> i32 {
        base::ERR_UNEXPECTED
    }

    fn auth_scheme(&self) -> AuthScheme {
        self.base().scheme
    }
    fn realm(&self) -> &str {
        &self.base().realm_value
    }
    fn score(&self) -> i32 {
        self.base().score_value
    }
    fn challenge(&self) -> &[u8] {
        &self.base().challenge_value
    }
    fn needs_identity(&self) -> bool {
        true
    }
    fn allows_default_credentials(&self) -> bool {
        false
    }
    fn allows_explicit_credentials(&self) -> bool {
        true
    }
}

pub(super) const ENCRYPTS_IDENTITY: i32 = 1 << 0;
pub(super) const IS_CONNECTION_BASED: i32 = 1 << 1;

/// `realm_value` is the realm after conversion to UTF-8. `challenge_value`
/// is the raw text of the challenge.
#[derive(Clone, Debug)]
pub(super) struct AuthHandlerBase {
    pub(super) scheme: AuthScheme,
    pub(super) realm_value: String,
    pub(super) challenge_value: Vec<u8>,
    pub(super) scheme_host_port: url::SchemeHostPort,
    pub(super) score_value: i32,
    pub(super) target: AuthTarget,
    pub(super) properties: i32,
}

/// The zero values of the Go struct. `init_from_challenge` and `init` set
/// every field before a handler leaves its factory.
impl Default for AuthHandlerBase {
    fn default() -> AuthHandlerBase {
        AuthHandlerBase {
            scheme: AuthScheme::AuthSchemeBasic,
            realm_value: String::new(),
            challenge_value: Vec::new(),
            scheme_host_port: url::SchemeHostPort::default(),
            score_value: 0,
            target: AuthTarget::AuthProxy,
            properties: 0,
        }
    }
}

/// HttpAuthHandler::GenerateAuthToken. The outbound's token generator
/// always completes synchronously and has no pending callback to retain.
pub(super) fn generate_auth_token(
    handler: &dyn AuthHandler,
    credentials: Option<&base::AuthCredentials>,
    request: &RequestInfo,
    auth_token: &mut String,
) -> i32 {
    handler.generate_auth_token_impl(credentials, request, auth_token)
}
