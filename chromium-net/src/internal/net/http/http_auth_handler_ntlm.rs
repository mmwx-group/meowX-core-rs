// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_handler_ntlm.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::net::base;

#[derive(Clone, Debug, Default)]
pub(super) struct AuthHandlerNTLM {
    pub(super) auth_handler_base: AuthHandlerBase,
    pub(super) mechanism: AuthNTLMMechanism,
}

/// `needs_identity`, `allows_default_credentials` and `parse_challenge` are
/// implemented in http_auth_handler_ntlm_portable.rs. A trait has a single
/// impl block, so the trait methods forward there.
impl AuthHandler for AuthHandlerNTLM {
    fn base(&self) -> &AuthHandlerBase {
        &self.auth_handler_base
    }

    fn base_mut(&mut self) -> &mut AuthHandlerBase {
        &mut self.auth_handler_base
    }

    fn init(
        &mut self,
        challenge: &AuthChallengeTokenizer<'_>,
        _: &base::NetworkAnonymizationKey,
    ) -> bool {
        self.auth_handler_base.scheme = AuthScheme::AuthSchemeNTLM;
        self.auth_handler_base.score_value = 3;
        self.auth_handler_base.properties = ENCRYPTS_IDENTITY | IS_CONNECTION_BASED;
        // ProxyClientSocket passes empty SSLInfo, so no channel bindings.
        self.parse_challenge(challenge) == AuthorizationResult::AuthorizationResultAccept
    }

    fn handle_another_challenge_impl(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
    ) -> AuthorizationResult {
        self.parse_challenge(challenge)
    }

    fn needs_identity(&self) -> bool {
        self.portable_needs_identity()
    }

    fn allows_default_credentials(&self) -> bool {
        self.portable_allows_default_credentials()
    }
}
