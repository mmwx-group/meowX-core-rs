// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_handler_ntlm_portable.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::net::base;
use crate::internal::url;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct AuthHandlerNTLMFactory;

impl AuthHandlerFactory for AuthHandlerNTLMFactory {
    fn create_auth_handler(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
        target: AuthTarget,
        network_anonymization_key: &base::NetworkAnonymizationKey,
        scheme_host_port: &url::SchemeHostPort,
        reason: CreateReason,
        _digest_nonce_count: i32,
    ) -> Result<Rc<dyn AuthHandler>, base::NetError> {
        if reason == CreateReason::CreatePreemptive {
            return Err(base::ERR_UNSUPPORTED_AUTH_SCHEME);
        }
        let mut tmp_handler = AuthHandlerNTLM::default();
        if !tmp_handler.init_from_challenge(
            challenge,
            target,
            network_anonymization_key,
            scheme_host_port,
        ) {
            return Err(base::ERR_INVALID_RESPONSE);
        }
        Ok(Rc::new(tmp_handler))
    }
}

impl AuthHandlerNTLM {
    pub(super) fn portable_needs_identity(&self) -> bool {
        self.mechanism.needs_identity()
    }

    pub(super) fn portable_allows_default_credentials(&self) -> bool {
        // Default credentials are not supported in the portable implementation of
        // NTLM, but are supported in the SSPI implementation.
        false
    }

    pub(super) fn parse_challenge(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
    ) -> AuthorizationResult {
        self.mechanism.parse_challenge(challenge)
    }
}
