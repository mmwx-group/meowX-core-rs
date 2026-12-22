// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_ntlm_mechanism.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// No ProxyAuthCallback is installed. The portable handler stops after
/// the initial challenge and cannot send a first NTLM token.
#[derive(Clone, Debug, Default)]
pub(super) struct AuthNTLMMechanism {
    pub(super) challenge_token: Vec<u8>,
}

impl AuthNTLMMechanism {
    pub(super) fn needs_identity(&self) -> bool {
        self.challenge_token.is_empty()
    }

    pub(super) fn parse_challenge(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
    ) -> AuthorizationResult {
        // first_token_sent_ is always false for a Naive proxy CONNECT.
        parse_first_round_challenge(AuthScheme::AuthSchemeNTLM, challenge)
    }
}
