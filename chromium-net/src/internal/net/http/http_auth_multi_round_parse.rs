// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_multi_round_parse.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) fn scheme_is_valid(scheme: AuthScheme, challenge: &AuthChallengeTokenizer<'_>) -> bool {
    challenge.scheme == scheme_to_string(scheme).as_bytes()
}

pub(super) fn parse_first_round_challenge(
    scheme: AuthScheme,
    challenge: &AuthChallengeTokenizer<'_>,
) -> AuthorizationResult {
    if !scheme_is_valid(scheme, challenge) {
        return AuthorizationResult::AuthorizationResultInvalid;
    }
    let encoded_auth_token = challenge.base64_param();
    if !encoded_auth_token.is_empty() {
        return AuthorizationResult::AuthorizationResultInvalid;
    }
    AuthorizationResult::AuthorizationResultAccept
}
