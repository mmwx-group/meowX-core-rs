// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_handler_basic.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;
use crate::internal::url;

pub(super) fn parse_realm(tokenizer: &AuthChallengeTokenizer<'_>, realm: &mut String) -> bool {
    realm.clear();
    let mut parameters = tokenizer.param_pairs();
    while parameters.get_next() {
        if !base::equals_case_insensitive_ascii(parameters.name(), b"realm") {
            continue;
        }
        if !netbase::convert_to_utf8_and_normalize(
            parameters.value(),
            netbase::CHARSET_LATIN1,
            realm,
        ) {
            return false;
        }
    }
    parameters.valid
}

#[derive(Clone, Debug, Default)]
pub(super) struct AuthHandlerBasic {
    pub(super) auth_handler_base: AuthHandlerBase,
}

impl AuthHandlerBasic {
    pub(super) fn parse_challenge(&mut self, challenge: &AuthChallengeTokenizer<'_>) -> bool {
        if challenge.scheme != BASIC_AUTH_SCHEME.as_bytes() {
            return false;
        }
        let mut realm = String::new();
        if !parse_realm(challenge, &mut realm) {
            return false;
        }
        self.auth_handler_base.realm_value = realm;
        true
    }
}

impl AuthHandler for AuthHandlerBasic {
    fn base(&self) -> &AuthHandlerBase {
        &self.auth_handler_base
    }

    fn base_mut(&mut self) -> &mut AuthHandlerBase {
        &mut self.auth_handler_base
    }

    fn init(
        &mut self,
        challenge: &AuthChallengeTokenizer<'_>,
        _: &netbase::NetworkAnonymizationKey,
    ) -> bool {
        self.auth_handler_base.scheme = AuthScheme::AuthSchemeBasic;
        self.auth_handler_base.score_value = 1;
        self.auth_handler_base.properties = 0;
        self.parse_challenge(challenge)
    }

    fn generate_auth_token_impl(
        &self,
        credentials: Option<&netbase::AuthCredentials>,
        _: &RequestInfo,
        auth_token: &mut String,
    ) -> i32 {
        // Basic does not allow default credentials, so there is an identity.
        let credentials = credentials.expect("Basic requires credentials");
        // Firefox, Safari and Chromium all use UTF-8 encoding; IE uses iso-8859-1.
        // RFC7617 does not specify a default encoding, but UTF-8 is the only allowed
        // value for the optional charset parameter on the challenge.
        let base64_username_password = base::base64_encode(&base::str_cat(&[
            &base::utf16_to_utf8(credentials.username()),
            b":",
            &base::utf16_to_utf8(credentials.password()),
        ]));
        *auth_token = format!("Basic {base64_username_password}");
        netbase::OK
    }

    fn handle_another_challenge_impl(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
    ) -> AuthorizationResult {
        // Basic authentication is always a single round, so any responses
        // should be treated as a rejection.  However, if the new challenge
        // is for a different realm, then indicate the realm change.
        let mut realm = String::new();
        if !parse_realm(challenge, &mut realm) {
            return AuthorizationResult::AuthorizationResultInvalid;
        }
        if self.auth_handler_base.realm_value != realm {
            return AuthorizationResult::AuthorizationResultDifferentRealm;
        }
        AuthorizationResult::AuthorizationResultReject
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct AuthHandlerBasicFactory;

impl AuthHandlerFactory for AuthHandlerBasicFactory {
    fn create_auth_handler(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
        target: AuthTarget,
        network_anonymization_key: &netbase::NetworkAnonymizationKey,
        scheme_host_port: &url::SchemeHostPort,
        _reason: CreateReason,
        _digest_nonce_count: i32,
    ) -> Result<Rc<dyn AuthHandler>, netbase::NetError> {
        // With null preferences Basic is also enabled over HTTP.
        let mut tmp_handler = AuthHandlerBasic::default();
        if !tmp_handler.init_from_challenge(
            challenge,
            target,
            network_anonymization_key,
            scheme_host_port,
        ) {
            return Err(netbase::ERR_INVALID_RESPONSE);
        }
        Ok(Rc::new(tmp_handler))
    }
}
