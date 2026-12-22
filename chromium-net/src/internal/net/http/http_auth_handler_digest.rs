// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_handler_digest.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;
use crate::internal::url;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DigestAlgorithm {
    #[default]
    AlgorithmUnspecified,
    AlgorithmMD5,
    AlgorithmMD5Sess,
    AlgorithmSHA256,
    AlgorithmSHA256Sess,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum QualityOfProtection {
    #[default]
    QopUnspecified,
    QopAuth,
}

/// Only first-round challenge parsing is reachable. No ProxyAuthCallback
/// is installed to provide new credentials after a 407.
#[derive(Clone, Debug, Default)]
pub(super) struct AuthHandlerDigest {
    pub(super) auth_handler_base: AuthHandlerBase,
    pub(super) nonce: Vec<u8>,
    pub(super) domain: Vec<u8>,
    pub(super) opaque: Vec<u8>,
    pub(super) stale: bool,
    pub(super) algorithm: DigestAlgorithm,
    pub(super) qop: QualityOfProtection,
    pub(super) userhash: bool,
    pub(super) original_realm: Vec<u8>,
    pub(super) nonce_count: i32,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct AuthHandlerDigestFactory;

impl AuthHandlerFactory for AuthHandlerDigestFactory {
    fn create_auth_handler(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
        target: AuthTarget,
        network_anonymization_key: &netbase::NetworkAnonymizationKey,
        scheme_host_port: &url::SchemeHostPort,
        _reason: CreateReason,
        digest_nonce_count: i32,
    ) -> Result<Rc<dyn AuthHandler>, netbase::NetError> {
        // The client nonce generator is only consulted by a later
        // GenerateAuthTokenImpl. A proxy 407 never restarts the CONNECT.
        let mut tmp_handler = AuthHandlerDigest {
            nonce_count: digest_nonce_count,
            ..Default::default()
        };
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

impl AuthHandler for AuthHandlerDigest {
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
        self.parse_challenge(challenge)
    }

    fn handle_another_challenge_impl(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
    ) -> AuthorizationResult {
        // Even though Digest is not connection based, a "second round" is parsed
        // to differentiate between stale and rejected responses.
        // Note that the state of the current handler is not mutated - this way if
        // there is a rejection the realm hasn't changed.
        if challenge.scheme != DIGEST_AUTH_SCHEME.as_bytes() {
            return AuthorizationResult::AuthorizationResultInvalid;
        }
        let mut parameters = challenge.param_pairs();
        // Try to find the "stale" value, and also keep track of the realm
        // for the new challenge.
        let mut original_realm = Vec::new();
        while parameters.get_next() {
            if base::equals_case_insensitive_ascii(parameters.name(), b"stale") {
                if base::equals_case_insensitive_ascii(parameters.value(), b"true") {
                    return AuthorizationResult::AuthorizationResultStale;
                }
            } else if base::equals_case_insensitive_ascii(parameters.name(), b"realm") {
                original_realm = parameters.value().to_vec();
            }
        }
        if self.original_realm != original_realm {
            return AuthorizationResult::AuthorizationResultDifferentRealm;
        }
        AuthorizationResult::AuthorizationResultReject
    }
}

impl AuthHandlerDigest {
    // The digest challenge header looks like:
    //   WWW-Authenticate: Digest
    //     [realm="<realm-value>"]
    //     nonce="<nonce-value>"
    //     [domain="<list-of-URIs>"]
    //     [opaque="<opaque-token-value>"]
    //     [stale="<true-or-false>"]
    //     [algorithm="<digest-algorithm>"]
    //     [qop="<list-of-qop-values>"]
    //     [<extension-directive>]
    //
    // Note that according to RFC 2617 (section 1.2) the realm is required.
    // However we allow it to be omitted, in which case it will default to the
    // empty string.
    pub(super) fn parse_challenge(&mut self, challenge: &AuthChallengeTokenizer<'_>) -> bool {
        self.auth_handler_base.scheme = AuthScheme::AuthSchemeDigest;
        self.auth_handler_base.score_value = 2;
        self.auth_handler_base.properties = ENCRYPTS_IDENTITY;
        // Initialize to defaults.
        self.stale = false;
        self.algorithm = DigestAlgorithm::AlgorithmUnspecified;
        self.qop = QualityOfProtection::QopUnspecified;
        self.auth_handler_base.realm_value.clear();
        self.original_realm.clear();
        self.nonce.clear();
        self.domain.clear();
        self.opaque.clear();
        // FAIL -- Couldn't match auth-scheme.
        if challenge.scheme != DIGEST_AUTH_SCHEME.as_bytes() {
            return false;
        }
        let mut parameters = challenge.param_pairs();
        // Loop through all the properties.
        while parameters.get_next() {
            // FAIL -- couldn't parse a property.
            if !self.parse_challenge_property(parameters.name(), parameters.value()) {
                return false;
            }
        }
        // Check if tokenizer failed.
        if !parameters.valid {
            return false;
        }
        // Check that a minimum set of properties were provided.
        if self.nonce.is_empty() {
            return false;
        }
        true
    }

    pub(super) fn parse_challenge_property(&mut self, name: &[u8], value: &[u8]) -> bool {
        if base::equals_case_insensitive_ascii(name, b"realm") {
            let mut realm = String::new();
            if !netbase::convert_to_utf8_and_normalize(value, netbase::CHARSET_LATIN1, &mut realm) {
                return false;
            }
            self.auth_handler_base.realm_value = realm;
            self.original_realm = value.to_vec();
        } else if base::equals_case_insensitive_ascii(name, b"nonce") {
            self.nonce = value.to_vec();
        } else if base::equals_case_insensitive_ascii(name, b"domain") {
            self.domain = value.to_vec();
        } else if base::equals_case_insensitive_ascii(name, b"opaque") {
            self.opaque = value.to_vec();
        } else if base::equals_case_insensitive_ascii(name, b"stale") {
            // Parse the stale boolean.
            self.stale = base::equals_case_insensitive_ascii(value, b"true");
        } else if base::equals_case_insensitive_ascii(name, b"algorithm") {
            // Parse the algorithm.
            if base::equals_case_insensitive_ascii(value, b"md5") {
                self.algorithm = DigestAlgorithm::AlgorithmMD5;
            } else if base::equals_case_insensitive_ascii(value, b"md5-sess") {
                self.algorithm = DigestAlgorithm::AlgorithmMD5Sess;
            } else if base::equals_case_insensitive_ascii(value, b"sha-256") {
                self.algorithm = DigestAlgorithm::AlgorithmSHA256;
            } else if base::equals_case_insensitive_ascii(value, b"sha-256-sess") {
                self.algorithm = DigestAlgorithm::AlgorithmSHA256Sess;
            } else {
                return false; // FAIL -- unsupported value of algorithm.
            }
        } else if base::equals_case_insensitive_ascii(name, b"userhash") {
            self.userhash = base::equals_case_insensitive_ascii(value, b"true");
        } else if base::equals_case_insensitive_ascii(name, b"qop") {
            // Parse the comma separated list of qops.
            // auth is the only supported qop, and all other values are ignored.
            let mut qop_values = ValuesIterator::new(value, b',', true);
            self.qop = QualityOfProtection::QopUnspecified;
            while qop_values.get_next() {
                if base::equals_case_insensitive_ascii(qop_values.value(), b"auth") {
                    self.qop = QualityOfProtection::QopAuth;
                    break;
                }
            }
        }
        true
    }
}
