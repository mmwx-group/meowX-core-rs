// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_handler_factory.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashMap;
use std::rc::Rc;

use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;
use crate::internal::url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CreateReason {
    CreateChallenge,
    CreatePreemptive,
}

/// The portable build has no Kerberos. The URLRequestContextBuilder
/// creates the registry with null HttpAuthPreferences, so only the default
/// schemes apply. The proxy supplies empty SSLInfo to every factory.
pub(super) const DEFAULT_AUTH_SCHEMES: [&str; 3] =
    [BASIC_AUTH_SCHEME, DIGEST_AUTH_SCHEME, NTLM_AUTH_SCHEME];

pub(super) trait AuthHandlerFactory {
    fn create_auth_handler(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
        target: AuthTarget,
        network_anonymization_key: &netbase::NetworkAnonymizationKey,
        scheme_host_port: &url::SchemeHostPort,
        reason: CreateReason,
        digest_nonce_count: i32,
    ) -> Result<Rc<dyn AuthHandler>, netbase::NetError>;
}

/// The keys are lower case scheme names. They are bytes because the lookup
/// key is a token of the received challenge.
#[derive(Default)]
pub(super) struct AuthHandlerRegistryFactory {
    pub(super) factory_map: HashMap<Vec<u8>, Rc<dyn AuthHandlerFactory>>,
}

pub(super) fn create_auth_handler_from_string(
    factory: &dyn AuthHandlerFactory,
    challenge: &[u8],
    target: AuthTarget,
    network_anonymization_key: &netbase::NetworkAnonymizationKey,
    scheme_host_port: &url::SchemeHostPort,
) -> Result<Rc<dyn AuthHandler>, netbase::NetError> {
    let props = tokenize_challenge(challenge);
    factory.create_auth_handler(
        &props,
        target,
        network_anonymization_key,
        scheme_host_port,
        CreateReason::CreateChallenge,
        1,
    )
}

pub(super) fn create_preemptive_auth_handler_from_string(
    factory: &dyn AuthHandlerFactory,
    challenge: &[u8],
    target: AuthTarget,
    network_anonymization_key: &netbase::NetworkAnonymizationKey,
    scheme_host_port: &url::SchemeHostPort,
    digest_nonce_count: i32,
) -> Result<Rc<dyn AuthHandler>, netbase::NetError> {
    let props = tokenize_challenge(challenge);
    factory.create_auth_handler(
        &props,
        target,
        network_anonymization_key,
        scheme_host_port,
        CreateReason::CreatePreemptive,
        digest_nonce_count,
    )
}

pub(super) fn create_default_auth_handler_factory() -> AuthHandlerRegistryFactory {
    create_auth_handler_registry_factory()
}

pub(super) fn create_auth_handler_registry_factory() -> AuthHandlerRegistryFactory {
    let mut registry_factory = AuthHandlerRegistryFactory::default();
    registry_factory
        .register_scheme_factory(BASIC_AUTH_SCHEME, Some(Rc::new(AuthHandlerBasicFactory)));
    registry_factory
        .register_scheme_factory(DIGEST_AUTH_SCHEME, Some(Rc::new(AuthHandlerDigestFactory)));
    let ntlm_factory = Rc::new(AuthHandlerNTLMFactory);
    registry_factory.register_scheme_factory(NTLM_AUTH_SCHEME, Some(ntlm_factory));
    registry_factory
}

impl AuthHandlerRegistryFactory {
    /// `None` removes the scheme.
    pub(super) fn register_scheme_factory(
        &mut self,
        scheme: &str,
        factory: Option<Rc<dyn AuthHandlerFactory>>,
    ) {
        let lower_scheme = base::lower_ascii(scheme.as_bytes());
        if let Some(factory) = factory {
            self.factory_map.insert(lower_scheme, factory);
        } else {
            self.factory_map.remove(&lower_scheme);
        }
    }

    pub(super) fn is_scheme_allowed(&self, scheme: &[u8]) -> bool {
        for allowed in DEFAULT_AUTH_SCHEMES {
            if scheme == allowed.as_bytes() {
                return true;
            }
        }
        false
    }

    pub(super) fn get_scheme_factory(&self, scheme: &[u8]) -> Option<&Rc<dyn AuthHandlerFactory>> {
        let lower_scheme = base::lower_ascii(scheme);
        self.factory_map.get(&lower_scheme)
    }
}

impl AuthHandlerFactory for AuthHandlerRegistryFactory {
    fn create_auth_handler(
        &self,
        challenge: &AuthChallengeTokenizer<'_>,
        target: AuthTarget,
        network_anonymization_key: &netbase::NetworkAnonymizationKey,
        scheme_host_port: &url::SchemeHostPort,
        reason: CreateReason,
        digest_nonce_count: i32,
    ) -> Result<Rc<dyn AuthHandler>, netbase::NetError> {
        let scheme = &challenge.scheme;
        if scheme.is_empty() {
            return Err(netbase::ERR_INVALID_RESPONSE);
        }
        let mut factory = None;
        if self.is_scheme_allowed(scheme) {
            factory = self.get_scheme_factory(scheme);
        }
        let Some(factory) = factory else {
            return Err(netbase::ERR_UNSUPPORTED_AUTH_SCHEME);
        };
        factory.create_auth_handler(
            challenge,
            target,
            network_anonymization_key,
            scheme_host_port,
            reason,
            digest_nonce_count,
        )
    }
}
