// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::BTreeSet;
use std::rc::Rc;

use super::*;
use crate::internal::net::base;
use crate::internal::url;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i32)]
pub enum AuthTarget {
    AuthNone = -1,
    AuthProxy,
    AuthServer,
    AuthNumTargets,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AuthorizationResult {
    AuthorizationResultAccept,
    AuthorizationResultReject,
    AuthorizationResultStale,
    AuthorizationResultInvalid,
    AuthorizationResultDifferentRealm,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum IdentitySource {
    #[default]
    IdentSrcNone,
    IdentSrcPathLookup,
    IdentSrcURL,
    IdentSrcRealmLookup,
    IdentSrcExternal,
    IdentSrcDefaultCredentials,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i32)]
pub enum AuthScheme {
    #[default]
    AuthSchemeBasic,
    AuthSchemeDigest,
    AuthSchemeNTLM,
    AuthSchemeNegotiate,
    AuthSchemeSpdyProxy,
    AuthSchemeMock,
    AuthSchemeMax,
}

pub(super) static SCHEME_NAMES: [&str; AuthScheme::AuthSchemeMax as usize] = [
    BASIC_AUTH_SCHEME,
    DIGEST_AUTH_SCHEME,
    NTLM_AUTH_SCHEME,
    NEGOTIATE_AUTH_SCHEME,
    SPDY_PROXY_AUTH_SCHEME,
    MOCK_AUTH_SCHEME,
];

/// The default value is the invalid identity (C++: `Identity()`), where the
/// Go struct needs an explicit `invalid: true`.
#[derive(Clone, Debug)]
pub(super) struct AuthIdentity {
    pub(super) source: IdentitySource,
    pub(super) invalid: bool,
    pub(super) credentials: base::AuthCredentials,
}

impl Default for AuthIdentity {
    fn default() -> AuthIdentity {
        AuthIdentity {
            source: IdentitySource::IdentSrcNone,
            invalid: true,
            credentials: base::AuthCredentials::default(),
        }
    }
}

pub(super) fn choose_best_challenge(
    http_auth_handler_factory: &dyn AuthHandlerFactory,
    response_headers: &ResponseHeaders,
    network_anonymization_key: &base::NetworkAnonymizationKey,
    target: AuthTarget,
    scheme_host_port: &url::SchemeHostPort,
    disabled_schemes: &BTreeSet<AuthScheme>,
) -> Option<Rc<dyn AuthHandler>> {
    // Choose the challenge whose authentication handler gives the maximum score.
    let mut best: Option<Rc<dyn AuthHandler>> = None;
    let header_name = get_challenge_header_name(target);
    let mut iter = 0;
    while let Some(cur_challenge) = response_headers.enumerate_header(Some(&mut iter), header_name)
    {
        let Ok(cur) = create_auth_handler_from_string(
            http_auth_handler_factory,
            cur_challenge,
            target,
            network_anonymization_key,
            scheme_host_port,
        ) else {
            continue;
        };
        if best.as_ref().is_none_or(|best| best.score() < cur.score())
            && !disabled_schemes.contains(&cur.auth_scheme())
        {
            best = Some(cur);
        }
    }
    best
}

pub(super) fn handle_challenge_response(
    handler: &dyn AuthHandler,
    response_headers: &ResponseHeaders,
    target: AuthTarget,
    disabled_schemes: &BTreeSet<AuthScheme>,
    challenge_used: &mut Vec<u8>,
) -> AuthorizationResult {
    challenge_used.clear();
    let current_scheme = handler.auth_scheme();
    if disabled_schemes.contains(&current_scheme) {
        return AuthorizationResult::AuthorizationResultReject;
    }
    let current_scheme_name = scheme_to_string(current_scheme);
    let header_name = get_challenge_header_name(target);
    let mut iter = 0;
    while let Some(challenge) = response_headers.enumerate_header(Some(&mut iter), header_name) {
        let challenge_tokens = tokenize_challenge(challenge);
        if challenge_tokens.scheme != current_scheme_name.as_bytes() {
            continue;
        }
        let result = handler.handle_another_challenge_impl(&challenge_tokens);
        if result != AuthorizationResult::AuthorizationResultInvalid {
            challenge_used.extend_from_slice(challenge);
            return result;
        }
    }
    // Finding no matches is equivalent to rejection.
    AuthorizationResult::AuthorizationResultReject
}

pub(super) fn get_challenge_header_name(target: AuthTarget) -> &'static str {
    match target {
        AuthTarget::AuthProxy => "Proxy-Authenticate",
        AuthTarget::AuthServer => "WWW-Authenticate",
        _ => panic!("invalid auth target"),
    }
}

pub(super) fn get_authorization_header_name(target: AuthTarget) -> &'static str {
    match target {
        AuthTarget::AuthProxy => "Proxy-Authorization",
        AuthTarget::AuthServer => "Authorization",
        _ => panic!("invalid auth target"),
    }
}

pub(super) fn scheme_to_string(scheme: AuthScheme) -> &'static str {
    SCHEME_NAMES[scheme as usize]
}
