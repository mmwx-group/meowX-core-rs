// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_controller.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::mem;
use std::rc::Rc;

use super::*;
use crate::internal::net::base;
use crate::internal::url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InvalidateHandlerAction {
    InvalidateHandlerAndCachedCredentials,
    InvalidateHandlerAndDisableScheme,
    InvalidateHandler,
}

/// The connect job shares its controller with the proxy socket it creates.
///
/// Every operation completes synchronously, so the controller keeps no
/// callback and needs no weak reference to itself.
pub(super) struct AuthController {
    pub(super) target: AuthTarget,
    pub(super) auth_url: url::GURL,
    pub(super) auth_scheme_host_port: url::SchemeHostPort,
    pub(super) auth_path: String,
    pub(super) network_anonymization_key: base::NetworkAnonymizationKey,
    pub(super) handler: RefCell<Option<Rc<dyn AuthHandler>>>,
    pub(super) identity: RefCell<AuthIdentity>,
    pub(super) auth_token: RefCell<String>,
    pub(super) auth_info: RefCell<Option<base::AuthChallengeInfo>>,
    pub(super) default_credentials_used: Cell<bool>,
    pub(super) http_auth_cache: Rc<AuthCache>,
    pub(super) http_auth_handler_factory: Rc<dyn AuthHandlerFactory>,
    pub(super) disabled_schemes: RefCell<BTreeSet<AuthScheme>>,
}

impl AuthController {
    pub(super) fn new(
        target: AuthTarget,
        auth_url: url::GURL,
        network_anonymization_key: base::NetworkAnonymizationKey,
        http_auth_cache: Rc<AuthCache>,
        http_auth_handler_factory: Rc<dyn AuthHandlerFactory>,
    ) -> Rc<AuthController> {
        Rc::new(AuthController {
            target,
            auth_scheme_host_port: url::scheme_host_port_from_url(&auth_url),
            auth_path: auth_url.path().to_string(),
            auth_url,
            network_anonymization_key,
            handler: RefCell::new(None),
            identity: RefCell::new(AuthIdentity::default()),
            auth_token: RefCell::new(String::new()),
            auth_info: RefCell::new(None),
            default_credentials_used: Cell::new(false),
            http_auth_cache,
            http_auth_handler_factory,
            disabled_schemes: RefCell::new(BTreeSet::new()),
        })
    }

    /// The current handler, for the steps that are only reached with one.
    fn current_handler(&self) -> Rc<dyn AuthHandler> {
        self.handler.borrow().clone().expect("no auth handler")
    }

    pub(super) fn maybe_generate_auth_token(&self, request: &RequestInfo) -> i32 {
        let needs_auth = self.have_auth() || self.select_preemptive_auth();
        if !needs_auth {
            return base::OK;
        }
        let identity = self.identity.borrow().clone();
        let mut credentials = None;
        if identity.source != IdentitySource::IdentSrcDefaultCredentials {
            credentials = Some(&identity.credentials);
        }
        let mut auth_token = self.auth_token.take();
        let rv = generate_auth_token(
            &*self.current_handler(),
            credentials,
            request,
            &mut auth_token,
        );
        self.auth_token.replace(auth_token);
        self.handle_generate_token_result(rv)
    }

    pub(super) fn select_preemptive_auth(&self) -> bool {
        // Don't do preemptive authorization if the URL contains a username:password,
        // since we must first be challenged in order to use the URL's identity.
        if self.auth_url.has_username() {
            return false;
        }
        // SelectPreemptiveAuth() is on the critical path for each request, so it
        // is expected to be fast. LookupByPath() is fast in the common case, since
        // the number of http auth cache entries is expected to be very small.
        // (For most users in fact, it will be 0.)
        let c = &self.http_auth_cache;
        let Some(entry) = c.lookup_by_path(
            &self.auth_scheme_host_port,
            self.target,
            &self.network_anonymization_key,
            &self.auth_path,
        ) else {
            return false;
        };
        // Try to create a handler using the previous auth challenge.
        let auth_challenge = entry.auth_challenge.borrow().clone();
        let Ok(handler_preemptive) = create_preemptive_auth_handler_from_string(
            &*self.http_auth_handler_factory,
            &auth_challenge,
            self.target,
            &self.network_anonymization_key,
            &self.auth_scheme_host_port,
            entry.increment_nonce_count(),
        ) else {
            return false;
        };
        // Set the state
        let mut identity = self.identity.borrow_mut();
        identity.source = IdentitySource::IdentSrcPathLookup;
        identity.invalid = false;
        identity.credentials = entry.credentials.borrow().clone();
        self.handler.replace(Some(handler_preemptive));
        true
    }

    pub(super) fn add_authorization_header(&self, authorization_headers: &mut RequestHeaders) {
        // auth_token_ can be empty if we encountered a permanent error with
        // the auth scheme and want to retry.
        let auth_token = self.auth_token.take();
        if !auth_token.is_empty() {
            authorization_headers
                .set_header(get_authorization_header_name(self.target), &auth_token);
        }
    }

    pub(super) fn handle_auth_challenge(
        &self,
        headers: &ResponseHeaders,
        do_not_send_server_auth: bool,
        establishing_tunnel: bool,
    ) -> i32 {
        // Give the existing auth handler first try at the authentication headers.
        // This will also evict the entry in the HttpAuthCache if the previous
        // challenge appeared to be rejected, or is using a stale nonce in the Digest
        // case.
        //
        // The preemptive Basic handler is not connection based. The proxy
        // socket provides empty SSLInfo on the first (and only) 407.
        if self.have_auth() {
            let handler = self.current_handler();
            let disabled_schemes = self.disabled_schemes.borrow().clone();
            let mut challenge_used = Vec::new();
            let result = handle_challenge_response(
                &*handler,
                headers,
                self.target,
                &disabled_schemes,
                &mut challenge_used,
            );
            match result {
                AuthorizationResult::AuthorizationResultAccept => {}
                AuthorizationResult::AuthorizationResultInvalid => {
                    self.invalidate_current_handler(
                        InvalidateHandlerAction::InvalidateHandlerAndCachedCredentials,
                    );
                }
                AuthorizationResult::AuthorizationResultReject => {
                    self.invalidate_current_handler(
                        InvalidateHandlerAction::InvalidateHandlerAndCachedCredentials,
                    );
                }
                AuthorizationResult::AuthorizationResultStale => {
                    if self.http_auth_cache.update_stale_challenge(
                        &self.auth_scheme_host_port,
                        self.target,
                        handler.realm(),
                        handler.auth_scheme(),
                        &self.network_anonymization_key,
                        &challenge_used,
                    ) {
                        self.invalidate_current_handler(InvalidateHandlerAction::InvalidateHandler);
                    } else {
                        // It's possible that a server could incorrectly issue a stale
                        // response when the entry is not in the cache. Just evict the
                        // current value from the cache.
                        self.invalidate_current_handler(
                            InvalidateHandlerAction::InvalidateHandlerAndCachedCredentials,
                        );
                    }
                }
                AuthorizationResult::AuthorizationResultDifferentRealm => {
                    // If the server changes the authentication realm in a
                    // subsequent challenge, invalidate cached credentials for the
                    // previous realm.  If the server rejects a preemptive
                    // authorization and requests credentials for a different
                    // realm, we keep the cached credentials.
                    let source = self.identity.borrow().source;
                    if source == IdentitySource::IdentSrcPathLookup {
                        self.invalidate_current_handler(InvalidateHandlerAction::InvalidateHandler);
                    } else {
                        self.invalidate_current_handler(
                            InvalidateHandlerAction::InvalidateHandlerAndCachedCredentials,
                        );
                    }
                }
            }
        }
        self.identity.borrow_mut().invalid = true;
        let can_send_auth = self.target != AuthTarget::AuthServer || !do_not_send_server_auth;
        loop {
            if self.handler.borrow().is_none() && can_send_auth {
                // Find the best authentication challenge that we support.
                let disabled_schemes = self.disabled_schemes.borrow().clone();
                let handler = choose_best_challenge(
                    &*self.http_auth_handler_factory,
                    headers,
                    &self.network_anonymization_key,
                    self.target,
                    &self.auth_scheme_host_port,
                    &disabled_schemes,
                );
                self.handler.replace(handler);
            }
            let handler = self.handler.borrow().clone();
            let Some(handler) = handler else {
                if establishing_tunnel {
                    // We are establishing a tunnel, we can't show the error page because an
                    // active network attacker could control its contents.  Instead, we just
                    // fail to establish the tunnel.
                    return base::ERR_PROXY_AUTH_UNSUPPORTED;
                }
                // We found no supported challenge -- let the transaction continue so we
                // end up displaying the error page.
                return base::OK;
            };
            if handler.needs_identity() {
                // Pick a new auth identity to try, by looking to the URL and auth cache.
                // If an identity to try is found, it is saved to identity_.
                self.select_next_auth_identity_to_try();
            } else {
                // Proceed with the existing identity or a null identity.
                self.identity.borrow_mut().invalid = false;
            }
            // From this point on, we are restartable.
            let invalid = self.identity.borrow().invalid;
            if invalid {
                // We have exhausted all identity possibilities.
                if !handler.allows_explicit_credentials() {
                    // If the handler doesn't accept explicit credentials, then we need to
                    // choose a different auth scheme.
                    self.invalidate_current_handler(
                        InvalidateHandlerAction::InvalidateHandlerAndDisableScheme,
                    );
                } else {
                    // Pass the challenge information back to the client.
                    self.populate_auth_challenge();
                }
            }
            // If we get here and we don't have a handler_, that's because we
            // invalidated it due to not having any viable identities to use with it. Go
            // back and try again.
            if self.handler.borrow().is_some() {
                break;
            }
        }
        base::OK
    }

    pub(super) fn have_auth(&self) -> bool {
        self.handler.borrow().is_some() && !self.identity.borrow().invalid
    }

    pub(super) fn invalidate_current_handler(&self, action: InvalidateHandlerAction) {
        match action {
            InvalidateHandlerAction::InvalidateHandlerAndCachedCredentials => {
                self.invalidate_rejected_auth_from_cache();
            }
            InvalidateHandlerAction::InvalidateHandlerAndDisableScheme => {
                self.disable_auth_scheme(self.current_handler().auth_scheme());
            }
            InvalidateHandlerAction::InvalidateHandler => {
                // PrepareIdentityForReuse does nothing for path and realm lookups.
            }
        }
        self.handler.replace(None);
        self.identity.replace(AuthIdentity::default());
    }

    pub(super) fn invalidate_rejected_auth_from_cache(&self) {
        // Clear the cache entry for the identity we just failed on.
        // Note: we require the credentials to match before invalidating
        // since the entry in the cache may be newer than what we used last time.
        let handler = self.current_handler();
        let credentials = self.identity.borrow().credentials.clone();
        self.http_auth_cache.remove(
            &self.auth_scheme_host_port,
            self.target,
            handler.realm(),
            handler.auth_scheme(),
            &self.network_anonymization_key,
            &credentials,
        );
    }

    pub(super) fn select_next_auth_identity_to_try(&self) -> bool {
        // AUTH_PROXY excludes embedded origin-server credentials.
        let handler = self.current_handler();
        // Check the auth cache for a realm entry.
        let c = &self.http_auth_cache;
        let entry = c.lookup(
            &self.auth_scheme_host_port,
            self.target,
            handler.realm(),
            handler.auth_scheme(),
            &self.network_anonymization_key,
        );
        if let Some(entry) = entry {
            let mut identity = self.identity.borrow_mut();
            identity.source = IdentitySource::IdentSrcRealmLookup;
            identity.invalid = false;
            identity.credentials = entry.credentials.borrow().clone();
            return true;
        }
        // Use default credentials (single sign-on) if they're allowed and this is the
        // first attempt at using an identity. Do not allow multiple times as it will
        // infinite loop. We use default credentials after checking the auth cache so
        // that if single sign-on doesn't work, we won't try default credentials for
        // future transactions.
        if !self.default_credentials_used.get() && handler.allows_default_credentials() {
            let mut identity = self.identity.borrow_mut();
            identity.source = IdentitySource::IdentSrcDefaultCredentials;
            identity.invalid = false;
            self.default_credentials_used.set(true);
            return true;
        }
        false
    }

    pub(super) fn populate_auth_challenge(&self) {
        let handler = self.current_handler();
        self.auth_info.replace(Some(base::AuthChallengeInfo {
            is_proxy: self.target == AuthTarget::AuthProxy,
            challenger: self.auth_scheme_host_port.clone(),
            scheme: scheme_to_string(handler.auth_scheme()).to_string(),
            realm: handler.realm().to_string(),
            path: self.auth_path.clone(),
            challenge: handler.challenge().to_vec(),
        }));
    }

    pub(super) fn handle_generate_token_result(&self, result: i32) -> i32 {
        match result {
            // ERR_INVALID_HANDLE: occurs if the credential handle is found to be
            // invalid at the point it is exercised (i.e. GenerateAuthToken stage).
            // We are going to consider this to be an error that invalidates the
            // identity but not necessarily the scheme. Doing so allows a different
            // identity to be used with the same scheme. See
            // https://crbug.com/648366.
            //
            // ERR_INVALID_AUTH_CREDENTIALS: the handler can no longer be used.
            // However, the authentication scheme is considered still usable. This
            // allows a scheme that attempted and failed to use default credentials
            // to recover and use explicit credentials.
            base::ERR_INVALID_HANDLE | base::ERR_INVALID_AUTH_CREDENTIALS => {
                self.invalidate_current_handler(
                    InvalidateHandlerAction::InvalidateHandlerAndCachedCredentials,
                );
                self.auth_token.replace(String::new());
                base::OK
            }
            // Occurs with GSSAPI, if the user has not already logged in.
            base::ERR_MISSING_AUTH_CREDENTIALS => {
                if !self.current_handler().allows_explicit_credentials() {
                    self.invalidate_current_handler(
                        InvalidateHandlerAction::InvalidateHandlerAndDisableScheme,
                    );
                } else {
                    self.invalidate_current_handler(
                        InvalidateHandlerAction::InvalidateHandlerAndCachedCredentials,
                    );
                }
                self.auth_token.replace(String::new());
                base::OK
            }
            // In these cases, disable the current scheme as it cannot
            // succeed.
            base::ERR_UNSUPPORTED_AUTH_SCHEME
            | base::ERR_UNEXPECTED_SECURITY_LIBRARY_STATUS
            | base::ERR_UNDOCUMENTED_SECURITY_LIBRARY_STATUS
            | base::ERR_MISCONFIGURED_AUTH_ENVIRONMENT => {
                self.invalidate_current_handler(
                    InvalidateHandlerAction::InvalidateHandlerAndDisableScheme,
                );
                self.auth_token.replace(String::new());
                base::OK
            }
            _ => result,
        }
    }

    /// Exchanges the challenge information with `other`.
    pub(super) fn take_auth_info(&self, other: &mut Option<base::AuthChallengeInfo>) {
        mem::swap(&mut *self.auth_info.borrow_mut(), other);
    }

    pub(super) fn disable_auth_scheme(&self, scheme: AuthScheme) {
        self.disabled_schemes.borrow_mut().insert(scheme);
    }
}
