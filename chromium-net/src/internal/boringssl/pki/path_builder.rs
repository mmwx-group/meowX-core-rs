// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/path_builder.{h,cc} and include/openssl/pki/verify_error.h at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::any::Any;
use std::sync::Arc;

use super::*;
use crate::internal::boringssl::pki::der;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusCode {
    PathVerified,
    CertificateInvalidSignature,
    CertificateUnsupportedKey,
    CertificateUnsupportedSignatureAlgorithm,
    CertificateRevoked,
    CertificateNoRevocationMechanism,
    CertificateUnableToCheckRevocation,
    CertificateExpired,
    CertificateNotYetValid,
    CertificateNoMatchingEKU,
    CertificateInvalid,
    PathNotFound,
    PathIterationCountExceeded,
    PathDeadlineExceeded,
    PathDepthLimitReached,
    PathMultipleErrors,
    VerificationFailure,
}

use StatusCode::*;

#[derive(Clone, Debug)]
pub struct VerifyError {
    /// The index of the certificate, or -1.
    pub index: isize,
    pub code: StatusCode,
    pub diagnostic_string: String,
}

fn new_verify_error(code: StatusCode, offset: isize, diagnostic: impl Into<String>) -> VerifyError {
    VerifyError { index: offset, code, diagnostic_string: diagnostic.into() }
}

#[derive(Default)]
pub struct CertPathBuilderResultPath {
    pub certs: ParsedCertificateList,
    pub last_cert_trust: CertificateTrust,
    pub trust_anchor: TrustAnchor,
    pub user_constrained_policy_set: PolicySet,
    pub delegate_data: Option<Box<dyn Any + Send>>,
    pub errors: CertPathErrors,
}

impl CertPathBuilderResultPath {
    pub fn get_trusted_cert(&self) -> Option<&Arc<ParsedCertificate>> {
        match self.last_cert_trust.r#type {
            CertificateTrustType::TrustedAnchor | CertificateTrustType::TrustedAnchorOrLeaf | CertificateTrustType::TrustedLeaf => {
                self.certs.last()
            }
            CertificateTrustType::Unspecified | CertificateTrustType::Distrusted => None,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.get_trusted_cert().is_some() && !self.errors.contains_high_severity_errors()
    }

    pub fn get_verify_error(&self) -> VerifyError {
        let errors = &self.errors;
        let diagnostic = errors.to_debug_string(&self.certs);
        if !errors.contains_high_severity_errors() {
            if self.get_trusted_cert().is_some() {
                return new_verify_error(PathVerified, 0, diagnostic);
            }
            return new_verify_error(VerificationFailure, -1, diagnostic);
        }
        if errors.contains_error(K_INTERNAL_ERROR) || errors.contains_error(K_CHAIN_IS_EMPTY) {
            return new_verify_error(VerificationFailure, -1, diagnostic);
        }
        if errors.contains_error(K_DEADLINE_EXCEEDED) {
            return new_verify_error(PathDeadlineExceeded, -1, diagnostic);
        }
        if errors.contains_error(K_ITERATION_LIMIT_EXCEEDED) {
            return new_verify_error(PathIterationCountExceeded, -1, diagnostic);
        }
        if errors.contains_error(K_DEPTH_LIMIT_EXCEEDED) {
            return new_verify_error(PathDepthLimitReached, -1, diagnostic);
        }
        let mut depth = -1;
        let Some(single_error) = errors.find_single_high_severity_error(&mut depth) else {
            return new_verify_error(PathMultipleErrors, -1, diagnostic);
        };
        let is = |ids: &[CertErrorID]| ids.contains(&single_error);
        let code = if is(&[K_VALIDITY_FAILED_NOT_AFTER]) {
            CertificateExpired
        } else if is(&[K_VALIDITY_FAILED_NOT_BEFORE]) {
            CertificateNotYetValid
        } else if is(&[
            K_DISTRUSTED_BY_TRUST_STORE,
            K_CERT_IS_NOT_TRUST_ANCHOR,
            K_MAX_PATH_LENGTH_VIOLATED,
            K_SUBJECT_DOES_NOT_MATCH_ISSUER,
            K_NO_ISSUERS_FOUND,
        ]) {
            PathNotFound
        } else if is(&[K_VERIFY_SIGNED_DATA_FAILED]) {
            CertificateInvalidSignature
        } else if is(&[K_UNACCEPTABLE_SIGNATURE_ALGORITHM]) {
            CertificateUnsupportedSignatureAlgorithm
        } else if is(&[K_UNACCEPTABLE_PUBLIC_KEY]) {
            CertificateUnsupportedKey
        } else if is(&[
            K_EKU_LACKS_SERVER_AUTH,
            K_EKU_LACKS_SERVER_AUTH_BUT_HAS_ANY_EKU,
            K_EKU_LACKS_CLIENT_AUTH,
            K_EKU_LACKS_CLIENT_AUTH_BUT_HAS_ANY_EKU,
            K_EKU_LACKS_CLIENT_AUTH_OR_SERVER_AUTH,
        ]) {
            CertificateNoMatchingEKU
        } else if is(&[K_CERTIFICATE_REVOKED]) {
            CertificateRevoked
        } else if is(&[K_NO_REVOCATION_MECHANISM]) {
            CertificateNoRevocationMechanism
        } else if is(&[K_UNABLE_TO_CHECK_REVOCATION]) {
            CertificateUnableToCheckRevocation
        } else if depth < 0 {
            VerificationFailure
        } else {
            CertificateInvalid
        };
        new_verify_error(code, depth, diagnostic)
    }
}

pub trait CertPathBuilderDelegate: VerifyCertificateChainDelegate {
    fn check_path_after_verification(&self, builder: &CertPathBuilder, path: &mut CertPathBuilderResultPath);
    fn is_deadline_expired(&self) -> bool;
}

#[derive(Default)]
pub struct CertPathBuilderResult {
    pub paths: Vec<CertPathBuilderResultPath>,
    pub best_result_index: usize,
    pub iteration_count: u32,
    pub max_depth_seen: u32,
    pub exceeded_iteration_limit: bool,
    pub exceeded_deadline: bool,
}

impl CertPathBuilderResult {
    pub fn has_valid_path(&self) -> bool {
        self.get_best_valid_path().is_some()
    }

    pub fn any_path_contains_error(&self, id: CertErrorID) -> bool {
        self.paths.iter().any(|p| p.errors.contains_error(id))
    }

    pub fn get_best_path_verify_error(&self) -> VerifyError {
        if let Some(path) = self.get_best_valid_path() {
            return path.get_verify_error();
        }
        if self.exceeded_iteration_limit {
            return new_verify_error(PathIterationCountExceeded, -1, "Iteration count exceeded, could not find a trusted path.");
        }
        if self.exceeded_deadline {
            return new_verify_error(PathDeadlineExceeded, -1, "Deadline exceeded. Could not find a trusted path.");
        }
        if self.any_path_contains_error(K_DEPTH_LIMIT_EXCEEDED) {
            return new_verify_error(PathDepthLimitReached, -1, "Depth limit reached. Could not find a trusted path.");
        }
        if self.paths.is_empty() {
            return new_verify_error(VerificationFailure, -1, "No paths in path builder result.");
        }
        self.paths[self.best_result_index].get_verify_error()
    }

    pub fn get_best_valid_path(&self) -> Option<&CertPathBuilderResultPath> {
        self.get_best_path_possibly_invalid().filter(|p| p.is_valid())
    }

    pub fn get_best_path_possibly_invalid(&self) -> Option<&CertPathBuilderResultPath> {
        // The only allowed empty result has index zero. All other indices
        // must pass the slice bounds check, as required by BSSL_CHECK.
        if self.paths.is_empty() && self.best_result_index == 0 {
            return None;
        }
        Some(&self.paths[self.best_result_index])
    }
}

/// The builder borrows its trust store, issuer sources and delegate, as the
/// C++ class does.
pub struct CertPathBuilder<'a> {
    out_result: CertPathBuilderResult,
    cert_path_iter: CertPathIter<'a>,
    delegate: &'a dyn CertPathBuilderDelegate,
    time: der::GeneralizedTime,
    key_purpose: KeyPurpose,
    initial_explicit_policy: bool,
    user_initial_policy_set: PolicySet,
    initial_policy_mapping_inhibit: bool,
    initial_any_policy_inhibit: bool,
    max_iteration_count: u32,
    max_path_building_depth: u32,
    valid_path_limit: usize,
    valid_path_count: usize,
}

impl<'a> CertPathBuilder<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cert: Arc<ParsedCertificate>,
        trust_store: &'a dyn TrustStore,
        delegate: &'a dyn CertPathBuilderDelegate,
        time: der::GeneralizedTime,
        key_purpose: KeyPurpose,
        initial_explicit_policy: bool,
        user_initial_policy_set: &PolicySet,
        initial_policy_mapping_inhibit: bool,
        initial_any_policy_inhibit: bool,
    ) -> CertPathBuilder<'a> {
        let mut b = CertPathBuilder {
            out_result: CertPathBuilderResult::default(),
            cert_path_iter: CertPathIter::new(cert, trust_store),
            delegate,
            time,
            key_purpose,
            initial_explicit_policy,
            user_initial_policy_set: user_initial_policy_set.clone(),
            initial_policy_mapping_inhibit,
            initial_any_policy_inhibit,
            max_iteration_count: 20,
            max_path_building_depth: 0,
            valid_path_limit: 1,
            valid_path_count: 0,
        };
        b.add_cert_issuer_source(trust_store);
        b
    }

    pub fn add_cert_issuer_source(&mut self, source: &'a dyn CertIssuerSource) {
        self.cert_path_iter.add_cert_issuer_source(source);
    }

    pub fn set_iteration_limit(&mut self, limit: u32) {
        self.max_iteration_count = limit;
    }

    pub fn set_depth_limit(&mut self, limit: u32) {
        self.max_path_building_depth = limit;
    }

    pub fn set_valid_path_limit(&mut self, limit: usize) {
        self.valid_path_limit = limit;
    }

    pub fn set_explore_all_paths(&mut self, explore: bool) {
        self.valid_path_limit = if explore { 0 } else { 1 };
    }

    /// Runs once: the result moves out of the builder.
    pub fn run(&mut self) -> CertPathBuilderResult {
        let mut iteration_count = 0;
        loop {
            let mut result_path = CertPathBuilderResultPath::default();
            if !self.cert_path_iter.get_next_path(
                &mut result_path.certs,
                &mut result_path.trust_anchor,
                &mut result_path.errors,
                self.delegate,
                &mut iteration_count,
                self.max_iteration_count,
                self.max_path_building_depth,
            ) {
                result_path.last_cert_trust = result_path.trust_anchor.trust;
                if result_path.errors.contains_error(K_ITERATION_LIMIT_EXCEEDED) {
                    self.out_result.exceeded_iteration_limit = true;
                }
                if result_path.errors.contains_error(K_DEADLINE_EXCEEDED) {
                    self.out_result.exceeded_deadline = true;
                }
                if !result_path.certs.is_empty() {
                    if !result_path.errors.contains_high_severity_errors() {
                        result_path.errors.get_other_errors().add_error(K_INTERNAL_ERROR);
                    }
                    self.delegate.check_path_after_verification(self, &mut result_path);
                    self.add_result_path(result_path);
                }
                self.out_result.iteration_count = iteration_count;
                return std::mem::take(&mut self.out_result);
            }

            result_path.last_cert_trust = result_path.trust_anchor.trust;
            if result_path.last_cert_trust.has_unspecified_trust() {
                if !result_path.errors.contains_high_severity_errors() {
                    result_path.errors.get_other_errors().add_error(K_INTERNAL_ERROR);
                }
            } else {
                verify_certificate_chain(
                    &result_path.certs,
                    &result_path.trust_anchor,
                    self.delegate,
                    &self.time,
                    self.key_purpose,
                    self.initial_explicit_policy,
                    &self.user_initial_policy_set,
                    self.initial_policy_mapping_inhibit,
                    self.initial_any_policy_inhibit,
                    Some(&mut result_path.user_constrained_policy_set),
                    &mut result_path.errors,
                );
            }

            self.delegate.check_path_after_verification(self, &mut result_path);
            let path_is_good = result_path.is_valid();
            self.add_result_path(result_path);
            if path_is_good {
                self.valid_path_count += 1;
                if self.valid_path_limit > 0 && self.valid_path_count == self.valid_path_limit {
                    self.out_result.iteration_count = iteration_count;
                    return std::mem::take(&mut self.out_result);
                }
            }
        }
    }

    fn add_result_path(&mut self, result_path: CertPathBuilderResultPath) {
        if !self.out_result.has_valid_path() {
            let old_best_path = self.out_result.get_best_path_possibly_invalid();
            if result_path.is_valid()
                || (!result_path.last_cert_trust.has_unspecified_trust()
                    && old_best_path.is_some_and(|old| old.last_cert_trust.has_unspecified_trust()))
            {
                self.out_result.best_result_index = self.out_result.paths.len();
            }
        }
        self.out_result.max_depth_seen = self.out_result.max_depth_seen.max(result_path.certs.len() as u32);
        self.out_result.paths.push(result_path);
    }
}
