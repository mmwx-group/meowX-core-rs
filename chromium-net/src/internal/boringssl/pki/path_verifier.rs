// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/verify_certificate_chain.cc at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::evp;
use crate::internal::boringssl::pki::der::{self, Input};

const KEY_USAGE_BIT_KEY_CERT_SIGN: usize = 5;

impl<'a> PathVerifier<'a> {
    /// The short-circuit flag is independent of the accumulated time, name,
    /// policy and EKU errors. An unusable signature stops the chain walk.
    #[allow(clippy::too_many_arguments)]
    fn basic_certificate_processing(
        &mut self,
        cert: &'a ParsedCertificate,
        is_target_cert: bool,
        is_target_cert_issuer: bool,
        time: &der::GeneralizedTime,
        required_key_purpose: KeyPurpose,
        errors: &mut CertErrors,
        shortcircuit_chain_validation: &mut bool,
    ) {
        *shortcircuit_chain_validation = false;
        if !verify_signature_algorithms_match(cert, errors) {
            assert!(
                errors.contains_any_error_with_severity(Severity::SeverityHigh),
                "signature algorithm mismatch without a certificate error"
            );
            *shortcircuit_chain_validation = true;
        }
        let Some(signature_algorithm) =
            cert.signature_algorithm.filter(|algorithm| self.delegate.is_signature_algorithm_acceptable(*algorithm, errors))
        else {
            *shortcircuit_chain_validation = true;
            errors.add_error(K_UNACCEPTABLE_SIGNATURE_ALGORITHM);
            return;
        };

        if let Some(working_public_key) = &self.working_public_key {
            if !verify_signed_data(
                signature_algorithm,
                &cert.tbs_certificate_tlv,
                &cert.signature_value,
                working_public_key,
                self.delegate.get_verify_cache(),
            ) {
                *shortcircuit_chain_validation = true;
                errors.add_error(K_VERIFY_SIGNED_DATA_FAILED);
            }
        } else if let Some(working_mtc_anchor) = &self.working_mtc_anchor {
            if !is_target_cert {
                *shortcircuit_chain_validation = true;
                errors.add_error(K_MAX_PATH_LENGTH_VIOLATED);
            } else if !verify_mtc(cert, Some(working_mtc_anchor), self.delegate) {
                *shortcircuit_chain_validation = true;
                errors.add_error(K_VERIFY_SIGNED_DATA_FAILED);
            }
        } else {
            *shortcircuit_chain_validation = true;
        }
        if *shortcircuit_chain_validation {
            return;
        }

        verify_time_validity(cert, time, errors);
        if cert.normalized_issuer != self.working_normalized_issuer_name {
            errors.add_error(K_SUBJECT_DOES_NOT_MATCH_ISSUER);
        }
        if !self.name_constraints_list.is_empty() && (!is_self_issued(cert) || is_target_cert) {
            for nc in &self.name_constraints_list {
                nc.is_permitted_cert(&cert.normalized_subject, cert.subject_alt_names.as_deref(), errors);
            }
        }
        self.verify_policies(cert, is_target_cert, errors);
        verify_extended_key_usage(cert, required_key_purpose, errors, is_target_cert, is_target_cert_issuer);
    }

    fn prepare_for_next_certificate(&mut self, cert: &'a ParsedCertificate, purpose: KeyPurpose, errors: &mut CertErrors) {
        self.verify_policy_mappings(cert, errors);
        self.working_normalized_issuer_name = cert.normalized_subject.clone();
        self.working_public_key = self.parse_and_check_public_key(&cert.tbs.spki_tlv, errors);
        self.working_mtc_anchor = None;
        if let Some(name_constraints) = &cert.name_constraints {
            self.name_constraints_list.push(name_constraints);
        }
        if !is_self_issued(cert) {
            self.explicit_policy = self.explicit_policy.saturating_sub(1);
            self.policy_mapping = self.policy_mapping.saturating_sub(1);
            self.inhibit_any_policy = self.inhibit_any_policy.saturating_sub(1);
        }
        self.apply_policy_constraints(cert);
        if !cert.has_basic_constraints {
            errors.add_error(K_MISSING_BASIC_CONSTRAINTS);
        } else if !cert.basic_constraints.is_ca {
            errors.add_error(K_BASIC_CONSTRAINTS_INDICATES_NOT_CA);
        }
        if !is_self_issued(cert) {
            if self.max_path_length == 0 {
                errors.add_error(K_MAX_PATH_LENGTH_VIOLATED);
            } else {
                self.max_path_length -= 1;
            }
        }
        if cert.has_basic_constraints && cert.basic_constraints.has_path_len {
            self.max_path_length = self.max_path_length.min(usize::from(cert.basic_constraints.path_len));
        }
        if cert.has_key_usage && !cert.key_usage.asserts_bit(KEY_USAGE_BIT_KEY_CERT_SIGN) {
            errors.add_error(K_KEY_CERT_SIGN_BIT_NOT_SET);
        }
        verify_no_unconsumed_critical_extensions(cert, errors, self.delegate.accept_pre_certificates(), purpose);
    }

    fn wrap_up(
        &mut self,
        cert: &ParsedCertificate,
        purpose: KeyPurpose,
        initial: &PolicySet,
        allow_precertificate: bool,
        errors: &mut CertErrors,
    ) {
        self.explicit_policy = self.explicit_policy.saturating_sub(1);
        if cert.has_policy_constraints && cert.policy_constraints.require_explicit_policy == Some(0) {
            self.explicit_policy = 0;
        }
        verify_no_unconsumed_critical_extensions(cert, errors, allow_precertificate, purpose);
        self.constrain_policies(initial);
        if self.explicit_policy == 0 && self.user_constrained_policy_set.is_empty() {
            errors.add_error(K_NO_VALID_POLICY);
        }
        verify_target_cert_is_not_ca(cert, purpose, errors);
        self.parse_and_check_public_key(&cert.tbs.spki_tlv, errors);
    }

    fn apply_trust_anchor_constraints(&mut self, cert: &'a ParsedCertificate, purpose: KeyPurpose, errors: &mut CertErrors) {
        if cert.has_policy_oids {
            self.verify_policies(cert, false, errors);
        }
        self.verify_policy_mappings(cert, errors);
        self.apply_policy_constraints(cert);
        if cert.has_key_usage && !cert.key_usage.asserts_bit(KEY_USAGE_BIT_KEY_CERT_SIGN) {
            errors.add_error(K_KEY_CERT_SIGN_BIT_NOT_SET);
        }
        verify_extended_key_usage(cert, purpose, errors, false, false);
        if let Some(name_constraints) = &cert.name_constraints {
            self.name_constraints_list.push(name_constraints);
        }
        if cert.has_basic_constraints {
            if !cert.basic_constraints.is_ca {
                errors.add_error(K_BASIC_CONSTRAINTS_INDICATES_NOT_CA);
            }
            if cert.basic_constraints.has_path_len {
                self.max_path_length = usize::from(cert.basic_constraints.path_len);
            }
        }
        verify_no_unconsumed_critical_extensions(cert, errors, false, purpose);
    }

    fn process_root_certificate(
        &mut self,
        cert: &'a ParsedCertificate,
        trust_anchor: &TrustAnchor,
        time: &der::GeneralizedTime,
        required_key_purpose: KeyPurpose,
        errors: &mut CertErrors,
        shortcircuit_chain_validation: &mut bool,
    ) {
        *shortcircuit_chain_validation = false;
        let trust = &trust_anchor.trust;
        match trust.r#type {
            CertificateTrustType::Unspecified | CertificateTrustType::TrustedLeaf => {
                errors.add_error(K_CERT_IS_NOT_TRUST_ANCHOR);
                *shortcircuit_chain_validation = true;
            }
            CertificateTrustType::Distrusted => {
                errors.add_error(K_DISTRUSTED_BY_TRUST_STORE);
                *shortcircuit_chain_validation = true;
            }
            CertificateTrustType::TrustedAnchor | CertificateTrustType::TrustedAnchorOrLeaf => {}
        }
        if *shortcircuit_chain_validation {
            return;
        }

        if trust.enforce_anchor_expiry {
            verify_time_validity(cert, time, errors);
        }
        if trust.enforce_anchor_constraints {
            if trust.require_anchor_basic_constraints && !cert.has_basic_constraints {
                match cert.tbs.version {
                    CertificateVersion::V1 | CertificateVersion::V2 => {}
                    CertificateVersion::V3 => errors.add_error(K_MISSING_BASIC_CONSTRAINTS),
                }
            }
            self.apply_trust_anchor_constraints(cert, required_key_purpose, errors);
        }

        if let Some(mtc_anchor) = &trust_anchor.mtc {
            self.working_mtc_anchor = Some(mtc_anchor.clone());
        } else {
            self.working_public_key = self.parse_and_check_public_key(&cert.tbs.spki_tlv, errors);
        }
        self.working_normalized_issuer_name = cert.normalized_subject.clone();
    }

    fn process_single_cert_chain(
        &mut self,
        cert: &ParsedCertificate,
        trust: &CertificateTrust,
        time: &der::GeneralizedTime,
        purpose: KeyPurpose,
        errors: &mut CertErrors,
    ) {
        match trust.r#type {
            CertificateTrustType::Unspecified | CertificateTrustType::TrustedAnchor => {
                errors.add_error(K_CERT_IS_NOT_TRUST_ANCHOR);
                return;
            }
            CertificateTrustType::Distrusted => {
                errors.add_error(K_DISTRUSTED_BY_TRUST_STORE);
                return;
            }
            CertificateTrustType::TrustedLeaf | CertificateTrustType::TrustedAnchorOrLeaf => {}
        }
        self.parse_and_check_public_key(&cert.tbs.spki_tlv, errors);
        if trust.require_leaf_self_signed
            && !verify_certificate_is_self_signed(cert, self.delegate.get_verify_cache(), Some(errors))
        {
            if !errors.contains_any_error_with_severity(Severity::SeverityHigh) {
                errors.add_error(K_INTERNAL_ERROR);
            }
            return;
        }
        verify_time_validity(cert, time, errors);
        verify_extended_key_usage(cert, purpose, errors, true, false);
        verify_no_unconsumed_critical_extensions(cert, errors, false, purpose);
    }

    fn parse_and_check_public_key(&self, spki: &Input, errors: &mut CertErrors) -> Option<evp::PKey> {
        let Some(key) = parse_public_key(spki) else {
            errors.add_error(K_FAILED_PARSING_SPKI);
            return None;
        };
        if !self.delegate.is_public_key_acceptable(&key, errors) {
            errors.add_error(K_UNACCEPTABLE_PUBLIC_KEY);
        }
        Some(key)
    }

    #[allow(clippy::too_many_arguments)]
    fn run(
        &mut self,
        certs: &'a ParsedCertificateList,
        last_cert_trust: &TrustAnchor,
        time: &der::GeneralizedTime,
        required_key_purpose: KeyPurpose,
        initial_explicit_policy: bool,
        user_initial_policy_set: &PolicySet,
        initial_policy_mapping_inhibit: bool,
        initial_any_policy_inhibit: bool,
        user_constrained_policy_set: Option<&mut PolicySet>,
        errors: &mut CertPathErrors,
    ) {
        if certs.is_empty() {
            errors.get_other_errors().add_error(K_CHAIN_IS_EMPTY);
            return;
        }
        if certs.len() == 1 {
            self.process_single_cert_chain(&certs[0], &last_cert_trust.trust, time, required_key_purpose, errors.get_errors_for_cert(0));
            return;
        }
        let n = certs.len() - 1;
        self.init_policy_graph();
        self.explicit_policy = if initial_explicit_policy { 0 } else { n + 1 };
        self.inhibit_any_policy = if initial_any_policy_inhibit { 0 } else { n + 1 };
        self.policy_mapping = if initial_policy_mapping_inhibit { 0 } else { n + 1 };
        self.max_path_length = n;

        for i in 0..certs.len() {
            let index_into_certs = certs.len() - i - 1;
            let is_target_cert = index_into_certs == 0;
            let is_target_cert_issuer = index_into_certs == 1;
            let is_root_cert = i == 0;
            let cert = &certs[index_into_certs];
            let cert_errors = errors.get_errors_for_cert(index_into_certs);

            let mut shortcircuit_chain_validation = false;
            if is_root_cert {
                self.process_root_certificate(
                    cert,
                    last_cert_trust,
                    time,
                    required_key_purpose,
                    cert_errors,
                    &mut shortcircuit_chain_validation,
                );
                if shortcircuit_chain_validation {
                    assert!(
                        cert_errors.contains_any_error_with_severity(Severity::SeverityHigh),
                        "root verification stopped without a certificate error"
                    );
                    return;
                }
                continue;
            }

            self.basic_certificate_processing(
                cert,
                is_target_cert,
                is_target_cert_issuer,
                time,
                required_key_purpose,
                cert_errors,
                &mut shortcircuit_chain_validation,
            );
            if shortcircuit_chain_validation {
                assert!(
                    errors.contains_any_error_with_severity(Severity::SeverityHigh),
                    "chain verification stopped without a certificate error"
                );
                return;
            }

            if !is_target_cert {
                self.prepare_for_next_certificate(cert, required_key_purpose, cert_errors);
            } else {
                let allow_precertificate = self.delegate.accept_pre_certificates();
                self.wrap_up(cert, required_key_purpose, user_initial_policy_set, allow_precertificate, cert_errors);
            }
        }

        if let Some(user_constrained_policy_set) = user_constrained_policy_set {
            *user_constrained_policy_set = std::mem::take(&mut self.user_constrained_policy_set);
        }
    }
}

fn verify_target_cert_is_not_ca(cert: &ParsedCertificate, purpose: KeyPurpose, errors: &mut CertErrors) {
    if cert.has_basic_constraints && cert.basic_constraints.is_ca {
        match purpose {
            KeyPurpose::AnyEKU => {}
            KeyPurpose::ServerAuth | KeyPurpose::ClientAuth => errors.add_warning(K_TARGET_CERT_SHOULD_NOT_BE_CA),
            KeyPurpose::ServerAuthStrict
            | KeyPurpose::ClientAuthStrict
            | KeyPurpose::ClientAuthStrictLeaf
            | KeyPurpose::ServerAuthStrictLeaf
            | KeyPurpose::RcsMlsClientAuth
            | KeyPurpose::C2PATimestamping
            | KeyPurpose::C2PAManifest => errors.add_error(K_TARGET_CERT_SHOULD_NOT_BE_CA),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn verify_certificate_chain(
    certs: &ParsedCertificateList,
    last_cert_trust: &TrustAnchor,
    delegate: &dyn VerifyCertificateChainDelegate,
    time: &der::GeneralizedTime,
    required_key_purpose: KeyPurpose,
    initial_explicit_policy: bool,
    user_initial_policy_set: &PolicySet,
    initial_policy_mapping_inhibit: bool,
    initial_any_policy_inhibit: bool,
    user_constrained_policy_set: Option<&mut PolicySet>,
    errors: &mut CertPathErrors,
) {
    PathVerifier::new(delegate).run(
        certs,
        last_cert_trust,
        time,
        required_key_purpose,
        initial_explicit_policy,
        user_initial_policy_set,
        initial_policy_mapping_inhibit,
        initial_any_policy_inhibit,
        user_constrained_policy_set,
        errors,
    );
}
