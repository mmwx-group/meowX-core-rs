// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/parsed_certificate.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{self, Input};

/// ParsedCertificate owns the DER backing all of its input views. Treat the
/// object and those views as immutable. Parsing does not establish trust.
#[derive(Debug, Default)]
pub struct ParsedCertificate {
    pub cert: Input,
    pub tbs_certificate_tlv: Input,
    pub signature_algorithm_tlv: Input,
    pub signature_value: der::BitString,
    pub tbs: ParsedTbsCertificate,
    pub signature_algorithm: Option<SignatureAlgorithm>,
    pub normalized_subject: Input,
    pub normalized_issuer: Input,
    pub has_basic_constraints: bool,
    pub basic_constraints: ParsedBasicConstraints,
    pub has_key_usage: bool,
    pub key_usage: der::BitString,
    pub has_extended_key_usage: bool,
    pub extended_key_usage: Vec<Input>,
    pub subject_alt_names_extension: ParsedExtension,
    pub subject_alt_names: Option<Box<GeneralNames>>,
    pub name_constraints: Option<Box<NameConstraints>>,
    pub has_authority_info_access: bool,
    pub authority_info_access_extension: ParsedExtension,
    pub ca_issuers_uris: Vec<String>,
    pub ocsp_uris: Vec<String>,
    pub has_policy_oids: bool,
    pub policy_oids: Vec<Input>,
    pub has_policy_constraints: bool,
    pub policy_constraints: ParsedPolicyConstraints,
    pub has_policy_mappings: bool,
    pub policy_mappings: Vec<ParsedPolicyMapping>,
    pub inhibit_any_policy: Option<u8>,
    pub authority_key_identifier: Option<ParsedAuthorityKeyIdentifier>,
    pub subject_key_identifier: Option<Input>,
    pub extensions: Extensions,
}

pub type ParsedCertificateList = Vec<Arc<ParsedCertificate>>;

fn get_sequence_value(tlv: &Input, value: &mut Input) -> bool {
    let mut p = der::Parser::new(tlv);
    p.read_tag(bs::Tag::SEQUENCE, value) && !p.has_more()
}

impl ParsedCertificate {
    pub fn get_extension(&self, oid: &Input, out: &mut ParsedExtension) -> bool {
        if self.tbs.extensions_tlv.is_none() {
            return false;
        }
        let ext = self.extensions.get(oid);
        *out = ext.cloned().unwrap_or_default();
        ext.is_some()
    }
}

/// Copies raw DER.
pub fn create_parsed_certificate_from_der(
    data: &[u8],
    options: ParseCertificateOptions,
    errors: Option<&mut CertErrors>,
) -> Option<Arc<ParsedCertificate>> {
    create_parsed_certificate_from_buffer(&Input::copy_from_slice(data), options, errors)
}

/// Retains a reference to a single immutable DER buffer, as
/// ParsedCertificate::Create does with its CRYPTO_BUFFER.
pub fn create_parsed_certificate_from_buffer(
    data: &Input,
    options: ParseCertificateOptions,
    errors: Option<&mut CertErrors>,
) -> Option<Arc<ParsedCertificate>> {
    let mut unused_errors = CertErrors::new();
    let errors = errors.unwrap_or(&mut unused_errors);
    let mut result = ParsedCertificate { cert: data.clone(), ..ParsedCertificate::default() };
    if !parse_certificate(
        &result.cert,
        &mut result.tbs_certificate_tlv,
        &mut result.signature_algorithm_tlv,
        &mut result.signature_value,
        Some(errors),
    ) {
        errors.add_error(K_FAILED_PARSING_CERTIFICATE);
        return None;
    }
    if !parse_tbs_certificate(&result.tbs_certificate_tlv, options, &mut result.tbs, Some(errors)) {
        errors.add_error(K_FAILED_PARSING_TBS_CERTIFICATE);
        return None;
    }
    result.signature_algorithm = parse_signature_algorithm(&result.signature_algorithm_tlv);
    let (mut subject, mut issuer) = (Input::default(), Input::default());
    let mut normalized = Vec::new();
    if !get_sequence_value(&result.tbs.subject_tlv, &mut subject) {
        errors.add_error(K_FAILED_READING_ISSUER_OR_SUBJECT);
        return None;
    }
    if !normalize_name(&subject, &mut normalized, errors) {
        errors.add_error(K_FAILED_NORMALIZING_SUBJECT);
        return None;
    }
    result.normalized_subject = Input::from(std::mem::take(&mut normalized));
    if !get_sequence_value(&result.tbs.issuer_tlv, &mut issuer) {
        errors.add_error(K_FAILED_READING_ISSUER_OR_SUBJECT);
        return None;
    }
    if !normalize_name(&issuer, &mut normalized, errors) {
        errors.add_error(K_FAILED_NORMALIZING_ISSUER);
        return None;
    }
    result.normalized_issuer = Input::from(normalized);
    if let Some(extensions_tlv) = &result.tbs.extensions_tlv {
        if !parse_extensions(extensions_tlv, &mut result.extensions) {
            errors.add_error(K_FAILED_PARSING_EXTENSIONS);
            return None;
        }
        let mut ext = ParsedExtension::default();
        if result.get_extension(&K_BASIC_CONSTRAINTS_OID, &mut ext) {
            result.has_basic_constraints = true;
            if !parse_basic_constraints(&ext.value, &mut result.basic_constraints) {
                errors.add_error(K_FAILED_PARSING_BASIC_CONSTRAINTS);
                return None;
            }
        }
        if result.get_extension(&K_KEY_USAGE_OID, &mut ext) {
            result.has_key_usage = true;
            if !parse_key_usage(&ext.value, &mut result.key_usage) {
                errors.add_error(K_FAILED_PARSING_KEY_USAGE);
                return None;
            }
        }
        if result.get_extension(&K_EXT_KEY_USAGE_OID, &mut ext) {
            result.has_extended_key_usage = true;
            if !parse_eku_extension(&ext.value, &mut result.extended_key_usage) {
                errors.add_error(K_FAILED_PARSING_EKU);
                return None;
            }
        }
        if result.get_extension(&K_SUBJECT_ALT_NAME_OID, &mut ext) {
            result.subject_alt_names_extension = ext.clone();
            result.subject_alt_names = create_general_names(&ext.value, errors);
            if result.subject_alt_names.is_none() {
                errors.add_error(K_FAILED_PARSING_SUBJECT_ALT_NAME);
                return None;
            }
            if subject.empty() && !ext.critical {
                errors.add_error(K_SUBJECT_ALT_NAME_NOT_CRITICAL);
                return None;
            }
        }
        if result.get_extension(&K_NAME_CONSTRAINTS_OID, &mut ext) {
            result.name_constraints = create_name_constraints(&ext.value, ext.critical, errors);
            if result.name_constraints.is_none() {
                errors.add_error(K_FAILED_PARSING_NAME_CONSTRAINTS);
                return None;
            }
        }
        if result.get_extension(&K_AUTHORITY_INFO_ACCESS_OID, &mut ext) {
            result.authority_info_access_extension = ext.clone();
            result.has_authority_info_access = true;
            if !parse_authority_info_access_uris(&ext.value, &mut result.ca_issuers_uris, &mut result.ocsp_uris) {
                errors.add_error(K_FAILED_PARSING_AIA);
                return None;
            }
        }
        if result.get_extension(&K_CERTIFICATE_POLICIES_OID, &mut ext) {
            result.has_policy_oids = true;
            if !parse_certificate_policies_extension_oids(&ext.value, false, &mut result.policy_oids, errors) {
                errors.add_error(K_FAILED_PARSING_POLICIES);
                return None;
            }
        }
        if result.get_extension(&K_POLICY_CONSTRAINTS_OID, &mut ext) {
            result.has_policy_constraints = true;
            if !parse_policy_constraints(&ext.value, &mut result.policy_constraints) {
                errors.add_error(K_FAILED_PARSING_POLICY_CONSTRAINTS);
                return None;
            }
        }
        if result.get_extension(&K_POLICY_MAPPINGS_OID, &mut ext) {
            result.has_policy_mappings = true;
            if !parse_policy_mappings(&ext.value, &mut result.policy_mappings) {
                errors.add_error(K_FAILED_PARSING_POLICY_MAPPINGS);
                return None;
            }
        }
        if result.get_extension(&K_INHIBIT_ANY_POLICY_OID, &mut ext) {
            result.inhibit_any_policy = parse_inhibit_any_policy(&ext.value);
            if result.inhibit_any_policy.is_none() {
                errors.add_error(K_FAILED_PARSING_INHIBIT_ANY_POLICY);
                return None;
            }
        }
        if result.get_extension(&K_SUBJECT_KEY_IDENTIFIER_OID, &mut ext) {
            let subject_key_identifier = result.subject_key_identifier.insert(Input::default());
            if !parse_subject_key_identifier(&ext.value, subject_key_identifier) {
                errors.add_error(K_FAILED_PARSING_SUBJECT_KEY_IDENTIFIER);
                return None;
            }
        }
        if result.get_extension(&K_AUTHORITY_KEY_IDENTIFIER_OID, &mut ext) {
            let authority_key_identifier = result.authority_key_identifier.insert(ParsedAuthorityKeyIdentifier::default());
            if !parse_authority_key_identifier(&ext.value, authority_key_identifier) {
                errors.add_error(K_FAILED_PARSING_AUTHORITY_KEY_IDENTIFIER);
                return None;
            }
        }
    }
    Some(Arc::new(result))
}

pub fn create_and_add_to_vector(
    data: &[u8],
    options: ParseCertificateOptions,
    chain: &mut ParsedCertificateList,
    errors: Option<&mut CertErrors>,
) -> bool {
    let Some(cert) = create_parsed_certificate_from_der(data, options, errors) else {
        return false;
    };
    chain.push(cert);
    true
}
