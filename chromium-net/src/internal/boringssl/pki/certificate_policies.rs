// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/certificate_policies.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{self, Input};

#[derive(Clone, Debug, Default)]
pub struct PolicyQualifierInfo {
    pub qualifier_oid: Input,
    pub qualifier_tlv: Input,
}

#[derive(Clone, Debug, Default)]
pub struct PolicyInformation {
    pub policy_oid: Input,
    pub policy_qualifiers: Vec<PolicyQualifierInfo>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ParsedPolicyConstraints {
    pub require_explicit_policy: Option<u8>,
    pub inhibit_policy_mapping: Option<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedPolicyMapping {
    pub issuer_domain_policy: Input,
    pub subject_domain_policy: Input,
}

fn parse_policy_qualifiers(
    restrict_to_known_qualifiers: bool,
    policy_qualifiers_sequence_parser: &mut der::Parser,
    mut policy_qualifiers: Option<&mut Vec<PolicyQualifierInfo>>,
    errors: &mut CertErrors,
) -> bool {
    if !policy_qualifiers_sequence_parser.has_more() {
        errors.add_error(K_POLICY_QUALIFIERS_EMPTY_SEQUENCE);
        return false;
    }
    while policy_qualifiers_sequence_parser.has_more() {
        let mut policy_information_parser = der::Parser::default();
        if !policy_qualifiers_sequence_parser.read_sequence(&mut policy_information_parser) {
            return false;
        }
        let mut qualifier_oid = Input::default();
        if !policy_information_parser.read_tag(bs::Tag::OBJECT, &mut qualifier_oid) {
            return false;
        }
        if restrict_to_known_qualifiers && qualifier_oid != K_CPS_POINTER_ID && qualifier_oid != K_USER_NOTICE_ID {
            errors.add_error_with_params(K_UNKNOWN_POLICY_QUALIFIER_OID, create_cert_error_params1_der("oid", &qualifier_oid));
            return false;
        }

        let mut qualifier_tlv = Input::default();
        if !policy_information_parser.read_raw_tlv(&mut qualifier_tlv) {
            errors.add_error(K_MISSING_QUALIFIER);
            return false;
        }
        if policy_information_parser.has_more() {
            errors.add_error(K_POLICY_QUALIFIER_INFO_TRAILING_DATA);
            return false;
        }
        if let Some(policy_qualifiers) = policy_qualifiers.as_deref_mut() {
            policy_qualifiers.push(PolicyQualifierInfo { qualifier_oid, qualifier_tlv });
        }
    }
    true
}

fn parse_certificate_policies_extension_impl(
    extension_value: &Input,
    fail_parsing_unknown_qualifier_oids: bool,
    policy_oids: &mut Vec<Input>,
    mut policy_informations: Option<&mut Vec<PolicyInformation>>,
    errors: &mut CertErrors,
) -> bool {
    let mut extension_parser = der::Parser::new(extension_value);
    let mut policies_sequence_parser = der::Parser::default();
    if !extension_parser.read_sequence(&mut policies_sequence_parser) {
        return false;
    }
    if extension_parser.has_more() {
        return false;
    }
    if !policies_sequence_parser.has_more() {
        errors.add_error(K_POLICIES_EMPTY_SEQUENCE);
        return false;
    }
    policy_oids.clear();
    if let Some(policy_informations) = policy_informations.as_deref_mut() {
        policy_informations.clear();
    }

    while policies_sequence_parser.has_more() {
        let mut policy_information_parser = der::Parser::default();
        if !policies_sequence_parser.read_sequence(&mut policy_information_parser) {
            return false;
        }

        let mut policy_oid = Input::default();
        if !policy_information_parser.read_tag(bs::Tag::OBJECT, &mut policy_oid) {
            return false;
        }
        policy_oids.push(policy_oid.clone());
        let mut policy_qualifiers = None;
        if let Some(policy_informations) = policy_informations.as_deref_mut() {
            policy_informations.push(PolicyInformation { policy_oid: policy_oid.clone(), policy_qualifiers: Vec::new() });
            policy_qualifiers = policy_informations.last_mut().map(|p| &mut p.policy_qualifiers);
        }
        if !policy_information_parser.has_more() {
            continue;
        }
        let mut policy_qualifiers_sequence_parser = der::Parser::default();
        if !policy_information_parser.read_sequence(&mut policy_qualifiers_sequence_parser) {
            return false;
        }
        if policy_information_parser.has_more() {
            errors.add_error(K_POLICY_INFORMATION_TRAILING_DATA);
            return false;
        }
        if !parse_policy_qualifiers(
            fail_parsing_unknown_qualifier_oids || policy_oid == K_ANY_POLICY_OID,
            &mut policy_qualifiers_sequence_parser,
            policy_qualifiers,
            errors,
        ) {
            errors.add_error(K_FAILED_PARSING_POLICY_QUALIFIERS);
            return false;
        }
    }

    // Sort only the OID list. PolicyInformation retains certificate order.
    policy_oids.sort();
    for pair in policy_oids.windows(2) {
        if pair[0] == pair[1] {
            errors.add_error_with_params(K_POLICIES_DUPLICATE_OID, create_cert_error_params1_der("oid", &pair[0]));
            return false;
        }
    }
    true
}

pub fn parse_certificate_policies_extension(extension_value: &Input, policies: &mut Vec<PolicyInformation>, errors: &mut CertErrors) -> bool {
    let mut unused_policy_oids = Vec::new();
    parse_certificate_policies_extension_impl(extension_value, false, &mut unused_policy_oids, Some(policies), errors)
}

pub fn parse_certificate_policies_extension_oids(
    extension_value: &Input,
    fail_parsing_unknown_qualifier_oids: bool,
    policy_oids: &mut Vec<Input>,
    errors: &mut CertErrors,
) -> bool {
    parse_certificate_policies_extension_impl(extension_value, fail_parsing_unknown_qualifier_oids, policy_oids, None, errors)
}

pub fn parse_policy_constraints(policy_constraints_tlv: &Input, out: &mut ParsedPolicyConstraints) -> bool {
    let mut parser = der::Parser::new(policy_constraints_tlv);
    let mut sequence_parser = der::Parser::default();
    if !parser.read_sequence(&mut sequence_parser) {
        return false;
    }
    if !sequence_parser.has_more() {
        return false;
    }

    let mut require_value = None;
    if !sequence_parser.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | 0, &mut require_value) {
        return false;
    }
    if let Some(require_value) = &require_value {
        let mut require_explicit_policy = 0;
        if !der::parse_uint8(require_value, &mut require_explicit_policy) {
            return false;
        }
        out.require_explicit_policy = Some(require_explicit_policy);
    }

    let mut inhibit_value = None;
    if !sequence_parser.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | 1, &mut inhibit_value) {
        return false;
    }
    if let Some(inhibit_value) = &inhibit_value {
        let mut inhibit_policy_mapping = 0;
        if !der::parse_uint8(inhibit_value, &mut inhibit_policy_mapping) {
            return false;
        }
        out.inhibit_policy_mapping = Some(inhibit_policy_mapping);
    }
    !sequence_parser.has_more() && !parser.has_more()
}

pub fn parse_inhibit_any_policy(inhibit_any_policy_tlv: &Input) -> Option<u8> {
    let mut parser = der::Parser::new(inhibit_any_policy_tlv);
    let mut num_certs = 0;
    if !parser.read_uint8(&mut num_certs) {
        return None;
    }
    if parser.has_more() {
        return None;
    }
    Some(num_certs)
}

pub fn parse_policy_mappings(policy_mappings_tlv: &Input, mappings: &mut Vec<ParsedPolicyMapping>) -> bool {
    mappings.clear();
    let mut parser = der::Parser::new(policy_mappings_tlv);
    let mut sequence_parser = der::Parser::default();
    if !parser.read_sequence(&mut sequence_parser) {
        return false;
    }
    if !sequence_parser.has_more() {
        return false;
    }
    while sequence_parser.has_more() {
        let mut mapping_parser = der::Parser::default();
        if !sequence_parser.read_sequence(&mut mapping_parser) {
            return false;
        }
        let mut mapping = ParsedPolicyMapping::default();
        if !mapping_parser.read_tag(bs::Tag::OBJECT, &mut mapping.issuer_domain_policy) {
            return false;
        }
        if !mapping_parser.read_tag(bs::Tag::OBJECT, &mut mapping.subject_domain_policy) {
            return false;
        }
        if mapping_parser.has_more() {
            return false;
        }
        mappings.push(mapping);
    }
    !parser.has_more()
}
