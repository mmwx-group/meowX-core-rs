// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/name_constraints.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{self, Input};

const SUPPORTED_NAME_TYPES: GeneralNameTypes =
    GENERAL_NAME_RFC822_NAME | GENERAL_NAME_DNS_NAME | GENERAL_NAME_DIRECTORY_NAME | GENERAL_NAME_IP_ADDRESS;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WildcardMatchType {
    WildcardPartialMatch,
    WildcardFullMatch,
}

fn dns_name_matches(name: &str, dns_constraint: &str, wildcard_matching: WildcardMatchType) -> bool {
    let (mut name, mut dns_constraint) = (name.as_bytes(), dns_constraint.as_bytes());
    if dns_constraint.is_empty() {
        return true;
    }
    if let Some(stripped) = name.strip_suffix(b".") {
        name = stripped;
    }
    if let Some(stripped) = dns_constraint.strip_suffix(b".") {
        dns_constraint = stripped;
    }

    if wildcard_matching == WildcardMatchType::WildcardPartialMatch && name.len() > 2 && name[0] == b'*' && name[1] == b'.' {
        if let Some(dns_constraint_dot_pos) = dns_constraint.iter().position(|&c| c == b'.') {
            let dns_constraint_domain = &dns_constraint[dns_constraint_dot_pos + 1..];
            let wildcard_domain = &name[2..];
            if is_equal_no_case(wildcard_domain, dns_constraint_domain) {
                return true;
            }
        }
    }

    if !ends_with_no_case(name, dns_constraint) {
        return false;
    }
    if name.len() == dns_constraint.len() {
        return true;
    }
    if let Some(stripped) = dns_constraint.strip_prefix(b".") {
        dns_constraint = stripped;
    }
    name.len() > dns_constraint.len() && name[name.len() - dns_constraint.len() - 1] == b'.'
}

fn parse_general_subtrees(value: &Input, subtrees: &mut GeneralNames, errors: &mut CertErrors) -> bool {
    let mut subtrees_parser = der::Parser::new(value);
    if !subtrees_parser.has_more() {
        return false;
    }
    while subtrees_parser.has_more() {
        let mut subtree_parser = der::Parser::default();
        if !subtrees_parser.read_sequence(&mut subtree_parser) {
            return false;
        }
        let mut base_tlv = Input::default();
        if !subtree_parser.read_raw_tlv(&mut base_tlv) {
            return false;
        }
        if !parse_general_name(&base_tlv, ParseGeneralNameIPAddressType::IPAddressAndNetmask, subtrees, errors) {
            errors.add_error(K_FAILED_PARSING_GENERAL_NAME);
            return false;
        }
        // The PKIX profile requires minimum to be zero (omitted) and maximum absent.
        if subtree_parser.has_more() {
            return false;
        }
    }
    true
}

fn is_alpha_digit(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

fn is_allowed_rfc822_local_part(local: &[u8]) -> bool {
    if local.is_empty() {
        return false;
    }
    for &c in local {
        if !is_alpha_digit(c) && !b"!#$%&'*+-/=?^_`{|}~.".contains(&c) {
            return false;
        }
    }
    true
}

fn is_allowed_rfc822_domain(domain: &[u8]) -> bool {
    if domain.is_empty() {
        return false;
    }
    for &c in domain {
        if !is_alpha_digit(c) && c != b'-' && c != b'.' {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rfc822NameMatchType {
    Permitted,
    Excluded,
}

fn rfc822_name_matches(
    local_part: &[u8],
    domain: &[u8],
    rfc822_constraint: &[u8],
    match_type: Rfc822NameMatchType,
    case_insensitive_local_part: bool,
) -> bool {
    let error_value = match_type != Rfc822NameMatchType::Permitted;
    let constraint_components = split_string(rfc822_constraint, b'@');
    let mut constraint_local_part: &[u8] = b"";
    let constraint_domain;
    if constraint_components.len() == 1 {
        constraint_domain = constraint_components[0];
    } else if constraint_components.len() == 2 {
        constraint_local_part = constraint_components[0];
        if !is_allowed_rfc822_local_part(constraint_local_part) {
            return error_value;
        }
        constraint_domain = constraint_components[1];
    } else {
        return error_value;
    }
    if !is_allowed_rfc822_domain(constraint_domain) {
        return error_value;
    }
    if !constraint_local_part.is_empty() {
        if case_insensitive_local_part {
            return is_equal_no_case(local_part, constraint_local_part) && is_equal_no_case(domain, constraint_domain);
        }
        return local_part == constraint_local_part && is_equal_no_case(domain, constraint_domain);
    }
    if constraint_domain.starts_with(b".") {
        return ends_with_no_case(domain, constraint_domain);
    }
    is_equal_no_case(domain, constraint_domain)
}

#[derive(Clone, Debug, Default)]
pub struct NameConstraints {
    pub permitted_subtrees: GeneralNames,
    pub excluded_subtrees: GeneralNames,
    pub constrained_name_types: GeneralNameTypes,
}

pub fn create_name_constraints(value: &Input, critical: bool, errors: &mut CertErrors) -> Option<Box<NameConstraints>> {
    let mut nc = Box::new(NameConstraints::default());
    if !nc.parse(value, critical, errors) {
        return None;
    }
    Some(nc)
}

pub fn create_name_constraints_from_permitted_subtrees(permitted: GeneralNames) -> Box<NameConstraints> {
    Box::new(NameConstraints {
        constrained_name_types: permitted.present_name_types,
        permitted_subtrees: permitted,
        excluded_subtrees: GeneralNames::default(),
    })
}

impl NameConstraints {
    fn parse(&mut self, extension_value: &Input, is_critical: bool, errors: &mut CertErrors) -> bool {
        let mut extension_parser = der::Parser::new(extension_value);
        let mut sequence_parser = der::Parser::default();
        if !extension_parser.read_sequence(&mut sequence_parser) {
            return false;
        }
        if extension_parser.has_more() {
            return false;
        }
        let mut mask = SUPPORTED_NAME_TYPES;
        if is_critical {
            mask = GENERAL_NAME_ALL_TYPES;
        }

        let mut permitted_subtrees_value = None;
        if !sequence_parser.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 0, &mut permitted_subtrees_value) {
            return false;
        }
        if let Some(value) = &permitted_subtrees_value {
            if !parse_general_subtrees(value, &mut self.permitted_subtrees, errors) {
                return false;
            }
        }
        self.constrained_name_types |= self.permitted_subtrees.present_name_types & mask;

        let mut excluded_subtrees_value = None;
        if !sequence_parser.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 1, &mut excluded_subtrees_value) {
            return false;
        }
        if let Some(value) = &excluded_subtrees_value {
            if !parse_general_subtrees(value, &mut self.excluded_subtrees, errors) {
                return false;
            }
        }
        self.constrained_name_types |= self.excluded_subtrees.present_name_types & mask;
        if permitted_subtrees_value.is_none() && excluded_subtrees_value.is_none() {
            return false;
        }
        if sequence_parser.has_more() {
            return false;
        }
        true
    }

    pub fn is_permitted_cert(&self, subject_rdn_sequence: &Input, subject_alt_names: Option<&GeneralNames>, errors: &mut CertErrors) {
        const MAX_CHECKS: usize = 1 << 20;
        let name_count;
        let constraint_count;
        let (excluded_subtrees, permitted_subtrees) = (&self.excluded_subtrees, &self.permitted_subtrees);
        if let Some(subject_alt_names) = subject_alt_names {
            name_count = subject_alt_names.rfc822_names.len()
                + subject_alt_names.dns_names.len()
                + subject_alt_names.directory_names.len()
                + subject_alt_names.ip_addresses.len();
            constraint_count = excluded_subtrees.rfc822_names.len()
                + permitted_subtrees.rfc822_names.len()
                + excluded_subtrees.dns_names.len()
                + permitted_subtrees.dns_names.len()
                + excluded_subtrees.directory_names.len()
                + permitted_subtrees.directory_names.len()
                + excluded_subtrees.ip_address_ranges.len()
                + permitted_subtrees.ip_address_ranges.len();
        } else {
            constraint_count = excluded_subtrees.directory_names.len() + permitted_subtrees.directory_names.len();
            name_count = subject_rdn_sequence.len();
        }
        // The upstream overflow check of the product is checked_mul here.
        if constraint_count.checked_mul(name_count).is_none_or(|check_count| check_count > MAX_CHECKS) {
            errors.add_error(K_TOO_MANY_NAME_CONSTRAINT_CHECKS);
            return;
        }

        let mut subject_email_addresses_to_check = Vec::new();
        if subject_alt_names.is_none()
            && self.constrained_name_types & GENERAL_NAME_RFC822_NAME != 0
            && !find_email_addresses_in_name(subject_rdn_sequence, &mut subject_email_addresses_to_check)
        {
            errors.add_error(K_NOT_PERMITTED_BY_NAME_CONSTRAINTS);
            return;
        }
        if let Some(subject_alt_names) = subject_alt_names {
            if self.constrained_name_types & subject_alt_names.present_name_types & !SUPPORTED_NAME_TYPES != 0 {
                errors.add_error(K_NOT_PERMITTED_BY_NAME_CONSTRAINTS);
                return;
            }
            if self.constrained_name_types & GENERAL_NAME_RFC822_NAME != 0 {
                for s in &subject_alt_names.rfc822_names {
                    if !self.is_permitted_rfc822_name(s.as_bytes(), false) {
                        errors.add_error(K_NOT_PERMITTED_BY_NAME_CONSTRAINTS);
                        return;
                    }
                }
            }
            for s in &subject_alt_names.dns_names {
                if !self.is_permitted_dns_name(s) {
                    errors.add_error(K_NOT_PERMITTED_BY_NAME_CONSTRAINTS);
                    return;
                }
            }
            for s in &subject_alt_names.directory_names {
                if !self.is_permitted_directory_name(s) {
                    errors.add_error(K_NOT_PERMITTED_BY_NAME_CONSTRAINTS);
                    return;
                }
            }
            for ip in &subject_alt_names.ip_addresses {
                if !self.is_permitted_ip(ip) {
                    errors.add_error(K_NOT_PERMITTED_BY_NAME_CONSTRAINTS);
                    return;
                }
            }
        }
        for s in &subject_email_addresses_to_check {
            if !self.is_permitted_rfc822_name(s, true) {
                errors.add_error(K_NOT_PERMITTED_BY_NAME_CONSTRAINTS);
                return;
            }
        }
        if subject_alt_names.is_some() && subject_rdn_sequence.empty() {
            return;
        }
        if !self.is_permitted_directory_name(subject_rdn_sequence) {
            errors.add_error(K_NOT_PERMITTED_BY_NAME_CONSTRAINTS);
        }
    }

    pub fn is_permitted_rfc822_name(&self, name: &[u8], case_insensitive_exclude_local_part: bool) -> bool {
        let parts = split_string(name, b'@');
        if parts.len() != 2 {
            return false;
        }
        if !is_allowed_rfc822_local_part(parts[0]) || !is_allowed_rfc822_domain(parts[1]) {
            return false;
        }
        for ex in &self.excluded_subtrees.rfc822_names {
            if rfc822_name_matches(parts[0], parts[1], ex.as_bytes(), Rfc822NameMatchType::Excluded, case_insensitive_exclude_local_part) {
                return false;
            }
        }
        if self.permitted_subtrees.present_name_types & GENERAL_NAME_RFC822_NAME == 0 {
            return true;
        }
        for pm in &self.permitted_subtrees.rfc822_names {
            if rfc822_name_matches(parts[0], parts[1], pm.as_bytes(), Rfc822NameMatchType::Permitted, false) {
                return true;
            }
        }
        false
    }

    pub fn is_permitted_dns_name(&self, name: &str) -> bool {
        for ex in &self.excluded_subtrees.dns_names {
            if dns_name_matches(name, ex, WildcardMatchType::WildcardPartialMatch) {
                return false;
            }
        }
        if self.permitted_subtrees.present_name_types & GENERAL_NAME_DNS_NAME == 0 {
            return true;
        }
        for pm in &self.permitted_subtrees.dns_names {
            if dns_name_matches(name, pm, WildcardMatchType::WildcardFullMatch) {
                return true;
            }
        }
        false
    }

    pub fn is_permitted_directory_name(&self, name: &Input) -> bool {
        for ex in &self.excluded_subtrees.directory_names {
            if verify_name_in_subtree(name, ex) {
                return false;
            }
        }
        if self.permitted_subtrees.present_name_types & GENERAL_NAME_DIRECTORY_NAME == 0 {
            return true;
        }
        for pm in &self.permitted_subtrees.directory_names {
            if verify_name_in_subtree(name, pm) {
                return true;
            }
        }
        false
    }

    pub fn is_permitted_ip(&self, ip: &Input) -> bool {
        for ex in &self.excluded_subtrees.ip_address_ranges {
            if ip_address_matches_with_netmask(ip, &ex.address, &ex.mask) {
                return false;
            }
        }
        if self.permitted_subtrees.present_name_types & GENERAL_NAME_IP_ADDRESS == 0 {
            return true;
        }
        for pm in &self.permitted_subtrees.ip_address_ranges {
            if ip_address_matches_with_netmask(ip, &pm.address, &pm.mask) {
                return true;
            }
        }
        false
    }
}
