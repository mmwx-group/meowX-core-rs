// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/parse_certificate.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::collections::BTreeMap;

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{self, Input};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParseCertificateOptions {
    pub allow_invalid_serial_numbers: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CertificateVersion {
    #[default]
    V1,
    V2,
    V3,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedTbsCertificate {
    pub version: CertificateVersion,
    pub serial_number: Input,
    pub signature_algorithm_tlv: Input,
    pub issuer_tlv: Input,
    pub validity_not_before: der::GeneralizedTime,
    pub validity_not_after: der::GeneralizedTime,
    pub validity_tlv: Input,
    pub subject_tlv: Input,
    pub spki_tlv: Input,
    pub bytes_after_spki: Input,
    pub issuer_unique_id: Option<der::BitString>,
    pub subject_unique_id: Option<der::BitString>,
    pub extensions_tlv: Option<Input>,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedExtension {
    pub oid: Input,
    pub value: Input,
    pub critical: bool,
}

/// Keyed by the DER value of the OID, in the order of the C++ std::map.
pub type Extensions = BTreeMap<Input, ParsedExtension>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ParsedBasicConstraints {
    pub is_ca: bool,
    pub has_path_len: bool,
    pub path_len: u8,
}

#[derive(Clone, Debug, Default)]
pub struct AuthorityInfoAccessDescription {
    pub access_method_oid: Input,
    pub access_location: Input,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedDistributionPoint {
    pub distribution_point_fullname: Option<Box<GeneralNames>>,
    pub distribution_point_name_relative_to_crl_issuer: Option<Input>,
    pub reasons: Option<Input>,
    pub crl_issuer: Option<Input>,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedAuthorityKeyIdentifier {
    pub key_identifier: Option<Input>,
    pub authority_cert_issuer: Option<Input>,
    pub authority_cert_serial_number: Option<Input>,
}

fn is_sequence_tlv(input: &Input) -> bool {
    let mut p = der::Parser::new(input);
    let mut unused = der::Parser::default();
    if !p.read_sequence(&mut unused) {
        return false;
    }
    !p.has_more()
}

fn read_sequence_tlv(p: &mut der::Parser, out: &mut Input) -> bool {
    p.read_raw_tlv(out) && is_sequence_tlv(out)
}

fn parse_version(input: &Input, version: &mut CertificateVersion) -> bool {
    let mut p = der::Parser::new(input);
    let mut v = 0u64;
    if !p.read_uint64(&mut v) {
        return false;
    }
    *version = match v {
        0 => CertificateVersion::V1,
        1 => CertificateVersion::V2,
        2 => CertificateVersion::V3,
        _ => return false,
    };
    !p.has_more()
}

fn bit_string_is_all_zeros(bits: &der::BitString) -> bool {
    bits.bytes().iter().all(|&b| b == 0)
}

fn parse_distribution_point_name(name: &Input, dp: &mut ParsedDistributionPoint) -> bool {
    let mut p = der::Parser::new(name);
    let mut full = None;
    if !p.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 0, &mut full) {
        return false;
    }
    if let Some(full) = &full {
        let mut errors = CertErrors::new();
        dp.distribution_point_fullname = create_general_names_from_value(full, &mut errors);
        if dp.distribution_point_fullname.is_none() {
            return false;
        }
        return !p.has_more();
    }
    if !p.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 1, &mut dp.distribution_point_name_relative_to_crl_issuer) {
        return false;
    }
    if dp.distribution_point_name_relative_to_crl_issuer.is_some() {
        return !p.has_more();
    }
    false
}

fn parse_and_add_distribution_point(p: &mut der::Parser, out: &mut Vec<ParsedDistributionPoint>) -> bool {
    let mut dp = ParsedDistributionPoint::default();
    let mut seq = der::Parser::default();
    if !p.read_sequence(&mut seq) {
        return false;
    }
    let mut name = None;
    if !seq.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 0, &mut name) {
        return false;
    }
    if let Some(name) = &name {
        if !parse_distribution_point_name(name, &mut dp) {
            return false;
        }
    }
    if !seq.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | 1, &mut dp.reasons) {
        return false;
    }
    if !seq.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 2, &mut dp.crl_issuer) {
        return false;
    }
    if name.is_none() && dp.crl_issuer.is_none() {
        return false;
    }
    if seq.has_more() {
        return false;
    }
    out.push(dp);
    true
}

pub fn verify_serial_number(value: &Input, warnings_only: bool, errors: &mut CertErrors) -> bool {
    let severity = if warnings_only { Severity::SeverityWarning } else { Severity::SeverityHigh };
    let mut negative = false;
    if !der::is_valid_integer(value, &mut negative) {
        errors.add(severity, K_SERIAL_NUMBER_NOT_VALID_INTEGER, None);
        return false;
    }
    if negative {
        errors.add_warning(K_SERIAL_NUMBER_IS_NEGATIVE);
    }
    if value.len() == 1 && value[0] == 0 {
        errors.add_warning(K_SERIAL_NUMBER_IS_ZERO);
    }
    if value.len() > 20 {
        errors.add_warning_with_params(K_SERIAL_NUMBER_LENGTH_OVER20, create_cert_error_params1_size_t("length", value.len() as u64));
    }
    true
}

pub fn read_utc_or_generalized_time(p: &mut der::Parser, out: &mut der::GeneralizedTime) -> bool {
    let mut value = Input::default();
    let mut tag = bs::Tag::default();
    if !p.read_tag_and_value(&mut tag, &mut value) {
        return false;
    }
    if tag == bs::Tag::UTC_TIME {
        return der::parse_utc_time(&value, out);
    }
    if tag == bs::Tag::GENERALIZED_TIME {
        return der::parse_generalized_time(&value, out);
    }
    false
}

pub fn parse_validity(tlv: &Input, before: &mut der::GeneralizedTime, after: &mut der::GeneralizedTime) -> bool {
    let mut p = der::Parser::new(tlv);
    let mut seq = der::Parser::default();
    if !p.read_sequence(&mut seq) {
        return false;
    }
    if !read_utc_or_generalized_time(&mut seq, before) {
        return false;
    }
    if !read_utc_or_generalized_time(&mut seq, after) {
        return false;
    }
    !p.has_more() && !seq.has_more()
}

pub fn parse_certificate(
    tlv: &Input,
    tbs: &mut Input,
    algorithm: &mut Input,
    signature: &mut der::BitString,
    errors: Option<&mut CertErrors>,
) -> bool {
    let mut unused_errors = CertErrors::new();
    let errors = errors.unwrap_or(&mut unused_errors);
    let mut p = der::Parser::new(tlv);
    let mut cert = der::Parser::default();
    if !p.read_sequence(&mut cert) {
        errors.add_error(K_CERTIFICATE_NOT_SEQUENCE);
        return false;
    }
    if !read_sequence_tlv(&mut cert, tbs) {
        errors.add_error(K_TBS_CERTIFICATE_NOT_SEQUENCE);
        return false;
    }
    if !read_sequence_tlv(&mut cert, algorithm) {
        errors.add_error(K_SIGNATURE_ALGORITHM_NOT_SEQUENCE);
        return false;
    }
    let Some(value) = cert.read_bit_string() else {
        errors.add_error(K_SIGNATURE_VALUE_NOT_BIT_STRING);
        return false;
    };
    *signature = value;
    if cert.has_more() {
        errors.add_error(K_UNCONSUMED_DATA_INSIDE_CERTIFICATE_SEQUENCE);
        return false;
    }
    if p.has_more() {
        errors.add_error(K_UNCONSUMED_DATA_AFTER_CERTIFICATE_SEQUENCE);
        return false;
    }
    true
}

pub fn parse_tbs_certificate(
    tlv: &Input,
    options: ParseCertificateOptions,
    out: &mut ParsedTbsCertificate,
    errors: Option<&mut CertErrors>,
) -> bool {
    let mut unused_errors = CertErrors::new();
    let errors = errors.unwrap_or(&mut unused_errors);
    let mut p = der::Parser::new(tlv);
    let mut tbs = der::Parser::default();
    if !p.read_sequence(&mut tbs) {
        errors.add_error(K_TBS_NOT_SEQUENCE);
        return false;
    }
    let mut version = None;
    if !tbs.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 0, &mut version) {
        errors.add_error(K_FAILED_READING_VERSION);
        return false;
    }
    if let Some(version) = &version {
        if !parse_version(version, &mut out.version) {
            errors.add_error(K_FAILED_PARSING_VERSION);
            return false;
        }
        if out.version == CertificateVersion::V1 {
            errors.add_error(K_VERSION_EXPLICITLY_V1);
            return false;
        }
    } else {
        out.version = CertificateVersion::V1;
    }
    if !tbs.read_tag(bs::Tag::INTEGER, &mut out.serial_number) {
        errors.add_error(K_FAILED_READING_SERIAL_NUMBER);
        return false;
    }
    if !verify_serial_number(&out.serial_number, options.allow_invalid_serial_numbers, errors) && !options.allow_invalid_serial_numbers {
        return false;
    }
    if !read_sequence_tlv(&mut tbs, &mut out.signature_algorithm_tlv) {
        errors.add_error(K_FAILED_READING_SIGNATURE_VALUE);
        return false;
    }
    if !read_sequence_tlv(&mut tbs, &mut out.issuer_tlv) {
        errors.add_error(K_FAILED_READING_ISSUER);
        return false;
    }
    if !tbs.read_raw_tlv(&mut out.validity_tlv) {
        errors.add_error(K_FAILED_READING_VALIDITY);
        return false;
    }
    if !parse_validity(&out.validity_tlv, &mut out.validity_not_before, &mut out.validity_not_after) {
        errors.add_error(K_FAILED_PARSING_VALIDITY);
        return false;
    }
    if !read_sequence_tlv(&mut tbs, &mut out.subject_tlv) {
        errors.add_error(K_FAILED_READING_SUBJECT);
        return false;
    }
    if !read_sequence_tlv(&mut tbs, &mut out.spki_tlv) {
        errors.add_error(K_FAILED_READING_SPKI);
        return false;
    }
    out.bytes_after_spki = tbs.remaining_bytes();
    let mut issuer_id = None;
    if !tbs.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | 1, &mut issuer_id) {
        errors.add_error(K_FAILED_READING_ISSUER_UNIQUE_ID);
        return false;
    }
    if let Some(issuer_id) = &issuer_id {
        out.issuer_unique_id = der::parse_bit_string(issuer_id);
        if out.issuer_unique_id.is_none() {
            errors.add_error(K_FAILED_PARSING_ISSUER_UNIQUE_ID);
            return false;
        }
        if out.version != CertificateVersion::V2 && out.version != CertificateVersion::V3 {
            errors.add_error(K_ISSUER_UNIQUE_ID_NOT_EXPECTED);
            return false;
        }
    }
    let mut subject_id = None;
    if !tbs.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | 2, &mut subject_id) {
        errors.add_error(K_FAILED_READING_SUBJECT_UNIQUE_ID);
        return false;
    }
    if let Some(subject_id) = &subject_id {
        out.subject_unique_id = der::parse_bit_string(subject_id);
        if out.subject_unique_id.is_none() {
            errors.add_error(K_FAILED_PARSING_SUBJECT_UNIQUE_ID);
            return false;
        }
        if out.version != CertificateVersion::V2 && out.version != CertificateVersion::V3 {
            errors.add_error(K_SUBJECT_UNIQUE_ID_NOT_EXPECTED);
            return false;
        }
    }
    if !tbs.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 3, &mut out.extensions_tlv) {
        errors.add_error(K_FAILED_READING_EXTENSIONS);
        return false;
    }
    if let Some(extensions_tlv) = &out.extensions_tlv {
        if !is_sequence_tlv(extensions_tlv) {
            errors.add_error(K_FAILED_READING_EXTENSIONS);
            return false;
        }
        if out.version != CertificateVersion::V3 {
            errors.add_error(K_UNEXPECTED_EXTENSIONS);
            return false;
        }
    }
    if tbs.has_more() {
        errors.add_error(K_UNCONSUMED_DATA_INSIDE_TBS_CERTIFICATE_SEQUENCE);
        return false;
    }
    !p.has_more()
}

pub fn parse_extension(tlv: &Input, out: &mut ParsedExtension) -> bool {
    let mut p = der::Parser::new(tlv);
    let mut ext = der::Parser::default();
    if !p.read_sequence(&mut ext) {
        return false;
    }
    if !ext.read_tag(bs::Tag::OBJECT, &mut out.oid) {
        return false;
    }
    out.critical = false;
    let mut present = false;
    let mut critical = Input::default();
    if !ext.read_optional_tag(bs::Tag::BOOLEAN, &mut critical, &mut present) {
        return false;
    }
    if present {
        if !der::parse_bool(&critical, &mut out.critical) {
            return false;
        }
        if !out.critical {
            return false;
        }
    }
    if !ext.read_tag(bs::Tag::OCTET_STRING, &mut out.value) {
        return false;
    }
    !ext.has_more() && !p.has_more()
}

pub fn parse_extensions(tlv: &Input, out: &mut Extensions) -> bool {
    let mut p = der::Parser::new(tlv);
    let mut seq = der::Parser::default();
    if !p.read_sequence(&mut seq) {
        return false;
    }
    if !seq.has_more() {
        return false;
    }
    out.clear();
    while seq.has_more() {
        let mut ext = ParsedExtension::default();
        let mut raw = Input::default();
        if !seq.read_raw_tlv(&mut raw) {
            return false;
        }
        if !parse_extension(&raw, &mut ext) {
            return false;
        }
        if out.contains_key(&ext.oid) {
            return false;
        }
        out.insert(ext.oid.clone(), ext);
    }
    !p.has_more()
}

pub fn consume_extension(oid: &Input, unconsumed: &mut Extensions, out: &mut ParsedExtension) -> bool {
    let Some(ext) = unconsumed.remove(oid) else {
        return false;
    };
    *out = ext;
    true
}

// Extension identifiers used by net/cert, from pki/parse_certificate.h.
pub static SUBJECT_ALT_NAME_OID: Input = Input::from_static(&[0x55, 0x1d, 0x11]);
pub static CRL_DISTRIBUTION_POINTS_OID: Input = Input::from_static(&[0x55, 0x1d, 0x1f]);

pub fn parse_basic_constraints(tlv: &Input, out: &mut ParsedBasicConstraints) -> bool {
    let mut p = der::Parser::new(tlv);
    let mut seq = der::Parser::default();
    if !p.read_sequence(&mut seq) {
        return false;
    }
    out.is_ca = false;
    let mut present = false;
    let mut ca = Input::default();
    if !seq.read_optional_tag(bs::Tag::BOOLEAN, &mut ca, &mut present) {
        return false;
    }
    if present && !der::parse_bool(&ca, &mut out.is_ca) {
        return false;
    }
    let mut path_len = Input::default();
    if !seq.read_optional_tag(bs::Tag::INTEGER, &mut path_len, &mut out.has_path_len) {
        return false;
    }
    if out.has_path_len {
        if !der::parse_uint8(&path_len, &mut out.path_len) {
            return false;
        }
    } else {
        out.path_len = 0;
    }
    !seq.has_more() && !p.has_more()
}

pub fn parse_key_usage(tlv: &Input, out: &mut der::BitString) -> bool {
    let mut p = der::Parser::new(tlv);
    let Some(bits) = p.read_bit_string() else {
        return false;
    };
    if p.has_more() {
        return false;
    }
    if bit_string_is_all_zeros(&bits) {
        return false;
    }
    *out = bits;
    true
}

pub fn parse_authority_info_access(tlv: &Input, out: &mut Vec<AuthorityInfoAccessDescription>) -> bool {
    let mut p = der::Parser::new(tlv);
    out.clear();
    let mut seq = der::Parser::default();
    if !p.read_sequence(&mut seq) {
        return false;
    }
    if !seq.has_more() {
        return false;
    }
    while seq.has_more() {
        let mut desc = AuthorityInfoAccessDescription::default();
        let mut item = der::Parser::default();
        if !seq.read_sequence(&mut item) {
            return false;
        }
        if !item.read_tag(bs::Tag::OBJECT, &mut desc.access_method_oid) {
            return false;
        }
        if !item.read_raw_tlv(&mut desc.access_location) {
            return false;
        }
        if item.has_more() {
            return false;
        }
        out.push(desc);
    }
    true
}

pub fn parse_authority_info_access_uris(tlv: &Input, issuers: &mut Vec<String>, ocsp: &mut Vec<String>) -> bool {
    let mut descriptions = Vec::new();
    if !parse_authority_info_access(tlv, &mut descriptions) {
        return false;
    }
    for desc in &descriptions {
        let mut p = der::Parser::new(&desc.access_location);
        let mut tag = bs::Tag::default();
        let mut value = Input::default();
        if !p.read_tag_and_value(&mut tag, &mut value) {
            return false;
        }
        if tag == bs::Tag::CONTEXT_SPECIFIC | 6 {
            if !is_ascii(&value) {
                return false;
            }
            let uri = String::from_utf8(value.to_vec()).expect("ASCII is UTF-8");
            if desc.access_method_oid == K_AD_CA_ISSUERS_OID {
                issuers.push(uri);
            } else if desc.access_method_oid == K_AD_OCSP_OID {
                ocsp.push(uri);
            }
        }
    }
    true
}

pub fn parse_crl_distribution_points(value: &Input, out: &mut Vec<ParsedDistributionPoint>) -> bool {
    out.clear();
    let mut p = der::Parser::new(value);
    let mut seq = der::Parser::default();
    if !p.read_sequence(&mut seq) {
        return false;
    }
    if p.has_more() {
        return false;
    }
    if !seq.has_more() {
        return false;
    }
    while seq.has_more() {
        if !parse_and_add_distribution_point(&mut seq, out) {
            return false;
        }
    }
    true
}

pub fn parse_authority_key_identifier(value: &Input, out: &mut ParsedAuthorityKeyIdentifier) -> bool {
    let mut p = der::Parser::new(value);
    let mut seq = der::Parser::default();
    if !p.read_sequence(&mut seq) {
        return false;
    }
    if p.has_more() {
        return false;
    }
    if !seq.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | 0, &mut out.key_identifier) {
        return false;
    }
    if !seq.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 1, &mut out.authority_cert_issuer) {
        return false;
    }
    if !seq.read_optional_tag_value(bs::Tag::CONTEXT_SPECIFIC | 2, &mut out.authority_cert_serial_number) {
        return false;
    }
    if out.authority_cert_issuer.is_some() != out.authority_cert_serial_number.is_some() {
        return false;
    }
    !seq.has_more()
}

pub fn parse_subject_key_identifier(value: &Input, out: &mut Input) -> bool {
    let mut p = der::Parser::new(value);
    if !p.read_tag(bs::Tag::OCTET_STRING, out) {
        return false;
    }
    !p.has_more()
}
