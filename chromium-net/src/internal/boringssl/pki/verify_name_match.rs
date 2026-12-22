// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/verify_name_match.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{self, Input};

#[derive(Clone, Copy, PartialEq, Eq)]
enum CharsetEnforcement {
    NoEnforcement,
    EnforcePrintableString,
    EnforceASCII,
}

use CharsetEnforcement::*;

fn normalize_directory_string(enforcement: CharsetEnforcement, buf: &mut Vec<u8>) -> bool {
    let (mut read, mut write) = (0, 0);
    while read < buf.len() && buf[read] == b' ' {
        read += 1;
    }
    while read < buf.len() {
        let c = buf[read];
        match c {
            b' ' => {
                if read + 1 < buf.len() && buf[read + 1] != b' ' {
                    buf[write] = b' ';
                    write += 1;
                }
            }
            b'A'..=b'Z' => {
                buf[write] = c + (b'a' - b'A');
                write += 1;
            }
            _ => {
                match enforcement {
                    EnforcePrintableString => {
                        if !(c.is_ascii_lowercase() || (b'\''..=b':').contains(&c) || c == b'=' || c == b'?') {
                            return false;
                        }
                    }
                    EnforceASCII => {
                        if c > 0x7f {
                            return false;
                        }
                    }
                    NoEnforcement => {}
                }
                buf[write] = c;
                write += 1;
            }
        }
        read += 1;
    }
    buf.truncate(write);
    true
}

fn normalize_value(attr: &X509NameAttribute, out: &mut Vec<u8>, errors: &mut CertErrors) -> bool {
    if !attr.value_as_string_unsafe(out) {
        errors.add_error_with_params(K_FAILED_CONVERTING_ATTRIBUTE_VALUE, create_cert_error_params1_size_t("tag", u64::from(attr.value_tag.0)));
        return false;
    }
    let success = match attr.value_tag {
        bs::Tag::PRINTABLE_STRING => normalize_directory_string(EnforcePrintableString, out),
        bs::Tag::BMP_STRING | bs::Tag::UNIVERSAL_STRING | bs::Tag::UTF8_STRING => normalize_directory_string(NoEnforcement, out),
        bs::Tag::IA5_STRING => normalize_directory_string(EnforceASCII, out),
        _ => false,
    };
    if !success {
        errors.add_error_with_params(K_FAILED_NORMALIZING_STRING, create_cert_error_params1_size_t("tag", u64::from(attr.value_tag.0)));
    }
    success
}

fn is_normalizable_directory_string(tag: bs::Tag) -> bool {
    matches!(tag, bs::Tag::PRINTABLE_STRING | bs::Tag::UTF8_STRING | bs::Tag::IA5_STRING | bs::Tag::UNIVERSAL_STRING | bs::Tag::BMP_STRING)
}

fn verify_value_match(a: &X509NameAttribute, b: &X509NameAttribute) -> bool {
    if is_normalizable_directory_string(a.value_tag) && is_normalizable_directory_string(b.value_tag) {
        let (mut na, mut nb) = (Vec::new(), Vec::new());
        let mut unused = CertErrors::new();
        if !normalize_value(a, &mut na, &mut unused) || !normalize_value(b, &mut nb, &mut unused) {
            return false;
        }
        return na == nb;
    }
    a.value_tag == b.value_tag && a.value == b.value
}

fn verify_rdn_match(a_parser: &mut der::Parser, b_parser: &mut der::Parser) -> bool {
    let (mut a_type_and_values, mut b_type_and_values) = (RelativeDistinguishedName::new(), RelativeDistinguishedName::new());
    if !read_rdn(a_parser, &mut a_type_and_values) || !read_rdn(b_parser, &mut b_type_and_values) {
        return false;
    }
    if a_type_and_values.len() != b_type_and_values.len() {
        return false;
    }

    for a in &a_type_and_values {
        let Some(b_iter) = b_type_and_values.iter().position(|b| a.r#type == b.r#type && verify_value_match(a, b)) else {
            return false;
        };
        // Each attribute can pair with exactly one member of the other SET.
        b_type_and_values.remove(b_iter);
    }
    true
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NameMatchType {
    ExactMatch,
    SubtreeMatch,
}

fn verify_name_match_internal(a: &Input, b: &Input, match_type: NameMatchType) -> bool {
    let mut a_rdn_sequence_counter = der::Parser::new(a);
    let mut b_rdn_sequence_counter = der::Parser::new(b);
    while a_rdn_sequence_counter.has_more() && b_rdn_sequence_counter.has_more() {
        if !a_rdn_sequence_counter.skip_tag(bs::Tag::SET) || !b_rdn_sequence_counter.skip_tag(bs::Tag::SET) {
            return false;
        }
    }
    if b_rdn_sequence_counter.has_more() {
        return false;
    }
    if match_type == NameMatchType::ExactMatch && a_rdn_sequence_counter.has_more() {
        return false;
    }

    let mut a_rdn_sequence = der::Parser::new(a);
    let mut b_rdn_sequence = der::Parser::new(b);
    while a_rdn_sequence.has_more() && b_rdn_sequence.has_more() {
        let (mut a_rdn, mut b_rdn) = (der::Parser::default(), der::Parser::default());
        if !a_rdn_sequence.read_constructed(bs::Tag::SET, &mut a_rdn) || !b_rdn_sequence.read_constructed(bs::Tag::SET, &mut b_rdn) {
            return false;
        }
        if !verify_rdn_match(&mut a_rdn, &mut b_rdn) {
            return false;
        }
    }
    true
}

pub fn normalize_name(name: &Input, normalized: &mut Vec<u8>, errors: &mut CertErrors) -> bool {
    let mut rdn_sequence_parser = der::Parser::new(name);
    let mut cbb = bs::CBB::default();
    if !cbb.init(0) {
        return false;
    }
    while rdn_sequence_parser.has_more() {
        let mut rdn_parser = der::Parser::default();
        if !rdn_sequence_parser.read_constructed(bs::Tag::SET, &mut rdn_parser) {
            return false;
        }
        let mut type_and_values = RelativeDistinguishedName::new();
        if !read_rdn(&mut rdn_parser, &mut type_and_values) {
            return false;
        }
        let mut rdn_cbb = bs::CBB::default();
        if !cbb.add_asn1(&mut rdn_cbb, bs::Tag::SET) {
            return false;
        }
        for type_and_value in &type_and_values {
            let mut attribute_type_and_value_cbb = bs::CBB::default();
            let (mut type_cbb, mut value_cbb) = (bs::CBB::default(), bs::CBB::default());
            if !rdn_cbb.add_asn1(&mut attribute_type_and_value_cbb, bs::Tag::SEQUENCE) {
                return false;
            }
            if !attribute_type_and_value_cbb.add_asn1(&mut type_cbb, bs::Tag::OBJECT) || !type_cbb.add_bytes(&type_and_value.r#type) {
                return false;
            }
            if is_normalizable_directory_string(type_and_value.value_tag) {
                let mut normalized_value = Vec::new();
                if !normalize_value(type_and_value, &mut normalized_value, errors) {
                    return false;
                }
                if !attribute_type_and_value_cbb.add_asn1(&mut value_cbb, bs::Tag::UTF8_STRING) || !value_cbb.add_bytes(&normalized_value) {
                    return false;
                }
            } else if !attribute_type_and_value_cbb.add_asn1(&mut value_cbb, type_and_value.value_tag)
                || !value_cbb.add_bytes(&type_and_value.value)
            {
                return false;
            }
            if !rdn_cbb.flush() {
                return false;
            }
        }
        if !rdn_cbb.flush_asn1_set_of() || !cbb.flush() {
            return false;
        }
    }
    *normalized = cbb.data().to_vec();
    true
}

pub fn verify_name_match(a: &Input, b: &Input) -> bool {
    verify_name_match_internal(a, b, NameMatchType::ExactMatch)
}

pub fn verify_name_in_subtree(name: &Input, parent: &Input) -> bool {
    verify_name_match_internal(name, parent, NameMatchType::SubtreeMatch)
}

pub fn find_email_addresses_in_name(name: &Input, out: &mut Vec<Vec<u8>>) -> bool {
    out.clear();
    let mut p = der::Parser::new(name);
    while p.has_more() {
        let mut set = der::Parser::default();
        if !p.read_constructed(bs::Tag::SET, &mut set) {
            return false;
        }
        let mut attrs = RelativeDistinguishedName::new();
        if !read_rdn(&mut set, &mut attrs) {
            return false;
        }
        for a in &attrs {
            if a.r#type == K_TYPE_EMAIL_ADDRESS_OID {
                let mut email = Vec::new();
                if !a.value_as_string(&mut email) {
                    return false;
                }
                out.push(email);
            }
        }
    }
    true
}
