// Copyright 2017 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/general_names.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{self, Input};

pub type GeneralNameTypes = i32;

pub const GENERAL_NAME_NONE: GeneralNameTypes = 0;
pub const GENERAL_NAME_OTHER_NAME: GeneralNameTypes = 1 << 0;
pub const GENERAL_NAME_RFC822_NAME: GeneralNameTypes = 1 << 1;
pub const GENERAL_NAME_DNS_NAME: GeneralNameTypes = 1 << 2;
pub const GENERAL_NAME_X400_ADDRESS: GeneralNameTypes = 1 << 3;
pub const GENERAL_NAME_DIRECTORY_NAME: GeneralNameTypes = 1 << 4;
pub const GENERAL_NAME_EDI_PARTY_NAME: GeneralNameTypes = 1 << 5;
pub const GENERAL_NAME_UNIFORM_RESOURCE_IDENTIFIER: GeneralNameTypes = 1 << 6;
pub const GENERAL_NAME_IP_ADDRESS: GeneralNameTypes = 1 << 7;
pub const GENERAL_NAME_REGISTERED_ID: GeneralNameTypes = 1 << 8;
pub const GENERAL_NAME_ALL_TYPES: GeneralNameTypes = (1 << 9) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseGeneralNameIPAddressType {
    IPAddressOnly,
    IPAddressAndNetmask,
}

#[derive(Clone, Debug, Default)]
pub struct IPAddressRange {
    pub address: Input,
    pub mask: Input,
}

#[derive(Clone, Debug, Default)]
pub struct GeneralNames {
    pub other_names: Vec<Input>,
    pub rfc822_names: Vec<String>,
    pub dns_names: Vec<String>,
    pub x400_addresses: Vec<Input>,
    pub directory_names: Vec<Input>,
    pub edi_party_names: Vec<Input>,
    pub uniform_resource_identifiers: Vec<String>,
    pub ip_addresses: Vec<Input>,
    pub ip_address_ranges: Vec<IPAddressRange>,
    pub registered_ids: Vec<Input>,
    pub present_name_types: GeneralNameTypes,
}

pub fn create_general_names(general_names_tlv: &Input, errors: &mut CertErrors) -> Option<Box<GeneralNames>> {
    let mut parser = der::Parser::new(general_names_tlv);
    let mut sequence_value = Input::default();
    if !parser.read_tag(bs::Tag::SEQUENCE, &mut sequence_value) {
        errors.add_error(K_FAILED_READING_GENERAL_NAMES);
        return None;
    }
    if parser.has_more() {
        errors.add_error(K_GENERAL_NAMES_TRAILING_DATA);
        return None;
    }
    create_general_names_from_value(&sequence_value, errors)
}

pub fn create_general_names_from_value(general_names_value: &Input, errors: &mut CertErrors) -> Option<Box<GeneralNames>> {
    let mut general_names = Box::new(GeneralNames::default());
    let mut sequence_parser = der::Parser::new(general_names_value);
    if !sequence_parser.has_more() {
        errors.add_error(K_GENERAL_NAMES_EMPTY);
        return None;
    }
    while sequence_parser.has_more() {
        let mut raw_general_name = Input::default();
        if !sequence_parser.read_raw_tlv(&mut raw_general_name) {
            errors.add_error(K_FAILED_READING_GENERAL_NAME);
            return None;
        }
        if !parse_general_name(&raw_general_name, ParseGeneralNameIPAddressType::IPAddressOnly, &mut general_names, errors) {
            errors.add_error(K_FAILED_PARSING_GENERAL_NAME);
            return None;
        }
    }
    Some(general_names)
}

/// The value as text, or None if it is not ASCII.
fn ascii_string(value: &Input) -> Option<String> {
    if !is_ascii(value) {
        return None;
    }
    Some(String::from_utf8(value.to_vec()).expect("ASCII is UTF-8"))
}

pub fn parse_general_name(
    input: &Input,
    ip_address_type: ParseGeneralNameIPAddressType,
    subtrees: &mut GeneralNames,
    errors: &mut CertErrors,
) -> bool {
    let mut parser = der::Parser::new(input);
    let mut tag = bs::Tag::default();
    let mut value = Input::default();
    if !parser.read_tag_and_value(&mut tag, &mut value) {
        return false;
    }
    let name_type;
    if tag == bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 0 {
        name_type = GENERAL_NAME_OTHER_NAME;
        subtrees.other_names.push(value);
    } else if tag == bs::Tag::CONTEXT_SPECIFIC | 1 {
        name_type = GENERAL_NAME_RFC822_NAME;
        let Some(s) = ascii_string(&value) else {
            errors.add_error(K_RFC822_NAME_NOT_ASCII);
            return false;
        };
        subtrees.rfc822_names.push(s);
    } else if tag == bs::Tag::CONTEXT_SPECIFIC | 2 {
        name_type = GENERAL_NAME_DNS_NAME;
        let Some(s) = ascii_string(&value) else {
            errors.add_error(K_DNS_NAME_NOT_ASCII);
            return false;
        };
        subtrees.dns_names.push(s);
    } else if tag == bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 3 {
        name_type = GENERAL_NAME_X400_ADDRESS;
        subtrees.x400_addresses.push(value);
    } else if tag == bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 4 {
        name_type = GENERAL_NAME_DIRECTORY_NAME;
        let mut name_parser = der::Parser::new(&value);
        let mut name_value = Input::default();
        if !name_parser.read_tag(bs::Tag::SEQUENCE, &mut name_value) || name_parser.has_more() {
            return false;
        }
        subtrees.directory_names.push(name_value);
    } else if tag == bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 5 {
        name_type = GENERAL_NAME_EDI_PARTY_NAME;
        subtrees.edi_party_names.push(value);
    } else if tag == bs::Tag::CONTEXT_SPECIFIC | 6 {
        name_type = GENERAL_NAME_UNIFORM_RESOURCE_IDENTIFIER;
        let Some(s) = ascii_string(&value) else {
            errors.add_error(K_URI_NOT_ASCII);
            return false;
        };
        subtrees.uniform_resource_identifiers.push(s);
    } else if tag == bs::Tag::CONTEXT_SPECIFIC | 7 {
        name_type = GENERAL_NAME_IP_ADDRESS;
        match ip_address_type {
            ParseGeneralNameIPAddressType::IPAddressOnly => {
                if value.len() != IPV4_ADDRESS_SIZE && value.len() != IPV6_ADDRESS_SIZE {
                    errors.add_error(K_FAILED_PARSING_IP);
                    return false;
                }
                subtrees.ip_addresses.push(value);
            }
            ParseGeneralNameIPAddressType::IPAddressAndNetmask => {
                if value.len() != IPV4_ADDRESS_SIZE * 2 && value.len() != IPV6_ADDRESS_SIZE * 2 {
                    errors.add_error(K_FAILED_PARSING_IP);
                    return false;
                }
                let address = value.first(value.len() / 2);
                let mask = value.last(value.len() / 2);
                if !is_valid_netmask(&mask) {
                    errors.add_error(K_FAILED_PARSING_IP);
                    return false;
                }
                subtrees.ip_address_ranges.push(IPAddressRange { address, mask });
            }
        }
    } else if tag == bs::Tag::CONTEXT_SPECIFIC | 8 {
        name_type = GENERAL_NAME_REGISTERED_ID;
        subtrees.registered_ids.push(value);
    } else {
        errors.add_error_with_params(K_UNKNOWN_GENERAL_NAME_TYPE, create_cert_error_params1_size_t("tag", u64::from(tag.0)));
        return false;
    }
    subtrees.present_name_types |= name_type;
    true
}
