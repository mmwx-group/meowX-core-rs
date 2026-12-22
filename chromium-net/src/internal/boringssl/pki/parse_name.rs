// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/parse_name.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{self, Input};

pub fn oid_to_string(oid: &Input) -> String {
    bs::CBS::new(oid).asn1_oid_to_text().unwrap_or_default()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrintableStringHandling {
    #[default]
    DefaultPrintableString,
    AsUTF8Hack,
}

#[derive(Clone, Debug, Default)]
pub struct X509NameAttribute {
    pub r#type: Input,
    pub value_tag: bs::Tag,
    pub value: Input,
}

pub type RelativeDistinguishedName = Vec<X509NameAttribute>;
pub type RDNSequence = Vec<RelativeDistinguishedName>;

impl X509NameAttribute {
    pub fn value_as_string(&self, out: &mut Vec<u8>) -> bool {
        match self.value_tag {
            bs::Tag::T61_STRING => der::parse_teletex_string_as_latin1(&self.value, out),
            bs::Tag::IA5_STRING => der::parse_ia5_string(&self.value, out),
            bs::Tag::PRINTABLE_STRING => der::parse_printable_string(&self.value, out),
            bs::Tag::UTF8_STRING => {
                *out = self.value.to_vec();
                true
            }
            bs::Tag::UNIVERSAL_STRING => der::parse_universal_string(&self.value, out),
            bs::Tag::BMP_STRING => der::parse_bmp_string(&self.value, out),
            _ => false,
        }
    }

    pub fn value_as_string_with_unsafe_options(&self, handling: PrintableStringHandling, out: &mut Vec<u8>) -> bool {
        if handling == PrintableStringHandling::AsUTF8Hack && self.value_tag == bs::Tag::PRINTABLE_STRING {
            *out = self.value.to_vec();
            return true;
        }
        self.value_as_string(out)
    }

    pub fn value_as_string_unsafe(&self, out: &mut Vec<u8>) -> bool {
        match self.value_tag {
            bs::Tag::IA5_STRING | bs::Tag::PRINTABLE_STRING | bs::Tag::T61_STRING | bs::Tag::UTF8_STRING => {
                *out = self.value.to_vec();
                true
            }
            bs::Tag::UNIVERSAL_STRING => der::parse_universal_string(&self.value, out),
            bs::Tag::BMP_STRING => der::parse_bmp_string(&self.value, out),
            _ => false,
        }
    }

    pub fn as_rfc2253_string(&self, out: &mut String) -> bool {
        let mut type_string = String::new();
        let mut value_string = String::new();
        if self.r#type == K_TYPE_COMMON_NAME_OID {
            type_string.push_str("CN");
        } else if self.r#type == K_TYPE_SURNAME_OID {
            type_string.push_str("SN");
        } else if self.r#type == K_TYPE_COUNTRY_NAME_OID {
            type_string.push_str("C");
        } else if self.r#type == K_TYPE_LOCALITY_NAME_OID {
            type_string.push_str("L");
        } else if self.r#type == K_TYPE_STATE_OR_PROVINCE_NAME_OID {
            type_string.push_str("ST");
        } else if self.r#type == K_TYPE_ORGANIZATION_NAME_OID {
            type_string.push_str("O");
        } else if self.r#type == K_TYPE_ORGANIZATION_UNIT_NAME_OID {
            type_string.push_str("OU");
        } else if self.r#type == K_TYPE_GIVEN_NAME_OID {
            type_string.push_str("givenName");
        } else if self.r#type == K_TYPE_EMAIL_ADDRESS_OID {
            type_string.push_str("emailAddress");
        } else {
            type_string = oid_to_string(&self.r#type);
            if type_string.is_empty() {
                return false;
            }
            value_string = format!("#{}", hex_encode(&self.value));
        }
        if value_string.is_empty() {
            let mut unescaped = Vec::new();
            if !self.value_as_string_unsafe(&mut unescaped) {
                return false;
            }
            let mut nonprintable = false;
            for (i, &c) in unescaped.iter().enumerate() {
                if i == 0 && c == b'#' {
                    value_string.push_str("\\#");
                } else if (i == 0 || i == unescaped.len() - 1) && c == b' ' {
                    value_string.push_str("\\ ");
                } else if matches!(c, b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';') {
                    value_string.push('\\');
                    value_string.push(c as char);
                } else if !(32..=126).contains(&c) {
                    nonprintable = true;
                    value_string.push('\\');
                    value_string.push_str(&hex_encode(&[c]));
                } else {
                    value_string.push(c as char);
                }
            }
            if nonprintable && self.value_tag == bs::Tag::T61_STRING {
                value_string = format!("#{}", hex_encode(&self.value));
            }
        }
        *out = format!("{type_string}={value_string}");
        true
    }
}

pub fn read_rdn(parser: &mut der::Parser, out: &mut RelativeDistinguishedName) -> bool {
    while parser.has_more() {
        let mut attr_type_and_value = der::Parser::default();
        if !parser.read_sequence(&mut attr_type_and_value) {
            return false;
        }
        let mut r#type = Input::default();
        if !attr_type_and_value.read_tag(bs::Tag::OBJECT, &mut r#type) {
            return false;
        }
        let mut value_tag = bs::Tag::default();
        let mut value = Input::default();
        if !attr_type_and_value.read_tag_and_value(&mut value_tag, &mut value) {
            return false;
        }
        if attr_type_and_value.has_more() {
            return false;
        }
        out.push(X509NameAttribute { r#type, value_tag, value });
    }
    !out.is_empty()
}

pub fn parse_name(name_tlv: &Input, out: &mut RDNSequence) -> bool {
    let mut name_parser = der::Parser::new(name_tlv);
    let mut name_value = Input::default();
    if !name_parser.read_tag(bs::Tag::SEQUENCE, &mut name_value) {
        return false;
    }
    parse_name_value(&name_value, out)
}

pub fn parse_name_value(name_value: &Input, out: &mut RDNSequence) -> bool {
    let mut rdn_sequence_parser = der::Parser::new(name_value);
    while rdn_sequence_parser.has_more() {
        let mut rdn_parser = der::Parser::default();
        if !rdn_sequence_parser.read_constructed(bs::Tag::SET, &mut rdn_parser) {
            return false;
        }
        let mut type_and_values = RelativeDistinguishedName::new();
        if !read_rdn(&mut rdn_parser, &mut type_and_values) {
            return false;
        }
        out.push(type_and_values);
    }
    true
}

pub fn convert_to_rfc2253(rdn_sequence: &RDNSequence, out: &mut String) -> bool {
    let mut rdns_string = String::new();
    for rdn in rdn_sequence.iter().rev() {
        let mut rdn_string = String::new();
        for atv in rdn {
            if !rdn_string.is_empty() {
                rdn_string.push('+');
            }
            let mut atv_string = String::new();
            if !atv.as_rfc2253_string(&mut atv_string) {
                return false;
            }
            rdn_string.push_str(&atv_string);
        }
        if !rdns_string.is_empty() {
            rdns_string.push(',');
        }
        rdns_string.push_str(&rdn_string);
    }
    *out = rdns_string;
    true
}
