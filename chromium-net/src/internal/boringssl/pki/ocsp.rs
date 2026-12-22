// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/ocsp.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::fipsmodule::sha::SHA_DIGEST_LENGTH;
use crate::internal::boringssl::pki::der::{self, Input};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OCSPRevocationStatus {
    #[default]
    Good,
    Revoked,
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OCSPResponseStatus {
    #[default]
    NotChecked,
    Missing,
    Provided,
    ErrorResponse,
    BadProducedAt,
    NoMatchingResponse,
    InvalidDate,
    ParseResponseError,
    ParseResponseDataError,
    UnhandledCriticalExtension,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OCSPVerifyResult {
    pub response_status: OCSPResponseStatus,
    pub revocation_status: OCSPRevocationStatus,
}

impl OCSPVerifyResult {
    pub fn equal(&self, other: &OCSPVerifyResult) -> bool {
        if self.response_status != other.response_status {
            return false;
        }
        if self.response_status == OCSPResponseStatus::Provided {
            return self.revocation_status == other.revocation_status;
        }
        true
    }
}

#[derive(Clone, Debug, Default)]
pub struct OCSPCertID {
    pub hash_algorithm: DigestAlgorithm,
    pub issuer_name_hash: Input,
    pub issuer_key_hash: Input,
    pub serial_number: Input,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OCSPCertStatus {
    pub status: OCSPRevocationStatus,
    pub revocation_time: der::GeneralizedTime,
    pub has_reason: bool,
    pub revocation_reason: u8,
}

#[derive(Clone, Debug, Default)]
pub struct OCSPSingleResponse {
    pub cert_id_tlv: Input,
    pub cert_status: OCSPCertStatus,
    pub this_update: der::GeneralizedTime,
    pub has_next_update: bool,
    pub next_update: der::GeneralizedTime,
    pub has_extensions: bool,
    pub extensions: Input,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResponderType {
    #[default]
    Name,
    KeyHash,
}

#[derive(Clone, Debug, Default)]
pub struct ResponderID {
    pub r#type: ResponderType,
    pub name: Input,
    pub key_hash: Input,
}

#[derive(Clone, Debug, Default)]
pub struct OCSPResponseData {
    pub version: u8,
    pub responder_id: ResponderID,
    pub produced_at: der::GeneralizedTime,
    pub responses: Vec<Input>,
    pub has_extensions: bool,
    pub extensions: Input,
}

#[derive(Clone, Debug, Default)]
pub struct OCSPResponse {
    pub status: u8,
    pub data: Input,
    pub signature_algorithm: SignatureAlgorithm,
    pub signature: der::BitString,
    pub has_certs: bool,
    pub certs: Vec<Input>,
}

pub(super) static K_BASIC_OCSP_RESPONSE_OID: Input = Input::from_static(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]);
const OCSP_EXPLICIT: bs::Tag = bs::Tag(bs::Tag::CONTEXT_SPECIFIC.0 | bs::Tag::CONSTRUCTED.0);

// OCSPCertStatus::RevocationReason and OCSPResponse::ResponseStatus
// are encoded as ASN.1 ENUMERATED, with one unused value in each range.
const OCSP_REASON_UNUSED: u8 = 7;
const OCSP_REASON_LAST: u8 = 10; // aACompromise
pub(super) const OCSP_STATUS_SUCCESSFUL: u8 = 0;
const OCSP_STATUS_UNUSED: u8 = 4;
const OCSP_STATUS_LAST: u8 = 6; // unauthorized

pub fn parse_ocsp_cert_id(raw_tlv: &Input, out: &mut OCSPCertID) -> bool {
    let mut outer_parser = der::Parser::new(raw_tlv);
    let mut parser = der::Parser::default();
    if !outer_parser.read_sequence(&mut parser) {
        return false;
    }
    if outer_parser.has_more() {
        return false;
    }

    let mut sigalg_tlv = Input::default();
    if !parser.read_raw_tlv(&mut sigalg_tlv) {
        return false;
    }
    if !parse_hash_algorithm(&sigalg_tlv, &mut out.hash_algorithm) {
        return false;
    }
    if !parser.read_tag(bs::Tag::OCTET_STRING, &mut out.issuer_name_hash) {
        return false;
    }
    if !parser.read_tag(bs::Tag::OCTET_STRING, &mut out.issuer_key_hash) {
        return false;
    }
    if !parser.read_tag(bs::Tag::INTEGER, &mut out.serial_number) {
        return false;
    }
    !parser.has_more()
}

fn parse_revoked_info(raw_tlv: &Input, out: &mut OCSPCertStatus) -> bool {
    let mut parser = der::Parser::new(raw_tlv);
    if !parser.read_generalized_time(&mut out.revocation_time) {
        return false;
    }

    let mut reason_input = Input::default();
    if !parser.read_optional_tag(OCSP_EXPLICIT | 0, &mut reason_input, &mut out.has_reason) {
        return false;
    }
    if out.has_reason {
        let mut reason_parser = der::Parser::new(&reason_input);
        let mut reason_value_input = Input::default();
        let mut reason_value = 0;
        if !reason_parser.read_tag(bs::Tag::ENUMERATED, &mut reason_value_input) {
            return false;
        }
        if !der::parse_uint8(&reason_value_input, &mut reason_value) {
            return false;
        }
        if reason_value > OCSP_REASON_LAST {
            return false;
        }
        out.revocation_reason = reason_value;
        if out.revocation_reason == OCSP_REASON_UNUSED {
            return false;
        }
        if reason_parser.has_more() {
            return false;
        }
    }
    !parser.has_more()
}

fn parse_cert_status(raw_tlv: &Input, out: &mut OCSPCertStatus) -> bool {
    let mut parser = der::Parser::new(raw_tlv);
    let mut status_tag = bs::Tag::default();
    let mut status = Input::default();
    if !parser.read_tag_and_value(&mut status_tag, &mut status) {
        return false;
    }
    out.has_reason = false;
    if status_tag == bs::Tag::CONTEXT_SPECIFIC | 0 {
        out.status = OCSPRevocationStatus::Good;
    } else if status_tag == OCSP_EXPLICIT | 1 {
        out.status = OCSPRevocationStatus::Revoked;
        if !parse_revoked_info(&status, out) {
            return false;
        }
    } else if status_tag == bs::Tag::CONTEXT_SPECIFIC | 2 {
        out.status = OCSPRevocationStatus::Unknown;
    } else {
        return false;
    }
    !parser.has_more()
}

pub fn parse_ocsp_single_response(raw_tlv: &Input, out: &mut OCSPSingleResponse) -> bool {
    let mut outer_parser = der::Parser::new(raw_tlv);
    let mut parser = der::Parser::default();
    if !outer_parser.read_sequence(&mut parser) {
        return false;
    }
    if outer_parser.has_more() {
        return false;
    }

    if !parser.read_raw_tlv(&mut out.cert_id_tlv) {
        return false;
    }
    let mut status_tlv = Input::default();
    if !parser.read_raw_tlv(&mut status_tlv) {
        return false;
    }
    if !parse_cert_status(&status_tlv, &mut out.cert_status) {
        return false;
    }
    if !parser.read_generalized_time(&mut out.this_update) {
        return false;
    }
    let mut next_update_input = Input::default();
    if !parser.read_optional_tag(OCSP_EXPLICIT | 0, &mut next_update_input, &mut out.has_next_update) {
        return false;
    }
    if out.has_next_update {
        let mut next_update_parser = der::Parser::new(&next_update_input);
        if !next_update_parser.read_generalized_time(&mut out.next_update) {
            return false;
        }
        if next_update_parser.has_more() {
            return false;
        }
    }
    if !parser.read_optional_tag(OCSP_EXPLICIT | 1, &mut out.extensions, &mut out.has_extensions) {
        return false;
    }
    !parser.has_more()
}

fn parse_responder_id(raw_tlv: &Input, out: &mut ResponderID) -> bool {
    let mut parser = der::Parser::new(raw_tlv);
    let mut id_tag = bs::Tag::default();
    let mut id_input = Input::default();
    if !parser.read_tag_and_value(&mut id_tag, &mut id_input) {
        return false;
    }
    if id_tag == OCSP_EXPLICIT | 1 {
        out.r#type = ResponderType::Name;
        out.name = id_input;
    } else if id_tag == OCSP_EXPLICIT | 2 {
        let mut key_parser = der::Parser::new(&id_input);
        let mut key_hash = Input::default();
        if !key_parser.read_tag(bs::Tag::OCTET_STRING, &mut key_hash) {
            return false;
        }
        if key_parser.has_more() {
            return false;
        }
        if key_hash.size() != SHA_DIGEST_LENGTH {
            return false;
        }
        out.r#type = ResponderType::KeyHash;
        out.key_hash = key_hash;
    } else {
        return false;
    }
    !parser.has_more()
}

pub fn parse_ocsp_response_data(raw_tlv: &Input, out: &mut OCSPResponseData) -> bool {
    let mut outer_parser = der::Parser::new(raw_tlv);
    let mut parser = der::Parser::default();
    if !outer_parser.read_sequence(&mut parser) {
        return false;
    }
    if outer_parser.has_more() {
        return false;
    }

    let mut version_input = Input::default();
    let mut version_present = false;
    if !parser.read_optional_tag(OCSP_EXPLICIT | 0, &mut version_input, &mut version_present) {
        return false;
    }
    if version_present {
        let mut version_parser = der::Parser::new(&version_input);
        if !version_parser.read_uint8(&mut out.version) {
            return false;
        }
        if version_parser.has_more() {
            return false;
        }
    } else {
        out.version = 0;
    }
    if out.version != 0 {
        return false;
    }

    let mut responder_input = Input::default();
    if !parser.read_raw_tlv(&mut responder_input) {
        return false;
    }
    if !parse_responder_id(&responder_input, &mut out.responder_id) {
        return false;
    }
    if !parser.read_generalized_time(&mut out.produced_at) {
        return false;
    }

    let mut responses_parser = der::Parser::default();
    if !parser.read_sequence(&mut responses_parser) {
        return false;
    }
    out.responses.clear();
    while responses_parser.has_more() {
        let mut single_response = Input::default();
        if !responses_parser.read_raw_tlv(&mut single_response) {
            return false;
        }
        out.responses.push(single_response);
    }
    if !parser.read_optional_tag(OCSP_EXPLICIT | 1, &mut out.extensions, &mut out.has_extensions) {
        return false;
    }
    !parser.has_more()
}

fn parse_basic_ocsp_response(raw_tlv: &Input, out: &mut OCSPResponse) -> bool {
    let mut outer_parser = der::Parser::new(raw_tlv);
    let mut parser = der::Parser::default();
    if !outer_parser.read_sequence(&mut parser) {
        return false;
    }
    if outer_parser.has_more() {
        return false;
    }

    if !parser.read_raw_tlv(&mut out.data) {
        return false;
    }
    let mut sigalg_tlv = Input::default();
    if !parser.read_raw_tlv(&mut sigalg_tlv) {
        return false;
    }
    let Some(sigalg) = parse_signature_algorithm(&sigalg_tlv) else {
        return false;
    };
    out.signature_algorithm = sigalg;
    let Some(signature) = parser.read_bit_string() else {
        return false;
    };
    out.signature = signature;

    let mut certs_input = Input::default();
    if !parser.read_optional_tag(OCSP_EXPLICIT | 0, &mut certs_input, &mut out.has_certs) {
        return false;
    }
    out.certs.clear();
    if out.has_certs {
        let mut certs_seq_parser = der::Parser::new(&certs_input);
        let mut certs_parser = der::Parser::default();
        if !certs_seq_parser.read_sequence(&mut certs_parser) {
            return false;
        }
        if certs_seq_parser.has_more() {
            return false;
        }
        while certs_parser.has_more() {
            let mut cert_tlv = Input::default();
            if !certs_parser.read_raw_tlv(&mut cert_tlv) {
                return false;
            }
            out.certs.push(cert_tlv);
        }
    }
    !parser.has_more()
}

pub fn parse_ocsp_response(raw_tlv: &Input, out: &mut OCSPResponse) -> bool {
    let mut outer_parser = der::Parser::new(raw_tlv);
    let mut parser = der::Parser::default();
    if !outer_parser.read_sequence(&mut parser) {
        return false;
    }
    if outer_parser.has_more() {
        return false;
    }

    let mut response_status_input = Input::default();
    let mut response_status = 0;
    if !parser.read_tag(bs::Tag::ENUMERATED, &mut response_status_input) {
        return false;
    }
    if !der::parse_uint8(&response_status_input, &mut response_status) {
        return false;
    }
    if response_status > OCSP_STATUS_LAST {
        return false;
    }
    out.status = response_status;
    if out.status == OCSP_STATUS_UNUSED {
        return false;
    }
    if out.status == OCSP_STATUS_SUCCESSFUL {
        let (mut outer_bytes_parser, mut bytes_parser) = (der::Parser::default(), der::Parser::default());
        if !parser.read_constructed(OCSP_EXPLICIT | 0, &mut outer_bytes_parser) {
            return false;
        }
        if !outer_bytes_parser.read_sequence(&mut bytes_parser) {
            return false;
        }
        if outer_bytes_parser.has_more() {
            return false;
        }
        let mut type_oid = Input::default();
        if !bytes_parser.read_tag(bs::Tag::OBJECT, &mut type_oid) {
            return false;
        }
        if type_oid != K_BASIC_OCSP_RESPONSE_OID {
            return false;
        }
        let mut response = Input::default();
        if !bytes_parser.read_tag(bs::Tag::OCTET_STRING, &mut response) {
            return false;
        }
        if !parse_basic_ocsp_response(&response, out) {
            return false;
        }
        if bytes_parser.has_more() {
            return false;
        }
    }
    !parser.has_more()
}
