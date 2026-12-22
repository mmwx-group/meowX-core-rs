// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/ocsp.cc at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::base64;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::digest;
use crate::internal::boringssl::pki::der::{self, Input};

fn verify_hash(md: digest::NID, hash: &[u8], value: &[u8]) -> bool {
    let mut value_hash_len = 0;
    let mut value_hash = [0; digest::MAX_MD_SIZE];
    if !digest::digest(value, &mut value_hash, Some(&mut value_hash_len), md) {
        return false;
    }
    *hash == value_hash[..value_hash_len]
}

pub(super) fn get_subject_public_key_bytes<'a>(spki_tlv: &'a [u8], spk_tlv: &mut &'a [u8]) -> bool {
    let mut outer = bs::CBS::new(spki_tlv);
    let (mut inner, mut alg, mut spk) = (bs::CBS::default(), bs::CBS::default(), bs::CBS::default());
    let mut unused_bit_count = 0;
    if !outer.get_asn1(&mut inner, bs::Tag::SEQUENCE)
        || !inner.get_asn1(&mut alg, bs::Tag::SEQUENCE)
        || !inner.get_asn1(&mut spk, bs::Tag::BIT_STRING)
        || !spk.get_u8(&mut unused_bit_count)
        || unused_bit_count != 0
    {
        return false;
    }
    *spk_tlv = spk.data();
    true
}

fn check_cert_id_matches_certificate(id: &OCSPCertID, certificate: &ParsedCertificate, issuer_certificate: &ParsedCertificate) -> bool {
    let md = match id.hash_algorithm {
        DigestAlgorithm::Md2 | DigestAlgorithm::Md4 | DigestAlgorithm::Md5 => return false,
        DigestAlgorithm::Sha1 => digest::NID::SHA1,
        DigestAlgorithm::Sha256 => digest::NID::SHA256,
        DigestAlgorithm::Sha384 => digest::NID::SHA384,
        DigestAlgorithm::Sha512 => digest::NID::SHA512,
    };
    if !verify_hash(md, &id.issuer_name_hash, &certificate.tbs.issuer_tlv) {
        return false;
    }
    let mut key_tlv: &[u8] = &[];
    if !get_subject_public_key_bytes(&issuer_certificate.tbs.spki_tlv, &mut key_tlv) {
        return false;
    }
    if !verify_hash(md, &id.issuer_key_hash, key_tlv) {
        return false;
    }
    id.serial_number == certificate.tbs.serial_number
}

pub(super) fn ocsp_parse_certificate(raw: &Input) -> Option<Arc<ParsedCertificate>> {
    let parse_options = ParseCertificateOptions { allow_invalid_serial_numbers: true };
    let mut errors = CertErrors::new();
    create_parsed_certificate_from_der(raw, parse_options, Some(&mut errors))
}

fn check_responder_id_matches_certificate(id: &ResponderID, cert: &ParsedCertificate) -> bool {
    match id.r#type {
        ResponderType::Name => {
            let (mut name_rdn, mut cert_rdn) = (Input::default(), Input::default());
            let mut name_parser = der::Parser::new(&id.name);
            let mut cert_parser = der::Parser::new(&cert.tbs.subject_tlv);
            if !name_parser.read_tag(bs::Tag::SEQUENCE, &mut name_rdn) || !cert_parser.read_tag(bs::Tag::SEQUENCE, &mut cert_rdn) {
                return false;
            }
            verify_name_match(&name_rdn, &cert_rdn)
        }
        ResponderType::KeyHash => {
            let mut key: &[u8] = &[];
            if !get_subject_public_key_bytes(&cert.tbs.spki_tlv, &mut key) {
                return false;
            }
            verify_hash(digest::NID::SHA1, &id.key_hash, key)
        }
    }
}

fn verify_authorized_responder_cert(responder_certificate: &ParsedCertificate, issuer_certificate: &ParsedCertificate) -> bool {
    let Some(signature_algorithm) = responder_certificate.signature_algorithm else {
        return false;
    };
    if !verify_signed_data_with_spki(
        signature_algorithm,
        &responder_certificate.tbs_certificate_tlv,
        &responder_certificate.signature_value,
        &issuer_certificate.tbs.spki_tlv,
        None,
    ) {
        return false;
    }
    if !responder_certificate.has_extended_key_usage {
        return false;
    }
    responder_certificate.extended_key_usage.iter().any(|key_purpose_oid| *key_purpose_oid == K_OCSP_SIGNING)
}

fn verify_ocsp_response_signature_given_cert(response: &OCSPResponse, cert: &ParsedCertificate) -> bool {
    verify_signed_data_with_spki(response.signature_algorithm, &response.data, &response.signature, &cert.tbs.spki_tlv, None)
}

fn verify_ocsp_response_signature(
    response: &OCSPResponse,
    response_data: &OCSPResponseData,
    issuer_certificate: &ParsedCertificate,
) -> bool {
    if check_responder_id_matches_certificate(&response_data.responder_id, issuer_certificate)
        && verify_ocsp_response_signature_given_cert(response, issuer_certificate)
    {
        return true;
    }

    for responder_cert_tlv in &response.certs {
        let Some(cur_responder_certificate) = ocsp_parse_certificate(responder_cert_tlv) else {
            continue;
        };
        if !check_responder_id_matches_certificate(&response_data.responder_id, &cur_responder_certificate) {
            continue;
        }
        if !verify_authorized_responder_cert(&cur_responder_certificate, issuer_certificate) {
            continue;
        }
        if verify_ocsp_response_signature_given_cert(response, &cur_responder_certificate) {
            return true;
        }
    }
    false
}

fn parse_ocsp_response_data_extensions(response_extensions: &Input, response_details: &mut OCSPResponseStatus) -> bool {
    let mut extensions = Extensions::new();
    if !parse_extensions(response_extensions, &mut extensions) {
        *response_details = OCSPResponseStatus::ParseResponseDataError;
        return false;
    }
    for ext in extensions.values() {
        if ext.critical {
            *response_details = OCSPResponseStatus::UnhandledCriticalExtension;
            return false;
        }
    }
    true
}

fn parse_ocsp_single_response_extensions(single_extensions: &Input, response_details: &mut OCSPResponseStatus) -> bool {
    let mut extensions = Extensions::new();
    if !parse_extensions(single_extensions, &mut extensions) {
        *response_details = OCSPResponseStatus::ParseResponseDataError;
        return false;
    }
    const CT_OCSP_EXT_OID: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05];
    for ext in extensions.values() {
        if ext.oid == CT_OCSP_EXT_OID {
            continue;
        }
        if ext.critical {
            *response_details = OCSPResponseStatus::UnhandledCriticalExtension;
            return false;
        }
    }
    true
}

fn get_revocation_status_for_cert(
    response_data: &OCSPResponseData,
    cert: &ParsedCertificate,
    issuer_certificate: &ParsedCertificate,
    verify_time_epoch_seconds: i64,
    max_age_seconds: Option<i64>,
    response_details: &mut OCSPResponseStatus,
) -> OCSPRevocationStatus {
    let mut result = OCSPRevocationStatus::Unknown;
    *response_details = OCSPResponseStatus::NoMatchingResponse;

    for single_response_der in &response_data.responses {
        let mut single_response = OCSPSingleResponse::default();
        if !parse_ocsp_single_response(single_response_der, &mut single_response) {
            return OCSPRevocationStatus::Unknown;
        }
        if single_response.has_extensions && !parse_ocsp_single_response_extensions(&single_response.extensions, response_details) {
            return OCSPRevocationStatus::Unknown;
        }

        let mut cert_id = OCSPCertID::default();
        if !parse_ocsp_cert_id(&single_response.cert_id_tlv, &mut cert_id) {
            return OCSPRevocationStatus::Unknown;
        }
        if !check_cert_id_matches_certificate(&cert_id, cert, issuer_certificate) {
            continue;
        }

        let next_update = single_response.has_next_update.then_some(&single_response.next_update);
        if !check_revocation_date_valid(&single_response.this_update, next_update, verify_time_epoch_seconds, max_age_seconds) {
            if *response_details != OCSPResponseStatus::Provided {
                *response_details = OCSPResponseStatus::InvalidDate;
            }
            continue;
        }

        // Among matching responses, revoked takes precedence over unknown,
        // which in turn takes precedence over good.
        if *response_details != OCSPResponseStatus::Provided
            || result == OCSPRevocationStatus::Good
            || single_response.cert_status.status == OCSPRevocationStatus::Revoked
        {
            result = single_response.cert_status.status;
        }
        *response_details = OCSPResponseStatus::Provided;
    }
    result
}

/// A certificate for checkOCSP: raw DER, or already parsed.
enum OCSPCertificate<'a> {
    DER(&'a Input),
    Parsed(&'a Arc<ParsedCertificate>),
}

impl OCSPCertificate<'_> {
    fn parse(&self) -> Option<Arc<ParsedCertificate>> {
        match self {
            OCSPCertificate::DER(raw) => ocsp_parse_certificate(raw),
            OCSPCertificate::Parsed(cert) => Some((*cert).clone()),
        }
    }
}

fn check_ocsp_impl(
    raw_response: &Input,
    certificate: OCSPCertificate,
    issuer_certificate: OCSPCertificate,
    verify_time_epoch_seconds: i64,
    max_age_seconds: Option<i64>,
    response_details: &mut OCSPResponseStatus,
) -> OCSPRevocationStatus {
    *response_details = OCSPResponseStatus::NotChecked;
    if raw_response.empty() {
        *response_details = OCSPResponseStatus::Missing;
        return OCSPRevocationStatus::Unknown;
    }

    let mut response = OCSPResponse::default();
    if !parse_ocsp_response(raw_response, &mut response) {
        *response_details = OCSPResponseStatus::ParseResponseError;
        return OCSPRevocationStatus::Unknown;
    }
    if response.status != OCSP_STATUS_SUCCESSFUL {
        *response_details = OCSPResponseStatus::ErrorResponse;
        return OCSPRevocationStatus::Unknown;
    }
    let mut response_data = OCSPResponseData::default();
    if !parse_ocsp_response_data(&response.data, &mut response_data) {
        *response_details = OCSPResponseStatus::ParseResponseDataError;
        return OCSPRevocationStatus::Unknown;
    }
    if response_data.has_extensions && !parse_ocsp_response_data_extensions(&response_data.extensions, response_details) {
        return OCSPRevocationStatus::Unknown;
    }

    let (Some(certificate), Some(issuer_certificate)) = (certificate.parse(), issuer_certificate.parse()) else {
        *response_details = OCSPResponseStatus::NotChecked;
        return OCSPRevocationStatus::Unknown;
    };
    if response_data.produced_at.less(&certificate.tbs.validity_not_before)
        || response_data.produced_at.greater(&certificate.tbs.validity_not_after)
    {
        *response_details = OCSPResponseStatus::BadProducedAt;
        return OCSPRevocationStatus::Unknown;
    }

    let status = get_revocation_status_for_cert(
        &response_data,
        &certificate,
        &issuer_certificate,
        verify_time_epoch_seconds,
        max_age_seconds,
        response_details,
    );
    if !verify_ocsp_response_signature(&response, &response_data, &issuer_certificate) {
        return OCSPRevocationStatus::Unknown;
    }
    status
}

pub fn check_ocsp_with_der(
    raw_response: &Input,
    certificate_der: &Input,
    issuer_certificate_der: &Input,
    verify_time_epoch_seconds: i64,
    max_age_seconds: Option<i64>,
    response_details: &mut OCSPResponseStatus,
) -> OCSPRevocationStatus {
    check_ocsp_impl(
        raw_response,
        OCSPCertificate::DER(certificate_der),
        OCSPCertificate::DER(issuer_certificate_der),
        verify_time_epoch_seconds,
        max_age_seconds,
        response_details,
    )
}

pub fn check_ocsp(
    raw_response: &Input,
    certificate: &Arc<ParsedCertificate>,
    issuer_certificate: &Arc<ParsedCertificate>,
    verify_time_epoch_seconds: i64,
    max_age_seconds: Option<i64>,
    response_details: &mut OCSPResponseStatus,
) -> OCSPRevocationStatus {
    check_ocsp_impl(
        raw_response,
        OCSPCertificate::Parsed(certificate),
        OCSPCertificate::Parsed(issuer_certificate),
        verify_time_epoch_seconds,
        max_age_seconds,
        response_details,
    )
}

fn append_hash_as_octet_string(md: digest::NID, cbb: &mut bs::CBB, value: &[u8]) -> bool {
    let mut octet_string = bs::CBB::default();
    let mut hash_len = 0;
    let mut hash_buffer = [0; digest::MAX_MD_SIZE];
    cbb.add_asn1(&mut octet_string, bs::Tag::OCTET_STRING)
        && digest::digest(value, &mut hash_buffer, Some(&mut hash_len), md)
        && octet_string.add_bytes(&hash_buffer[..hash_len])
        && cbb.flush()
}

pub fn create_ocsp_request(cert: &ParsedCertificate, issuer: &ParsedCertificate, request_der: &mut Vec<u8>) -> bool {
    request_der.clear();
    let mut cbb = bs::CBB::default();
    const INITIAL_BUFFER_SIZE: usize = 100;
    if !cbb.init(INITIAL_BUFFER_SIZE) {
        return false;
    }

    let mut ocsp_request = bs::CBB::default();
    if !cbb.add_asn1(&mut ocsp_request, bs::Tag::SEQUENCE) {
        return false;
    }
    let mut tbs_request = bs::CBB::default();
    if !ocsp_request.add_asn1(&mut tbs_request, bs::Tag::SEQUENCE) {
        return false;
    }
    let mut request_list = bs::CBB::default();
    if !tbs_request.add_asn1(&mut request_list, bs::Tag::SEQUENCE) {
        return false;
    }
    let mut request = bs::CBB::default();
    if !request_list.add_asn1(&mut request, bs::Tag::SEQUENCE) {
        return false;
    }
    let mut req_cert = bs::CBB::default();
    if !request.add_asn1(&mut req_cert, bs::Tag::SEQUENCE) {
        return false;
    }

    let md = digest::NID::SHA1;
    if !digest::marshal_digest_algorithm(&mut req_cert, md) {
        return false;
    }
    append_hash_as_octet_string(md, &mut req_cert, &issuer.tbs.subject_tlv);
    let mut key_tlv: &[u8] = &[];
    if !get_subject_public_key_bytes(&issuer.tbs.spki_tlv, &mut key_tlv) {
        return false;
    }
    append_hash_as_octet_string(md, &mut req_cert, key_tlv);
    let mut serial_number = bs::CBB::default();
    if !req_cert.add_asn1(&mut serial_number, bs::Tag::INTEGER) {
        return false;
    }
    if !serial_number.add_bytes(&cert.tbs.serial_number) {
        return false;
    }
    cbb.finish(request_der)
}

pub fn create_ocsp_get_url(cert: &ParsedCertificate, issuer: &ParsedCertificate, ocsp_responder_url: &str) -> Option<String> {
    let mut ocsp_request_der = Vec::new();
    if !create_ocsp_request(cert, issuer, &mut ocsp_request_der) {
        return None;
    }
    let mut n = 0;
    if !base64::encoded_length(&mut n, ocsp_request_der.len()) {
        return None;
    }
    let mut encoded = vec![0; n];
    n = base64::encode_block(&mut encoded, &ocsp_request_der);
    let mut b64_encoded = encoded[..n].to_vec();
    b64_encoded = find_and_replace(&b64_encoded, b"+", b"%2B");
    b64_encoded = find_and_replace(&b64_encoded, b"/", b"%2F");
    b64_encoded = find_and_replace(&b64_encoded, b"=", b"%3D");
    let b64_encoded = String::from_utf8(b64_encoded).expect("base64 output is ASCII");
    Some(format!("{ocsp_responder_url}/{b64_encoded}"))
}
