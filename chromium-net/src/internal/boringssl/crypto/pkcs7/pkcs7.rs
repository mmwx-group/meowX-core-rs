// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/pkcs7/pkcs7.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package pkcs7 extracts certificates from PKCS #7 messages.

use crate::internal::boringssl::crypto::bytestring::{Tag, CBS};

const SIGNED_DATA_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

const EXPLICIT0: Tag = Tag(Tag::CONTEXT_SPECIFIC.0 | Tag::CONSTRUCTED.0);

/// parse_header consumes one ASN.1 value, converting BER only as necessary.
/// It leaves the cursor immediately after the SignedData content field.
///
/// `out` points into `der_bytes` if the input was BER, and into the input otherwise.
pub(super) fn parse_header<'a: 'o, 'o>(
    der_bytes: &'o mut Vec<u8>,
    out: &mut CBS<'o>,
    source: &mut CBS<'a>,
) -> bool {
    let original = *source;
    let mut storage = Vec::new();
    let mut input = CBS::default();
    let mut content_info = CBS::default();
    let mut content_type = CBS::default();
    let mut wrapped_signed_data = CBS::default();
    let mut signed_data = CBS::default();
    let mut version = 0u64;
    *der_bytes = Vec::new();
    if !source.asn1_ber_to_der(&mut input, &mut storage) {
        return false;
    }
    let input_start = input.data().as_ptr() as usize;
    if !input.get_asn1(&mut content_info, Tag::SEQUENCE)
        || !content_info.get_asn1(&mut content_type, Tag::OBJECT)
    {
        return false;
    }
    if !content_type.mem_equal(&SIGNED_DATA_OID) {
        return false;
    }
    if !content_info.get_asn1(&mut wrapped_signed_data, EXPLICIT0)
        || !wrapped_signed_data.get_asn1(&mut signed_data, Tag::SEQUENCE)
        || !signed_data.get_asn1_uint64(&mut version)
        || !signed_data.get_asn1(&mut CBS::default(), Tag::SET)
        || !signed_data.get_asn1(&mut CBS::default(), Tag::SEQUENCE)
    {
        return false;
    }
    if version < 1 {
        return false;
    }
    // `signed_data` borrows the local `storage`. Find the same range again in the buffer
    // the caller keeps.
    let start = signed_data.data().as_ptr() as usize - input_start;
    let end = start + signed_data.len();
    if storage.is_empty() {
        out.init(&original.data()[start..end]);
    } else {
        *der_bytes = storage;
        out.init(&der_bytes[start..end]);
    }
    true
}

/// GetRawCertificates extracts the optional \[0\] set without interpreting any
/// signer data. An invalid member rolls back the entire batch.
pub fn get_raw_certificates(out: &mut Vec<Vec<u8>>, source: &mut CBS<'_>) -> bool {
    let initial_certs_len = out.len();
    let ret = append_raw_certificates(out, source);
    if !ret {
        out.truncate(initial_certs_len);
    }
    ret
}

// The part of GetRawCertificates that ends in `goto done` on failure.
fn append_raw_certificates(out: &mut Vec<Vec<u8>>, source: &mut CBS<'_>) -> bool {
    let mut der_bytes = Vec::new();
    let mut signed_data = CBS::default();
    let mut certificates = CBS::default();
    let mut has_certificates = false;
    if !parse_header(&mut der_bytes, &mut signed_data, source)
        || !signed_data.get_optional_asn1(Some(&mut certificates), Some(&mut has_certificates), EXPLICIT0)
    {
        return false;
    }
    if !has_certificates {
        certificates.init(&[]);
    }
    while certificates.len() > 0 {
        let mut cert = CBS::default();
        if !certificates.get_asn1_element(&mut cert, Tag::SEQUENCE) {
            return false;
        }
        out.push(cert.data().to_vec());
    }
    true
}
