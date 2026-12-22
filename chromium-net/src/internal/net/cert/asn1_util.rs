// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/asn1_util.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{self, Input};

const VERSION_TAG: bs::Tag = bs::Tag(bs::Tag::CONSTRUCTED.0 | bs::Tag::CONTEXT_SPECIFIC.0);

fn seek_to_issuer(input: &Input, tbs: &mut der::Parser) -> bool {
    let mut parser = der::Parser::new(input);
    let mut certificate = der::Parser::default();
    if !parser.read_sequence(&mut certificate) {
        return false;
    }
    if parser.has_more() {
        return false;
    }
    if !certificate.read_sequence(tbs) {
        return false;
    }
    let mut unused = false;
    if !tbs.skip_optional_tag(VERSION_TAG, &mut unused) {
        return false;
    }
    if !tbs.skip_tag(bs::Tag::INTEGER) {
        return false;
    }
    if !tbs.skip_tag(bs::Tag::SEQUENCE) {
        return false;
    }
    true
}

fn seek_to_subject(input: &Input, tbs: &mut der::Parser) -> bool {
    if !seek_to_issuer(input, tbs) {
        return false;
    }
    if !tbs.skip_tag(bs::Tag::SEQUENCE) {
        return false;
    }
    if !tbs.skip_tag(bs::Tag::SEQUENCE) {
        return false;
    }
    true
}

fn seek_to_spki(input: &Input, tbs: &mut der::Parser) -> bool {
    seek_to_subject(input, tbs) && tbs.skip_tag(bs::Tag::SEQUENCE)
}

pub(super) fn extract_spki_from_der_cert(cert: &Input, out: &mut Input) -> bool {
    let mut parser = der::Parser::default();
    if !seek_to_spki(cert, &mut parser) {
        return false;
    }
    let mut spki = Input::default();
    if !parser.read_raw_tlv(&mut spki) {
        return false;
    }
    *out = spki;
    true
}

pub(super) fn extract_signature_algorithms_from_der_cert(
    cert: &Input,
    cert_sequence: &mut Input,
    tbs_sequence: &mut Input,
) -> bool {
    let mut parser = der::Parser::new(cert);
    let mut certificate = der::Parser::default();
    if !parser.read_sequence(&mut certificate) {
        return false;
    }
    let mut tbs = der::Parser::default();
    if !certificate.read_sequence(&mut tbs) {
        return false;
    }
    let mut unused = false;
    if !tbs.skip_optional_tag(VERSION_TAG, &mut unused) {
        return false;
    }
    if !tbs.skip_tag(bs::Tag::INTEGER) {
        return false;
    }
    let mut tbs_algorithm = Input::default();
    if !tbs.read_raw_tlv(&mut tbs_algorithm) {
        return false;
    }
    let mut cert_algorithm = Input::default();
    if !certificate.read_raw_tlv(&mut cert_algorithm) {
        return false;
    }
    *cert_sequence = cert_algorithm;
    *tbs_sequence = tbs_algorithm;
    true
}
