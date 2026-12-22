// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/signature_algorithm.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::digest;
use crate::internal::boringssl::pki::der::{self, Input};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DigestAlgorithm {
    #[default]
    Md2,
    Md4,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    #[default]
    RsaPkcs1Sha1,
    RsaPkcs1Sha256,
    RsaPkcs1Sha384,
    RsaPkcs1Sha512,
    EcdsaSha1,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
    RsaPssSha256,
    RsaPssSha384,
    RsaPssSha512,
    MtcProofDraftPlants04,
    Mldsa44,
    Mldsa65,
    Mldsa87,
}

use DigestAlgorithm::*;
use SignatureAlgorithm::*;

fn is_null(input: &Input) -> bool {
    let mut parser = der::Parser::new(input);
    let mut null_value = Input::default();
    if !parser.read_tag(bs::Tag::NULL, &mut null_value) {
        return false;
    }
    if !null_value.empty() {
        return false;
    }
    !parser.has_more()
}

fn is_null_or_empty(input: &Input) -> bool {
    is_null(input) || input.empty()
}

fn parse_mask_gen_algorithm(input: &Input, mgf1_hash: &mut DigestAlgorithm) -> bool {
    let (mut oid, mut params) = (Input::default(), Input::default());
    if !parse_algorithm_identifier(input, &mut oid, &mut params) {
        return false;
    }
    if oid != K_OID_MGF1 {
        return false;
    }
    parse_hash_algorithm(&params, mgf1_hash)
}

fn parse_rsa_pss(params: &Input) -> Option<SignatureAlgorithm> {
    let mut parser = der::Parser::new(params);
    let mut params_parser = der::Parser::default();
    if !parser.read_sequence(&mut params_parser) {
        return None;
    }
    if parser.has_more() {
        return None;
    }

    let mut field = Input::default();
    let (mut hash, mut mgf1_hash) = (DigestAlgorithm::default(), DigestAlgorithm::default());
    let mut salt_length_parser = der::Parser::default();
    let mut salt_length = 0u64;
    if !params_parser.read_tag(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 0, &mut field)
        || !parse_hash_algorithm(&field, &mut hash)
        || !params_parser.read_tag(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 1, &mut field)
        || !parse_mask_gen_algorithm(&field, &mut mgf1_hash)
        || !params_parser.read_constructed(bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 2, &mut salt_length_parser)
        || !salt_length_parser.read_uint64(&mut salt_length)
        || salt_length_parser.has_more()
        || params_parser.has_more()
    {
        return None;
    }
    if hash != mgf1_hash {
        return None;
    }
    if hash == Sha256 && salt_length == 32 {
        return Some(RsaPssSha256);
    }
    if hash == Sha384 && salt_length == 48 {
        return Some(RsaPssSha384);
    }
    if hash == Sha512 && salt_length == 64 {
        return Some(RsaPssSha512);
    }
    None
}

pub fn parse_algorithm_identifier(input: &Input, algorithm: &mut Input, parameters: &mut Input) -> bool {
    let mut parser = der::Parser::new(input);
    let mut algorithm_identifier_parser = der::Parser::default();
    if !parser.read_sequence(&mut algorithm_identifier_parser) {
        return false;
    }
    if parser.has_more() {
        return false;
    }
    if !algorithm_identifier_parser.read_tag(bs::Tag::OBJECT, algorithm) {
        return false;
    }
    *parameters = Input::default();
    if algorithm_identifier_parser.has_more() && !algorithm_identifier_parser.read_raw_tlv(parameters) {
        return false;
    }
    !algorithm_identifier_parser.has_more()
}

pub fn parse_hash_algorithm(input: &Input, out: &mut DigestAlgorithm) -> bool {
    let mut cbs = bs::CBS::new(input);
    let md = digest::parse_digest_algorithm(&mut cbs);
    *out = match md {
        digest::NID::SHA1 => Sha1,
        digest::NID::SHA256 => Sha256,
        digest::NID::SHA384 => Sha384,
        digest::NID::SHA512 => Sha512,
        _ => return false,
    };
    true
}

pub fn parse_signature_algorithm(algorithm_identifier: &Input) -> Option<SignatureAlgorithm> {
    let (mut oid, mut params) = (Input::default(), Input::default());
    if !parse_algorithm_identifier(algorithm_identifier, &mut oid, &mut params) {
        return None;
    }

    if oid == K_OID_SHA1_WITH_RSA_ENCRYPTION && is_null_or_empty(&params) {
        return Some(RsaPkcs1Sha1);
    }
    if oid == K_OID_SHA256_WITH_RSA_ENCRYPTION && is_null_or_empty(&params) {
        return Some(RsaPkcs1Sha256);
    }
    if oid == K_OID_SHA384_WITH_RSA_ENCRYPTION && is_null_or_empty(&params) {
        return Some(RsaPkcs1Sha384);
    }
    if oid == K_OID_SHA512_WITH_RSA_ENCRYPTION && is_null_or_empty(&params) {
        return Some(RsaPkcs1Sha512);
    }
    if oid == K_OID_SHA1_WITH_RSA_SIGNATURE && is_null_or_empty(&params) {
        return Some(RsaPkcs1Sha1);
    }
    if oid == K_OID_ECDSA_WITH_SHA1 && params.empty() {
        return Some(EcdsaSha1);
    }
    if oid == K_OID_ECDSA_WITH_SHA256 && params.empty() {
        return Some(EcdsaSha256);
    }
    if oid == K_OID_ECDSA_WITH_SHA384 && params.empty() {
        return Some(EcdsaSha384);
    }
    if oid == K_OID_ECDSA_WITH_SHA512 && params.empty() {
        return Some(EcdsaSha512);
    }
    if oid == K_OID_ALG_MLDSA44 && params.empty() {
        return Some(Mldsa44);
    }
    if oid == K_OID_ALG_MLDSA65 && params.empty() {
        return Some(Mldsa65);
    }
    if oid == K_OID_ALG_MLDSA87 && params.empty() {
        return Some(Mldsa87);
    }
    if oid == K_OID_RSA_SSA_PSS {
        return parse_rsa_pss(&params);
    }
    if oid == K_OID_ALG_MTC_PROOF_DRAFT_PLANTS04 && params.empty() {
        return Some(MtcProofDraftPlants04);
    }
    None
}

pub fn get_tls_server_endpoint_digest_algorithm(alg: SignatureAlgorithm) -> Option<DigestAlgorithm> {
    match alg {
        RsaPkcs1Sha1 | EcdsaSha1 => Some(Sha256),
        RsaPkcs1Sha256 | EcdsaSha256 => Some(Sha256),
        RsaPkcs1Sha384 | EcdsaSha384 => Some(Sha384),
        RsaPkcs1Sha512 | EcdsaSha512 => Some(Sha512),
        RsaPssSha256 => Some(Sha256),
        RsaPssSha384 => Some(Sha384),
        RsaPssSha512 => Some(Sha512),
        MtcProofDraftPlants04 | Mldsa44 | Mldsa65 | Mldsa87 => None,
    }
}
