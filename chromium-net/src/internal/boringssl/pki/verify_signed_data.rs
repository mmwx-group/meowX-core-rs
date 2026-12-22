// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/verify_signed_data.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::fipsmodule::sha;
use crate::internal::boringssl::crypto::{digest, evp, rsa};
use crate::internal::boringssl::pki::der::{BitString, Input};

pub fn parse_public_key(spki: &Input) -> Option<evp::PKey> {
    let algs = [&evp::RSA, &evp::EC_P256, &evp::EC_P384, &evp::EC_P521, &evp::MLDSA44, &evp::MLDSA65, &evp::MLDSA87];
    evp::pkey_from_subject_public_key_info(spki, &algs)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheValue {
    CacheValid,
    CacheInvalid,
    CacheUnknown,
}

/// SignatureVerifyCache corresponds to include/openssl/pki/signature_verify_cache.h.
pub trait SignatureVerifyCache {
    fn store(&self, key: &[u8], value: CacheValue);
    fn check(&self, key: &[u8]) -> CacheValue;
}

// The C++ cache hashes integers in native memory order.
fn sha256_update_with_length_prefixed_data(ctx: &mut sha::Sha256Ctx, data: &[u8]) {
    sha::sha256_update(ctx, &(data.len() as u64).to_ne_bytes());
    sha::sha256_update(ctx, data);
}

const VERIFY_CACHE_KEY_VERSION: u32 = 1;

/// Empty on failure.
pub(super) fn signature_verify_cache_key(
    algorithm_name: &str,
    signed_data: &[u8],
    signature_value_bytes: &[u8],
    public_key: &evp::PKey,
) -> Vec<u8> {
    let mut public_key_cbb = bs::CBB::default();
    let mut cache_digest = [0; sha::SHA256_DIGEST_LENGTH];
    if !public_key_cbb.init(128) || !evp::marshal_public_key(&mut public_key_cbb, public_key) {
        return Vec::new();
    }

    let mut s_ctx = sha::Sha256Ctx::default();
    sha::sha256_init(&mut s_ctx);
    sha::sha256_update(&mut s_ctx, &VERIFY_CACHE_KEY_VERSION.to_ne_bytes());
    sha256_update_with_length_prefixed_data(&mut s_ctx, algorithm_name.as_bytes());
    sha256_update_with_length_prefixed_data(&mut s_ctx, &public_key_cbb.data());
    sha256_update_with_length_prefixed_data(&mut s_ctx, signature_value_bytes);
    sha256_update_with_length_prefixed_data(&mut s_ctx, signed_data);
    sha::sha256_final(&mut cache_digest, &mut s_ctx);
    cache_digest.to_vec()
}

pub fn verify_signed_data(
    algorithm: SignatureAlgorithm,
    signed_data: &[u8],
    signature_value: &BitString,
    public_key: &evp::PKey,
    cache: Option<&dyn SignatureVerifyCache>,
) -> bool {
    use evp::KeyID;
    let (expected_pkey_id, md, is_rsa_pss, cache_algorithm_name) = match algorithm {
        SignatureAlgorithm::RsaPkcs1Sha1 => (KeyID::RSA, digest::NID::SHA1, false, "RsaPkcs1Sha1"),
        SignatureAlgorithm::RsaPkcs1Sha256 => (KeyID::RSA, digest::NID::SHA256, false, "RsaPkcs1Sha256"),
        SignatureAlgorithm::RsaPkcs1Sha384 => (KeyID::RSA, digest::NID::SHA384, false, "RsaPkcs1Sha384"),
        SignatureAlgorithm::RsaPkcs1Sha512 => (KeyID::RSA, digest::NID::SHA512, false, "RsaPkcs1Sha512"),
        SignatureAlgorithm::EcdsaSha1 => (KeyID::EC, digest::NID::SHA1, false, "EcdsaSha1"),
        SignatureAlgorithm::EcdsaSha256 => (KeyID::EC, digest::NID::SHA256, false, "EcdsaSha256"),
        SignatureAlgorithm::EcdsaSha384 => (KeyID::EC, digest::NID::SHA384, false, "EcdsaSha384"),
        SignatureAlgorithm::EcdsaSha512 => (KeyID::EC, digest::NID::SHA512, false, "EcdsaSha512"),
        SignatureAlgorithm::RsaPssSha256 => (KeyID::RSA, digest::NID::SHA256, true, "RsaPssSha256"),
        SignatureAlgorithm::RsaPssSha384 => (KeyID::RSA, digest::NID::SHA384, true, "RsaPssSha384"),
        SignatureAlgorithm::RsaPssSha512 => (KeyID::RSA, digest::NID::SHA512, true, "RsaPssSha512"),
        SignatureAlgorithm::MtcProofDraftPlants04 => return false,
        SignatureAlgorithm::Mldsa44 => (KeyID::MLDSA44, digest::NID::UNDEF, false, "Mldsa44"),
        SignatureAlgorithm::Mldsa65 => (KeyID::MLDSA65, digest::NID::UNDEF, false, "Mldsa65"),
        SignatureAlgorithm::Mldsa87 => (KeyID::MLDSA87, digest::NID::UNDEF, false, "Mldsa87"),
    };
    if expected_pkey_id != public_key.id() {
        return false;
    }
    if signature_value.unused_bits() != 0 {
        return false;
    }
    let signature_value_bytes = signature_value.bytes();
    let mut cache_key = Vec::new();
    if let Some(cache) = cache {
        cache_key = signature_verify_cache_key(cache_algorithm_name, signed_data, signature_value_bytes, public_key);
        if !cache_key.is_empty() {
            match cache.check(&cache_key) {
                CacheValue::CacheValid => return true,
                CacheValue::CacheInvalid => return false,
                CacheValue::CacheUnknown => {}
            }
        }
    }
    let mut ctx = evp::MDContext::default();
    if !ctx.digest_verify_init(md, public_key) {
        return false;
    }
    if is_rsa_pss {
        let Some(pctx) = ctx.pkey_context() else {
            return false;
        };
        if !pctx.set_rsa_padding(rsa::PKCS1_PSS_PADDING) || !pctx.set_rsa_pss_salt_len(rsa::PSS_SALT_LEN_DIGEST) {
            return false;
        }
    }
    let ret = ctx.digest_verify(signature_value_bytes, signed_data);
    if let Some(cache) = cache.filter(|_| !cache_key.is_empty()) {
        cache.store(&cache_key, if ret { CacheValue::CacheValid } else { CacheValue::CacheInvalid });
    }
    ret
}

pub fn verify_signed_data_with_spki(
    algorithm: SignatureAlgorithm,
    signed_data: &[u8],
    signature_value: &BitString,
    spki: &Input,
    cache: Option<&dyn SignatureVerifyCache>,
) -> bool {
    let Some(public_key) = parse_public_key(spki) else {
        return false;
    };
    verify_signed_data(algorithm, signed_data, signature_value, &public_key, cache)
}
