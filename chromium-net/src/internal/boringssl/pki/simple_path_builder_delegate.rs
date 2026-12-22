// Copyright 2017 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/simple_path_builder_delegate.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::{ec, evp};

const K_RSA_MODULUS_TOO_SMALL: CertErrorID = CertErrorID("RSA modulus too small");
const K_UNACCEPTABLE_CURVE_FOR_ECDSA: CertErrorID = CertErrorID("Only P-256, P-384, P-521 are supported for ECDSA");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DigestPolicy {
    #[default]
    Strong,
    WeakAllowSha1,
}

/// SimplePathBuilderDelegate holds the algorithm policy from the upstream
/// delegate.
#[derive(Clone, Copy, Debug, Default)]
pub struct SimplePathBuilderDelegate {
    pub min_rsa_modulus_length_bits: u64,
    pub digest_policy: DigestPolicy,
}

fn is_acceptable_curve_for_ecdsa(group: Option<&ec::Group>) -> bool {
    group.is_some_and(|group| [&ec::P256, &ec::P384, &ec::P521].iter().any(|curve| std::ptr::eq(group, *curve)))
}

impl VerifyCertificateChainDelegate for SimplePathBuilderDelegate {
    fn is_signature_algorithm_acceptable(&self, algorithm: SignatureAlgorithm, _errors: &mut CertErrors) -> bool {
        match algorithm {
            SignatureAlgorithm::RsaPkcs1Sha1 | SignatureAlgorithm::EcdsaSha1 => self.digest_policy == DigestPolicy::WeakAllowSha1,
            SignatureAlgorithm::RsaPkcs1Sha256
            | SignatureAlgorithm::RsaPkcs1Sha384
            | SignatureAlgorithm::RsaPkcs1Sha512
            | SignatureAlgorithm::EcdsaSha256
            | SignatureAlgorithm::EcdsaSha384
            | SignatureAlgorithm::EcdsaSha512
            | SignatureAlgorithm::RsaPssSha256
            | SignatureAlgorithm::RsaPssSha384
            | SignatureAlgorithm::RsaPssSha512
            | SignatureAlgorithm::MtcProofDraftPlants04
            | SignatureAlgorithm::Mldsa44
            | SignatureAlgorithm::Mldsa65
            | SignatureAlgorithm::Mldsa87 => true,
        }
    }

    fn is_public_key_acceptable(&self, key: &evp::PKey, errors: &mut CertErrors) -> bool {
        let pkey_id = key.id();
        if pkey_id == evp::KeyID::RSA {
            let bits = key.bits() as u64;
            if bits < self.min_rsa_modulus_length_bits {
                errors.add_warning_with_params(
                    K_RSA_MODULUS_TOO_SMALL,
                    create_cert_error_params2_size_t("actual", bits, "minimum", self.min_rsa_modulus_length_bits),
                );
                return false;
            }
            return true;
        }
        if pkey_id == evp::KeyID::EC {
            if !is_acceptable_curve_for_ecdsa(key.get_ec_curve_nid()) {
                errors.add_warning(K_UNACCEPTABLE_CURVE_FOR_ECDSA);
                return false;
            }
            return true;
        }
        pkey_id == evp::KeyID::MLDSA44 || pkey_id == evp::KeyID::MLDSA65 || pkey_id == evp::KeyID::MLDSA87
    }

    fn get_verify_cache(&self) -> Option<&dyn SignatureVerifyCache> {
        None
    }

    fn accept_pre_certificates(&self) -> bool {
        false
    }

    fn get_mtc_cosigner(&self, _id: &[u8]) -> Option<MTCCosigner> {
        None
    }

    fn is_cosignature_verification_result_acceptable(&self, _anchor: &MTCAnchor, _valid_additional_cosigners: &[Vec<u8>]) -> bool {
        true
    }

    fn is_debug_log_enabled(&self) -> bool {
        false
    }

    fn debug_log(&self, _msg: &str) {}
}

impl CertPathBuilderDelegate for SimplePathBuilderDelegate {
    fn check_path_after_verification(&self, _builder: &CertPathBuilder, _path: &mut CertPathBuilderResultPath) {}

    fn is_deadline_expired(&self) -> bool {
        false
    }
}
