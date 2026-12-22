// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/internal/revocation_checker.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha::sha256;
use crate::internal::boringssl::pki::{self, der::Input};
use crate::internal::url;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct RevocationPolicy {
    pub(super) check_revocation: bool,
    /// Never set in practice: the proxy client has no CertNetFetcher.
    pub(super) networking_allowed: bool,
    pub(super) crl_allowed: bool,
    pub(super) allow_missing_info: bool,
    pub(super) allow_unable_to_check: bool,
    pub(super) enforce_baseline_requirements: bool,
}

pub(super) const MAX_REVOCATION_LEAF_UPDATE_AGE: i64 = 7 * 86400;
const MAX_REVOCATION_INTERMEDIATE_UPDATE_AGE: i64 = 366 * 86400;

fn mark_certificate_revoked(errs: &mut pki::CertErrors) {
    errs.add_error(pki::ERR_CERTIFICATE_REVOKED);
}

fn is_http_url(uri: &str) -> bool {
    let parsed = url::GURL::new(uri.as_bytes());
    parsed.is_valid() && parsed.scheme() == "http"
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_cert_revocation(
    certs: &pki::ParsedCertificateList,
    i: usize,
    policy: RevocationPolicy,
    stapled: &Input,
    max_age_seconds: Option<i64>,
    now: i64,
    errs: &mut pki::CertErrors,
    result: Option<&mut pki::OCSPVerifyResult>,
) -> bool {
    let cert = &certs[i];
    if let (false, Some(issuer)) = (stapled.empty(), certs.get(i + 1)) {
        let mut details = pki::OCSPResponseStatus::default();
        let status = pki::check_ocsp(stapled, cert, issuer, now, max_age_seconds, &mut details);
        if let Some(result) = result {
            result.response_status = details;
            result.revocation_status = status;
        }
        match status {
            pki::OCSPRevocationStatus::Revoked => {
                mark_certificate_revoked(errs);
                return false;
            }
            pki::OCSPRevocationStatus::Good => return true,
            pki::OCSPRevocationStatus::Unknown => {}
        }
    }
    if !policy.check_revocation {
        return true;
    }
    // The proxy client has no CertNetFetcher. HTTP OCSP and CRL locations
    // still distinguish absent information from an unavailable check.
    let mut found_revocation_info = false;
    if cert.has_authority_info_access && cert.ocsp_uris.iter().any(|uri| is_http_url(uri)) {
        found_revocation_info = true;
    }
    let mut crl_dp_extension = pki::ParsedExtension::default();
    if policy.crl_allowed && cert.get_extension(&pki::CRL_DISTRIBUTION_POINTS_OID, &mut crl_dp_extension) {
        let mut points = Vec::new();
        if pki::parse_crl_distribution_points(&crl_dp_extension.value, &mut points) {
            for point in &points {
                if point.crl_issuer.is_some() {
                    continue;
                }
                if point.reasons.is_some() {
                    continue;
                }
                let Some(fullname) = &point.distribution_point_fullname else {
                    continue;
                };
                if fullname.uniform_resource_identifiers.iter().any(|uri| is_http_url(uri)) {
                    found_revocation_info = true;
                }
            }
        }
    }
    if !found_revocation_info {
        if policy.allow_missing_info {
            return true;
        }
        errs.add_error(pki::ERR_NO_REVOCATION_MECHANISM);
        return false;
    }
    if policy.allow_unable_to_check {
        return true;
    }
    errs.add_error(pki::ERR_UNABLE_TO_CHECK_REVOCATION);
    false
}

pub(super) fn check_validated_chain_revocation(
    certs: &pki::ParsedCertificateList,
    policy: RevocationPolicy,
    stapled: &Input,
    now: i64,
    errs: &mut pki::CertPathErrors,
    result: &mut pki::OCSPVerifyResult,
) {
    *result = unknown_ocsp_result();
    for reverse in 0..certs.len() {
        let i = certs.len() - reverse - 1;
        if reverse == 0 {
            continue;
        }
        let no_staple = Input::default();
        let (raw, out) = if i == 0 { (stapled, Some(&mut *result)) } else { (&no_staple, None) };
        let max_age_seconds = policy.enforce_baseline_requirements.then_some(if i == 0 {
            MAX_REVOCATION_LEAF_UPDATE_AGE
        } else {
            MAX_REVOCATION_INTERMEDIATE_UPDATE_AGE
        });
        if !check_cert_revocation(certs, i, policy, raw, max_age_seconds, now, errs.get_errors_for_cert(i), out) {
            break;
        }
    }
}

pub(super) fn check_chain_revocation_using_crl_set(
    set: &CRLSet,
    certs: &pki::ParsedCertificateList,
    errs: &mut pki::CertPathErrors,
) -> CRLSetResult {
    let mut issuer_spki_hash = [0; 32];
    for reverse in 0..certs.len() {
        let i = certs.len() - reverse - 1;
        let cert = &certs[i];
        let is_root = reverse == 0;
        let is_target = i == 0;
        let spki_hash = sha256(&cert.tbs.spki_tlv);
        let mut result = set.check_spki(&spki_hash);
        if result != CRLSetResult::Revoked {
            result = set.check_subject(&cert.tbs.subject_tlv, &spki_hash);
        }
        if result != CRLSetResult::Revoked && !is_root {
            result = set.check_serial(&cert.tbs.serial_number, &issuer_spki_hash);
        }
        issuer_spki_hash = spki_hash;
        match result {
            CRLSetResult::Revoked => {
                mark_certificate_revoked(errs.get_errors_for_cert(i));
                return CRLSetResult::Revoked;
            }
            CRLSetResult::Unknown => {}
            CRLSetResult::Good => {
                if is_target && !set.is_expired() {
                    return CRLSetResult::Good;
                }
            }
        }
    }
    CRLSetResult::Unknown
}
