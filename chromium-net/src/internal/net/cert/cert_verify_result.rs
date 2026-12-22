// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/cert_verify_result.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::pki;

pub(super) const CRS_ROOT_ID_PRIVATELY_TRUSTED_ROOT: i32 = 1;
pub(super) const CRS_ROOT_ID_UNKNOWN_ID: i32 = 2;

/// The verified certificate is shared and immutable; cloning a result gives
/// each consumer its own containers (Go: CertVerifyResult.clone).
#[derive(Clone, Debug)]
pub struct CertVerifyResult {
    pub verified_cert: Option<Arc<X509Certificate>>,
    pub cert_status: CertStatus,
    pub public_key_hashes: Vec<[u8; 32]>,
    pub is_issued_by_known_root: bool,
    pub ocsp_result: pki::OCSPVerifyResult,
    pub scts: Vec<SignedCertificateTimestampAndStatus>,
    pub policy_compliance: CTPolicyCompliance,
    pub ct_requirement_status: CTRequirementsStatus,
    /// Zero is reserved and denotes an absent ID.
    pub crs_root_id: i32,
}

/// Neither checked nor known to be good: the C++ OCSPVerifyResult default.
pub(super) fn unknown_ocsp_result() -> pki::OCSPVerifyResult {
    pki::OCSPVerifyResult {
        response_status: pki::OCSPResponseStatus::NotChecked,
        revocation_status: pki::OCSPRevocationStatus::Unknown,
    }
}

impl CertVerifyResult {
    pub fn new() -> CertVerifyResult {
        CertVerifyResult {
            verified_cert: None,
            cert_status: 0,
            public_key_hashes: Vec::new(),
            is_issued_by_known_root: false,
            ocsp_result: unknown_ocsp_result(),
            scts: Vec::new(),
            policy_compliance: CTPolicyCompliance::ComplianceDetailsNotAvailable,
            ct_requirement_status: CTRequirementsStatus::NotRequired,
            crs_root_id: 0,
        }
    }

    /// CertVerifyResult::Reset in net/cert/cert_verify_result.cc leaves the
    /// optional crs_root_id untouched. It starts out absent on construction.
    pub fn reset(&mut self) {
        *self = CertVerifyResult { crs_root_id: self.crs_root_id, ..CertVerifyResult::new() };
    }
}

impl Default for CertVerifyResult {
    fn default() -> CertVerifyResult {
        CertVerifyResult::new()
    }
}
