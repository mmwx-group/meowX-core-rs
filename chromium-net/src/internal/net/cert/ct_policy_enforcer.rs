// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/{do_nothing_ct_verifier,ct_policy_enforcer,require_ct_delegate}.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::base::Time;
use crate::internal::boringssl::pki::der::Input;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CTPolicyCompliance {
    CompliesViaSCTs,
    NotEnoughSCTs,
    NotDiverseSCTs,
    BuildNotTimely,
    ComplianceDetailsNotAvailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CTRequirementsStatus {
    NotRequired,
    RequirementsMet,
    RequirementsNotMet,
    RequirementOverridden,
    RequirementOverriddenAppliesAcrossNames,
}

pub(super) const SCT_STATUS_OK: u32 = 3;

#[derive(Clone, Debug, Default)]
pub struct SignedCertificateTimestamp {
    pub(super) log_id: Vec<u8>,
    pub(super) timestamp: Time,
}

#[derive(Clone, Debug, Default)]
pub struct SignedCertificateTimestampAndStatus {
    pub(super) sct: Arc<SignedCertificateTimestamp>,
    pub(super) status: u32,
}

/// CertVerifier's default factory pairs DoNothingCTVerifier with
/// DefaultCTPolicyEnforcer. There is no log list or RequireCTDelegate.
#[derive(Clone, Copy, Default)]
pub(super) struct DoNothingCTVerifier;

impl DoNothingCTVerifier {
    pub(super) fn verify(
        &self,
        _cert: Option<&X509Certificate>,
        _stapled_ocsp_response: &Input,
        _sct_list_from_tls_extension: &Input,
        _current_time: Time,
        output_scts: &mut Vec<SignedCertificateTimestampAndStatus>,
    ) {
        output_scts.clear();
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct DefaultCTPolicyEnforcer;

impl DefaultCTPolicyEnforcer {
    pub(super) fn check_compliance(
        &self,
        _cert: Option<&X509Certificate>,
        _verified_scts: &[Arc<SignedCertificateTimestamp>],
        _current_time: Time,
    ) -> CTPolicyCompliance {
        CTPolicyCompliance::BuildNotTimely
    }

    pub(super) fn get_log_disqualification_time(&self, _log_id: &[u8]) -> Option<Time> {
        None
    }

    pub(super) fn is_ct_enabled(&self) -> bool {
        false
    }

    pub(super) fn is_log_data_timely(&self, _now: Time) -> bool {
        false
    }
}

pub(super) fn check_ct_requirements(
    _hostname: &str,
    is_issued_by_known_root: bool,
    _public_key_hashes: &[[u8; 32]],
    _cert: Option<&X509Certificate>,
    policy_compliance: CTPolicyCompliance,
) -> CTRequirementsStatus {
    if !is_issued_by_known_root {
        return CTRequirementsStatus::NotRequired;
    }
    if policy_compliance == CTPolicyCompliance::CompliesViaSCTs || policy_compliance == CTPolicyCompliance::BuildNotTimely {
        return CTRequirementsStatus::RequirementsMet;
    }
    CTRequirementsStatus::RequirementsNotMet
}
