// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/cert_verify_proc_builtin.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::sync::Arc;

use super::*;
use crate::internal::base::{time_ticks_now, version_info, Time, TimeDelta, TimeTicks};
use crate::internal::boringssl::crypto::evp;
use crate::internal::boringssl::crypto::fipsmodule::sha::sha256;
use crate::internal::boringssl::pki::{self, der, der::Input, VerifyCertificateChainDelegate};
use crate::internal::net::base::{self, NetError};

const MAX_VERIFICATION_TIME: TimeDelta = TimeDelta::from_seconds(60);
const PER_ATTEMPT_MIN_VERIFICATION_TIME_LIMIT: TimeDelta = TimeDelta::from_seconds(5);
const MIN_RSA_MODULUS_LENGTH_BITS: u64 = 1024;
const PATH_BUILDER_ITERATION_LIMIT: u32 = 20;
pub(super) const PATH_LACKS_EV_POLICY: pki::CertErrorID = pki::CertErrorID("Path does not have an EV policy");
pub(super) const CERT_VALIDITY_TOO_LONG: pki::CertErrorID = pki::CertErrorID("Cert validity too long");
pub(super) const CHROME_ROOT_CONSTRAINTS_FAILED: pki::CertErrorID = pki::CertErrorID("Path does not satisfy CRS constraints");
pub(super) const CT_REQUIREMENTS_NOT_MET: pki::CertErrorID = pki::CertErrorID("Path does not meet CT requirements");

pub(super) fn no_revocation_checking() -> RevocationPolicy {
    RevocationPolicy {
        check_revocation: false,
        networking_allowed: false,
        crl_allowed: false,
        allow_missing_info: true,
        allow_unable_to_check: true,
        enforce_baseline_requirements: false,
    }
}

fn get_ev_policy_oids(ev_metadata: &EVRootCAMetadata, cert: &pki::ParsedCertificate) -> pki::PolicySet {
    let mut set = pki::PolicySet::new();
    if !cert.has_policy_oids {
        return set;
    }
    for oid in &cert.policy_oids {
        if ev_metadata.is_ev_policy_oid(oid) {
            set.insert(oid.clone());
        }
    }
    set
}

fn is_ev_candidate(ev_metadata: &EVRootCAMetadata, cert: &pki::ParsedCertificate) -> bool {
    !get_ev_policy_oids(ev_metadata, cert).is_empty()
}

fn append_public_key_hashes(path: &pki::CertPathBuilderResultPath, hashes: &mut Vec<[u8; 32]>) {
    for cert in &path.certs {
        hashes.push(sha256(&cert.tbs.spki_tlv));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum VerificationType {
    #[default]
    EV,
    DV,
}

pub(super) struct PathBuilderDelegateDataImpl {
    pub(super) stapled_ocsp_verify_result: pki::OCSPVerifyResult,
    pub(super) scts: Vec<SignedCertificateTimestampAndStatus>,
    pub(super) ct_policy_compliance: CTPolicyCompliance,
    pub(super) ct_requirement_status: CTRequirementsStatus,
}

fn get_path_builder_delegate_data(path: &pki::CertPathBuilderResultPath) -> Option<&PathBuilderDelegateDataImpl> {
    path.delegate_data.as_ref()?.downcast_ref()
}

pub(super) fn get_or_create_path_builder_delegate_data(
    path: &mut pki::CertPathBuilderResultPath,
) -> &mut PathBuilderDelegateDataImpl {
    path.delegate_data
        .get_or_insert_with(|| {
            Box::new(PathBuilderDelegateDataImpl {
                stapled_ocsp_verify_result: unknown_ocsp_result(),
                scts: Vec::new(),
                ct_policy_compliance: CTPolicyCompliance::ComplianceDetailsNotAvailable,
                ct_requirement_status: CTRequirementsStatus::NotRequired,
            })
        })
        .downcast_mut()
        .expect("the delegate data of a path belongs to its delegate")
}

pub(super) struct PathBuilderDelegateImpl<'a> {
    simple: pki::SimplePathBuilderDelegate,
    hostname: &'a str,
    crl_set: &'a CRLSet,
    pub(super) ct_verifier: DoNothingCTVerifier,
    pub(super) ct_policy_enforcer: DefaultCTPolicyEnforcer,
    verification_type: VerificationType,
    pub(super) flags: u32,
    trust_store: &'a CertVerifyProcTrustStore<'a>,
    stapled_leaf_ocsp_response: &'a Input,
    sct_list_from_tls_extension: &'a Input,
    ev_metadata: &'a EVRootCAMetadata,
    deadline: TimeTicks,
    current_time: Time,
    checked_revocation_for_some_path: &'a Cell<bool>,
    ctx: &'a StopFlag,
}

impl<'a> PathBuilderDelegateImpl<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        ctx: &'a StopFlag,
        hostname: &'a str,
        crl_set: &'a CRLSet,
        verification_type: VerificationType,
        flags: u32,
        trust_store: &'a CertVerifyProcTrustStore<'a>,
        stapled_leaf_ocsp_response: &'a Input,
        sct_list_from_tls_extension: &'a Input,
        ev_metadata: &'a EVRootCAMetadata,
        deadline: TimeTicks,
        current_time: Time,
        checked_revocation_for_some_path: &'a Cell<bool>,
    ) -> PathBuilderDelegateImpl<'a> {
        PathBuilderDelegateImpl {
            simple: pki::SimplePathBuilderDelegate {
                min_rsa_modulus_length_bits: MIN_RSA_MODULUS_LENGTH_BITS,
                digest_policy: pki::DigestPolicy::Strong,
            },
            hostname,
            crl_set,
            ct_verifier: DoNothingCTVerifier,
            ct_policy_enforcer: DefaultCTPolicyEnforcer,
            verification_type,
            flags,
            trust_store,
            stapled_leaf_ocsp_response,
            sct_list_from_tls_extension,
            ev_metadata,
            deadline,
            current_time,
            checked_revocation_for_some_path,
            ctx,
        }
    }

    fn check_path_after_verification_impl(&self, path: &mut pki::CertPathBuilderResultPath) {
        get_or_create_path_builder_delegate_data(path);
        let mut cert_for_ct_verify = None;
        if path.trust_anchor.mtc.is_none() {
            let intermediates = path.certs.get(1).map(|cert| cert.cert.clone()).into_iter().collect();
            cert_for_ct_verify = create_from_buffer(path.certs[0].cert.clone(), intermediates);
            self.ct_verifier.verify(
                cert_for_ct_verify.as_deref(),
                self.stapled_leaf_ocsp_response,
                self.sct_list_from_tls_extension,
                self.current_time,
                &mut get_or_create_path_builder_delegate_data(path).scts,
            );
        }
        // The client configures no additional constrained trust anchors.
        self.check_chrome_root_constraints(path);
        if !path.is_valid() {
            return;
        }
        if self.verification_type == VerificationType::EV && !self.conforms_to_ev_policy(path) {
            path.errors.get_errors_for_cert(0).add_error(PATH_LACKS_EV_POLICY);
            return;
        }
        let policy = self.choose_revocation_policy(&path.certs);
        match check_chain_revocation_using_crl_set(self.crl_set, &path.certs, &mut path.errors) {
            CRLSetResult::Revoked => return,
            CRLSetResult::Good => {}
            CRLSetResult::Unknown => {}
        }
        if path.trust_anchor.mtc.is_some() {
            // The compiled store has no MTC signer data for CheckMTCRevocationAndPolicy.
            return;
        }
        if policy.check_revocation {
            self.checked_revocation_for_some_path.set(true);
        }
        let mut stapled_ocsp_verify_result = unknown_ocsp_result();
        check_validated_chain_revocation(
            &path.certs,
            policy,
            self.stapled_leaf_ocsp_response,
            self.current_time.unix(),
            &mut path.errors,
            &mut stapled_ocsp_verify_result,
        );
        get_or_create_path_builder_delegate_data(path).stapled_ocsp_verify_result = stapled_ocsp_verify_result;
        self.check_certificate_transparency(path, cert_for_ct_verify.as_deref());
    }

    fn check_certificate_transparency(&self, path: &mut pki::CertPathBuilderResultPath, cert: Option<&X509Certificate>) {
        if !self.ct_policy_enforcer.is_ct_enabled() {
            return;
        }
        let verified: Vec<_> = get_or_create_path_builder_delegate_data(path)
            .scts
            .iter()
            .filter(|item| item.status == SCT_STATUS_OK)
            .map(|item| item.sct.clone())
            .collect();
        let ct_policy_compliance = self.ct_policy_enforcer.check_compliance(cert, &verified, self.current_time);
        let mut hashes = Vec::new();
        append_public_key_hashes(path, &mut hashes);
        let issued_by_known_root = path.get_trusted_cert().is_some_and(|trusted| self.trust_store.is_known_root(trusted));
        let ct_requirement_status =
            check_ct_requirements(self.hostname, issued_by_known_root, &hashes, cert, ct_policy_compliance);
        let data = get_or_create_path_builder_delegate_data(path);
        data.ct_policy_compliance = ct_policy_compliance;
        data.ct_requirement_status = ct_requirement_status;
        if ct_requirement_status == CTRequirementsStatus::RequirementsNotMet {
            path.errors.get_errors_for_cert(0).add_error(CT_REQUIREMENTS_NOT_MET);
        }
    }

    fn valid_scts(&self, scts: &[SignedCertificateTimestampAndStatus]) -> Vec<Arc<SignedCertificateTimestamp>> {
        let mut valid = Vec::new();
        for item in scts {
            if item.status != SCT_STATUS_OK {
                continue;
            }
            let at = self.ct_policy_enforcer.get_log_disqualification_time(&item.sct.log_id);
            if at.is_some_and(|at| self.current_time >= at) {
                continue;
            }
            valid.push(item.sct.clone());
        }
        valid
    }

    pub(super) fn check_path_satisfies_chrome_root_constraint(
        &self,
        path: &mut pki::CertPathBuilderResultPath,
        constraint: &ChromeRootCertConstraints,
    ) -> bool {
        let data = get_or_create_path_builder_delegate_data(path);
        if self.ct_policy_enforcer.is_ct_enabled()
            && self.ct_policy_enforcer.is_log_data_timely(self.current_time)
            && constraint.sct_not_after != 0
        {
            let sct_not_after = Time::from_unix_microseconds(constraint.sct_not_after * 1_000_000);
            if !self.valid_scts(&data.scts).iter().any(|sct| sct.timestamp <= sct_not_after) {
                return false;
            }
        }
        if constraint.min_version.is_valid() && version_info::get_version().compare_to(&constraint.min_version) < 0 {
            return false;
        }
        if constraint.max_version_exclusive.is_valid()
            && version_info::get_version().compare_to(&constraint.max_version_exclusive) >= 0
        {
            return false;
        }
        true
    }

    pub(super) fn check_chrome_root_constraints(&self, path: &mut pki::CertPathBuilderResultPath) {
        if self.trust_store.is_non_chrome_root_store_trust_anchor(&path.certs[path.certs.len() - 1]) {
            return;
        }
        let constraints = self.trust_store.get_chrome_root_constraints(path);
        if constraints.is_empty() {
            return;
        }
        if !constraints.iter().any(|constraint| self.check_path_satisfies_chrome_root_constraint(path, constraint)) {
            path.errors.get_other_errors().add_error(CHROME_ROOT_CONSTRAINTS_FAILED);
        }
    }

    pub(super) fn choose_revocation_policy(&self, certs: &pki::ParsedCertificateList) -> RevocationPolicy {
        if self.flags & PROC_VERIFY_DISABLE_NETWORK_FETCHES != 0 {
            return no_revocation_checking();
        }
        let is_known_root = certs.last().is_some_and(|root| self.trust_store.is_known_root(root));
        if self.flags & PROC_VERIFY_REV_CHECKING_REQUIRED_LOCAL_ANCHORS != 0 && !certs.is_empty() && !is_known_root {
            return RevocationPolicy {
                check_revocation: true,
                networking_allowed: true,
                crl_allowed: true,
                allow_missing_info: false,
                allow_unable_to_check: false,
                enforce_baseline_requirements: false,
            };
        }
        if self.flags & PROC_VERIFY_REV_CHECKING_ENABLED != 0 {
            return RevocationPolicy {
                check_revocation: true,
                networking_allowed: true,
                crl_allowed: !is_known_root,
                allow_missing_info: true,
                allow_unable_to_check: true,
                enforce_baseline_requirements: is_known_root,
            };
        }
        no_revocation_checking()
    }

    fn conforms_to_ev_policy(&self, path: &pki::CertPathBuilderResultPath) -> bool {
        let Some(root) = path.get_trusted_cert() else {
            return false;
        };
        let root_fingerprint = sha256(&root.cert);
        path.user_constrained_policy_set.iter().any(|oid| self.ev_metadata.has_ev_policy_oid(&root_fingerprint, oid))
    }
}

/// Go embeds SimplePathBuilderDelegate and C++ derives from it.
impl VerifyCertificateChainDelegate for PathBuilderDelegateImpl<'_> {
    fn is_signature_algorithm_acceptable(&self, algorithm: pki::SignatureAlgorithm, errors: &mut pki::CertErrors) -> bool {
        self.simple.is_signature_algorithm_acceptable(algorithm, errors)
    }

    fn is_public_key_acceptable(&self, key: &evp::PKey, errors: &mut pki::CertErrors) -> bool {
        self.simple.is_public_key_acceptable(key, errors)
    }

    fn get_verify_cache(&self) -> Option<&dyn pki::SignatureVerifyCache> {
        self.simple.get_verify_cache()
    }

    fn accept_pre_certificates(&self) -> bool {
        self.simple.accept_pre_certificates()
    }

    fn get_mtc_cosigner(&self, id: &[u8]) -> Option<pki::MTCCosigner> {
        self.simple.get_mtc_cosigner(id)
    }

    fn is_cosignature_verification_result_acceptable(
        &self,
        anchor: &pki::MTCAnchor,
        valid_additional_cosigners: &[Vec<u8>],
    ) -> bool {
        self.simple.is_cosignature_verification_result_acceptable(anchor, valid_additional_cosigners)
    }

    fn is_debug_log_enabled(&self) -> bool {
        self.simple.is_debug_log_enabled()
    }

    fn debug_log(&self, msg: &str) {
        self.simple.debug_log(msg);
    }
}

impl pki::CertPathBuilderDelegate for PathBuilderDelegateImpl<'_> {
    fn check_path_after_verification(&self, _builder: &pki::CertPathBuilder, path: &mut pki::CertPathBuilderResultPath) {
        self.check_path_after_verification_impl(path);
    }

    fn is_deadline_expired(&self) -> bool {
        if self.ctx.is_stopped() {
            return true;
        }
        !self.deadline.is_null() && time_ticks_now() > self.deadline
    }
}

pub(super) fn parse_certificate_from_buffer(
    buf: &Input,
    errs: Option<&mut pki::CertErrors>,
) -> Option<Arc<pki::ParsedCertificate>> {
    pki::create_parsed_certificate_from_buffer(buf, default_parse_certificate_options(), errs)
}

fn add_intermediates_to_issuer_source(x509_cert: &X509Certificate, intermediates: &mut pki::CertIssuerSourceStatic) {
    for intermediate in &x509_cert.cert_buffers[1..] {
        if let Some(cert) = parse_certificate_from_buffer(intermediate, None) {
            intermediates.add_cert(cert);
        }
    }
}

fn map_path_builder_errors_to_cert_status(errs: &pki::CertPathErrors, status: &mut CertStatus) {
    if !errs.contains_high_severity_errors() {
        return;
    }
    let has = |id| errs.contains_error(id);
    if has(pki::ERR_CERTIFICATE_REVOKED) {
        *status |= CERT_STATUS_REVOKED;
    }
    if has(pki::ERR_NO_REVOCATION_MECHANISM) {
        *status |= CERT_STATUS_NO_REVOCATION_MECHANISM;
    }
    if has(pki::ERR_UNABLE_TO_CHECK_REVOCATION) {
        *status |= CERT_STATUS_UNABLE_TO_CHECK_REVOCATION;
    }
    if has(pki::ERR_UNACCEPTABLE_PUBLIC_KEY) {
        *status |= CERT_STATUS_WEAK_KEY;
    }
    if has(pki::ERR_VALIDITY_FAILED_NOT_AFTER) || has(pki::ERR_VALIDITY_FAILED_NOT_BEFORE) {
        *status |= CERT_STATUS_DATE_INVALID;
    }
    if has(CERT_VALIDITY_TOO_LONG) {
        *status |= CERT_STATUS_VALIDITY_TOO_LONG;
    }
    if has(pki::ERR_DISTRUSTED_BY_TRUST_STORE)
        || has(pki::ERR_VERIFY_SIGNED_DATA_FAILED)
        || has(pki::ERR_NO_ISSUERS_FOUND)
        || has(pki::ERR_SUBJECT_DOES_NOT_MATCH_ISSUER)
        || has(pki::ERR_DEADLINE_EXCEEDED)
        || has(pki::ERR_ITERATION_LIMIT_EXCEEDED)
        || has(CHROME_ROOT_CONSTRAINTS_FAILED)
    {
        *status |= CERT_STATUS_AUTHORITY_INVALID;
    }
    if has(CT_REQUIREMENTS_NOT_MET) {
        *status |= CERT_STATUS_CERTIFICATE_TRANSPARENCY_REQUIRED;
    }
    if !is_cert_status_error(*status) {
        *status |= CERT_STATUS_INVALID;
    }
}

pub(super) fn create_verified_cert_chain(
    target_cert: &Arc<X509Certificate>,
    path: &pki::CertPathBuilderResultPath,
) -> Arc<X509Certificate> {
    let intermediates = path.certs.iter().skip(1).map(|cert| cert.cert.clone()).collect();
    target_cert.clone_with_different_intermediates(intermediates)
}

#[allow(clippy::too_many_arguments)]
fn try_build_path(
    ctx: &StopFlag,
    target: &Arc<pki::ParsedCertificate>,
    intermediates: &pki::CertIssuerSourceStatic,
    hostname: &str,
    trust_store: &CertVerifyProcTrustStore,
    der_verification_time: der::GeneralizedTime,
    current_time: Time,
    deadline: TimeTicks,
    verification_type: VerificationType,
    flags: u32,
    ocsp_response: &Input,
    sct_list: &Input,
    ev_metadata: &EVRootCAMetadata,
    checked_revocation: &Cell<bool>,
) -> pki::CertPathBuilderResult {
    let user_initial_policy_set = if verification_type == VerificationType::EV {
        get_ev_policy_oids(ev_metadata, target)
    } else {
        pki::any_policy_set()
    };
    let path_builder_delegate = PathBuilderDelegateImpl::new(
        ctx,
        hostname,
        &BUILTIN_CRL_SET,
        verification_type,
        flags,
        trust_store,
        ocsp_response,
        sct_list,
        ev_metadata,
        deadline,
        current_time,
        checked_revocation,
    );
    let mut path_builder = pki::CertPathBuilder::new(
        target.clone(),
        trust_store.trust_store(),
        &path_builder_delegate,
        der_verification_time,
        pki::KeyPurpose::ServerAuth,
        false,
        &user_initial_policy_set,
        false,
        false,
    );
    path_builder.add_cert_issuer_source(intermediates);
    // Naive has no QWAC issuer source and disables network fetches (AIA).
    path_builder.set_iteration_limit(PATH_BUILDER_ITERATION_LIMIT);
    path_builder.run()
}

pub(super) fn assign_verify_result(
    input_cert: &Arc<X509Certificate>,
    best_path_possibly_invalid: Option<&pki::CertPathBuilderResultPath>,
    verification_type: VerificationType,
    checked_revocation_for_some_path: bool,
    trust_store: &CertVerifyProcTrustStore,
    verify_result: &mut CertVerifyResult,
) -> NetError {
    let Some(partial_path) = best_path_possibly_invalid else {
        verify_result.cert_status |= CERT_STATUS_AUTHORITY_INVALID;
        return base::ERR_CERT_AUTHORITY_INVALID;
    };
    append_public_key_hashes(partial_path, &mut verify_result.public_key_hashes);
    let path_is_valid = partial_path.is_valid();
    if let Some(trusted_cert) = partial_path.get_trusted_cert() {
        verify_result.is_issued_by_known_root = match &partial_path.trust_anchor.mtc {
            Some(anchor) => trust_store.is_known_mtc_anchor(anchor),
            None => trust_store.is_known_root(trusted_cert),
        };
        if trust_store.chrome_root_store_version() != 0 {
            let id = trust_store.get_crs_root_id_for_cert(partial_path);
            verify_result.crs_root_id = if id != 0 {
                id
            } else if verify_result.is_issued_by_known_root {
                CRS_ROOT_ID_UNKNOWN_ID
            } else {
                CRS_ROOT_ID_PRIVATELY_TRUSTED_ROOT
            };
        }
    }
    if path_is_valid && verification_type == VerificationType::EV {
        verify_result.cert_status |= CERT_STATUS_IS_EV;
    }
    if checked_revocation_for_some_path {
        verify_result.cert_status |= CERT_STATUS_REV_CHECKING_ENABLED;
    }
    verify_result.verified_cert = Some(create_verified_cert_chain(input_cert, partial_path));
    map_path_builder_errors_to_cert_status(&partial_path.errors, &mut verify_result.cert_status);
    if !path_is_valid && !is_cert_status_error(verify_result.cert_status) {
        panic!("invalid certificate path without an error status");
    }
    if let Some(data) = get_path_builder_delegate_data(partial_path) {
        verify_result.ocsp_result = data.stapled_ocsp_verify_result;
        verify_result.scts = data.scts.clone();
        verify_result.policy_compliance = data.ct_policy_compliance;
        verify_result.ct_requirement_status = data.ct_requirement_status;
    }
    if is_cert_status_error(verify_result.cert_status) {
        return map_cert_status_to_net_error(verify_result.cert_status);
    }
    base::OK
}

impl CertVerifyProc {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify_internal(
        &self,
        ctx: &StopFlag,
        input_cert: &Arc<X509Certificate>,
        hostname: &str,
        ocsp_response: &Input,
        sct_list: &Input,
        flags: u32,
        now: &Clock,
        verify_result: &mut CertVerifyResult,
    ) -> NetError {
        let mut deadline = time_ticks_now() + MAX_VERIFICATION_TIME;
        let mut der_verification_system_time = der::GeneralizedTime::default();
        if !der::encode_posix_time_as_generalized_time(now().unix(), &mut der_verification_system_time) {
            verify_result.cert_status |= CERT_STATUS_AUTHORITY_INVALID;
            return base::ERR_CERT_AUTHORITY_INVALID;
        }

        let mut parsing_errors = pki::CertErrors::new();
        let Some(target) = parse_certificate_from_buffer(&input_cert.cert_buffers[0], Some(&mut parsing_errors)) else {
            verify_result.cert_status |= CERT_STATUS_INVALID;
            return base::ERR_CERT_INVALID;
        };
        let mut intermediates = pki::CertIssuerSourceStatic::default();
        add_intermediates_to_issuer_source(input_cert, &mut intermediates);
        let trust_store = CertVerifyProcTrustStore::new(&self.store, &self.additional_trust_store);
        let ev_metadata = get_ev_root_ca_metadata();
        let checked_revocation_for_some_path = Cell::new(false);

        // No network time tracker is installed. The path builder shares the
        // DER verification time across attempts, but each delegate uses a fresh
        // wall clock sample for OCSP and certificate transparency.
        let mut attempts = Vec::with_capacity(2);
        if is_ev_candidate(ev_metadata, &target) {
            attempts.push(VerificationType::EV);
        }
        attempts.push(VerificationType::DV);

        let mut result = pki::CertPathBuilderResult::default();
        let mut cur_attempt = VerificationType::DV;
        for attempt in attempts {
            cur_attempt = attempt;
            let minimum = time_ticks_now() + PER_ATTEMPT_MIN_VERIFICATION_TIME_LIMIT;
            if minimum > deadline {
                deadline = minimum;
            }
            result = try_build_path(
                ctx,
                &target,
                &intermediates,
                hostname,
                &trust_store,
                der_verification_system_time,
                now(),
                deadline,
                cur_attempt,
                flags,
                ocsp_response,
                sct_list,
                ev_metadata,
                &checked_revocation_for_some_path,
            );
            if result.has_valid_path() {
                break;
            }
            if result.exceeded_deadline {
                break;
            }
        }

        let best_path_possibly_invalid = result.get_best_path_possibly_invalid();
        assign_verify_result(
            input_cert,
            best_path_possibly_invalid,
            cur_attempt,
            checked_revocation_for_some_path.get(),
            &trust_store,
            verify_result,
        )
    }
}
