// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/cert_verify_proc.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::base::equals_case_insensitive_ascii;
use crate::internal::boringssl::pki::{self, der::Input};
use crate::internal::net::base::{self, NetError};

pub(super) const PROC_VERIFY_REV_CHECKING_ENABLED: u32 = 1 << 0;
pub(super) const PROC_VERIFY_REV_CHECKING_REQUIRED_LOCAL_ANCHORS: u32 = 1 << 1;
pub(super) const PROC_VERIFY_DISABLE_NETWORK_FETCHES: u32 = 1 << 2;

/// The part of a Verifier that its workers share: the trust anchors.
pub(super) struct CertVerifyProc {
    pub(super) store: SystemTrustStore,
    pub(super) additional_trust_store: pki::TrustStoreInMemory,
}

fn inspect_signature_algorithm_for_cert(cert: &Input) -> bool {
    let (mut cert_sequence, mut tbs_sequence) = (Input::default(), Input::default());
    if !extract_signature_algorithms_from_der_cert(cert, &mut cert_sequence, &mut tbs_sequence) {
        return false;
    }
    let cert_algorithm = pki::parse_signature_algorithm(&cert_sequence);
    let tbs_algorithm = pki::parse_signature_algorithm(&tbs_sequence);
    if cert_algorithm.is_none() || cert_algorithm != tbs_algorithm {
        return false;
    }
    !matches!(cert_algorithm, Some(pki::SignatureAlgorithm::RsaPkcs1Sha1 | pki::SignatureAlgorithm::EcdsaSha1))
}

fn inspect_signature_algorithms_in_chain(cert: &X509Certificate) -> bool {
    // A lone certificate is its own trust anchor. The last of several is the root.
    cert.cert_buffers[..cert.cert_buffers.len() - 1].iter().all(inspect_signature_algorithm_for_cert)
}

fn is_weak_key(key_type: PublicKeyType, size_bits: usize) -> bool {
    match key_type {
        PublicKeyType::RSA => size_bits < 1024,
        _ => false,
    }
}

fn examine_public_keys(cert: &X509Certificate) -> bool {
    cert.cert_buffers.iter().any(|buf| {
        let (size_bits, key_type) = get_public_key_info(buf);
        is_weak_key(key_type, size_bits)
    })
}

fn best_effort_check_ocsp(raw: &Input, cert: &X509Certificate, now: &Clock, result: &mut pki::OCSPVerifyResult) {
    if raw.empty() {
        *result = pki::OCSPVerifyResult {
            response_status: pki::OCSPResponseStatus::Missing,
            revocation_status: pki::OCSPRevocationStatus::Unknown,
        };
        return;
    }
    let cert_der = &cert.cert_buffers[0];
    let issuer_der = match cert.cert_buffers.get(1) {
        Some(issuer_der) => issuer_der,
        None if is_self_signed(cert_der) => cert_der,
        None => {
            *result = unknown_ocsp_result();
            return;
        }
    };
    result.revocation_status = pki::check_ocsp_with_der(
        raw,
        cert_der,
        issuer_der,
        now().unix(),
        Some(MAX_REVOCATION_LEAF_UPDATE_AGE),
        &mut result.response_status,
    );
}

fn check_name_constraints<T: AsRef<[u8]>>(dns_names: &[T], domains: &[&str]) -> bool {
    for host in dns_names {
        let (dns_name, host_info) = base::canonicalize_host(host.as_ref());
        if host_info.is_ip_address() {
            continue;
        }
        let dns_name = dns_name.as_bytes();
        if !base::host_has_registry_controlled_domain(dns_name, false, true) {
            continue;
        }
        let ok = domains.iter().any(|domain| {
            dns_name.len() > domain.len()
                && equals_case_insensitive_ascii(&dns_name[dns_name.len() - domain.len()..], domain.as_bytes())
        });
        if !ok {
            return false;
        }
    }
    true
}

/// Domains that a public key may issue for.
struct PublicKeyDomainLimitation {
    public_key_hash: [u8; 32],
    domains: &'static [&'static str],
}

static LIMITS: [PublicKeyDomainLimitation; 2] = [
    // C=FR, ST=France, L=Paris, O=PM/SGDN, OU=DCSSI, CN=IGC/A
    PublicKeyDomainLimitation {
        public_key_hash: [
            0x86, 0xc1, 0x3a, 0x34, 0x08, 0xdd, 0x1a, 0xa7, 0x7e, 0xe8, 0xb6, 0x94, 0x7c, 0x03, 0x95, 0x87, 0x72, 0xf5, 0x31, 0x24,
            0x8c, 0x16, 0x27, 0xbe, 0xfb, 0x2c, 0x4f, 0x4b, 0x04, 0xd0, 0x44, 0x96,
        ],
        domains: &[".fr", ".gp", ".gf", ".mq", ".re", ".yt", ".pm", ".bl", ".mf", ".wf", ".pf", ".nc", ".tf"],
    },
    // For testing: name_constraint_*.pem in Chromium.
    PublicKeyDomainLimitation {
        public_key_hash: [
            0xa2, 0x2a, 0x88, 0x82, 0xba, 0x0c, 0xae, 0x9d, 0xf2, 0xc4, 0x5b, 0x15, 0xa6, 0x1e, 0xfd, 0xfd, 0x19, 0x6b, 0xb1, 0x09,
            0x19, 0xfd, 0xac, 0x77, 0x9b, 0xd6, 0x08, 0x66, 0xda, 0xa8, 0xd2, 0x88,
        ],
        domains: &[".example.com"],
    },
];

pub(super) fn has_name_constraints_violation(hashes: &[[u8; 32]], common_name: &[u8], dns: &[String], ips: &[Input]) -> bool {
    for limit in &LIMITS {
        for hash in hashes {
            if *hash != limit.public_key_hash {
                continue;
            }
            if dns.is_empty() && ips.is_empty() {
                if !check_name_constraints(&[common_name], limit.domains) {
                    return true;
                }
            } else if !check_name_constraints(dns, limit.domains) {
                return true;
            }
        }
    }
    false
}

pub(super) fn has_too_long_validity(cert: &X509Certificate) -> bool {
    let (start, expiry) = (cert.parsed.valid_start, cert.parsed.valid_expiry);
    const NULL_TIME: i64 = -11644473600; // 1601-01-01, base::Time's null value.
    // A four-digit X.509 year cannot reach base::Time::Max().
    if start == NULL_TIME || expiry == NULL_TIME || start > expiry {
        return true;
    }
    let duration = expiry - start;
    const MARCH_15_2029: i64 = 1868227200;
    const MARCH_15_2027: i64 = 1805068800;
    const MARCH_15_2026: i64 = 1773532800;
    if start >= MARCH_15_2029 {
        return duration > 47 * 86400;
    }
    if start >= MARCH_15_2027 {
        return duration > 100 * 86400;
    }
    if start >= MARCH_15_2026 {
        return duration > 200 * 86400;
    }
    duration > 398 * 86400
}

impl CertVerifyProc {
    /// Verify performs the offline server-auth verification used by proxy TLS.
    /// The caller supplies the peer's leaf first, followed by the intermediates.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify(
        &self,
        ctx: &StopFlag,
        cert: Option<&Arc<X509Certificate>>,
        hostname: &str,
        ocsp_response: &Input,
        sct_list: &Input,
        flags: u32,
        now: &Clock,
    ) -> (CertVerifyResult, NetError) {
        let mut verify_result = CertVerifyResult::new();
        verify_result.verified_cert = cert.cloned();
        if ctx.is_stopped() {
            return (verify_result, base::ERR_ABORTED);
        }
        let Some(cert) = cert.filter(|cert| !cert.cert_buffers.is_empty() && !hostname.is_empty()) else {
            verify_result.cert_status |= CERT_STATUS_INVALID;
            return (verify_result, base::ERR_CERT_INVALID);
        };
        let mut rv = self.verify_internal(ctx, cert, hostname, ocsp_response, sct_list, flags, now, &mut verify_result);
        if ctx.is_stopped() {
            return (verify_result, base::ERR_ABORTED);
        }

        let verified_cert = verify_result.verified_cert.clone().unwrap_or_else(|| cert.clone());
        if !inspect_signature_algorithms_in_chain(&verified_cert) {
            verify_result.cert_status |= CERT_STATUS_INVALID;
            rv = map_cert_status_to_net_error(verify_result.cert_status);
        }
        if !cert.verify_name_match(hostname) {
            verify_result.cert_status |= CERT_STATUS_COMMON_NAME_INVALID;
            rv = map_cert_status_to_net_error(verify_result.cert_status);
        }
        if verify_result.ocsp_result.response_status == pki::OCSPResponseStatus::NotChecked {
            best_effort_check_ocsp(ocsp_response, &verified_cert, now, &mut verify_result.ocsp_result);
        }
        if verify_result.public_key_hashes.iter().any(|hash| BUILTIN_CRL_SET.is_known_interception_key(hash)) {
            if verify_result.cert_status & CERT_STATUS_REVOKED != 0 {
                verify_result.cert_status |= CERT_STATUS_KNOWN_INTERCEPTION_BLOCKED;
                rv = map_cert_status_to_net_error(verify_result.cert_status);
            } else {
                verify_result.cert_status |= CERT_STATUS_KNOWN_INTERCEPTION_DETECTED;
            }
        }
        let (dns_names, ip_addrs) = cert.get_subject_alt_name();
        if has_name_constraints_violation(
            &verify_result.public_key_hashes,
            &cert.parsed.subject.common_name,
            &dns_names,
            &ip_addrs,
        ) {
            verify_result.cert_status |= CERT_STATUS_NAME_CONSTRAINT_VIOLATION;
            rv = map_cert_status_to_net_error(verify_result.cert_status);
        }
        let weak_key = examine_public_keys(&verified_cert);
        if weak_key {
            verify_result.cert_status |= CERT_STATUS_WEAK_KEY;
            if rv == base::OK || base::is_certificate_error(rv) {
                rv = map_cert_status_to_net_error(verify_result.cert_status);
            }
        }
        if verify_result.is_issued_by_known_root && has_too_long_validity(cert) {
            verify_result.cert_status |= CERT_STATUS_VALIDITY_TOO_LONG;
            if rv == base::OK {
                rv = map_cert_status_to_net_error(verify_result.cert_status);
            }
        }
        if verify_result.is_issued_by_known_root && base::is_hostname_non_unique(hostname.as_bytes()) {
            // build.sh sets is_cronet_build=true, so this flag does not replace rv.
            verify_result.cert_status |= CERT_STATUS_NON_UNIQUE_NAME;
        }
        (verify_result, rv)
    }
}
