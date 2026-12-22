// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/internal/trust_store_chrome.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::internal::base;
use crate::internal::boringssl::pki::{self, der::Input, CertIssuerSource, TrustStore};

/// Static DER and trust anchor IDs in CHROME_ROOT_CERT_LIST borrow this storage.
pub(super) static ROOT_STORE: &[u8] = include_bytes!("chrome_root_store.bin");

/// The v39 TLS trust anchors use only these three constraint fields. The
/// generator rejects unrecognized fields before constructing the table.
/// An absent version is empty.
pub(super) struct StaticChromeRootCertConstraints {
    pub(super) sct_not_after: i64,
    pub(super) min_version: &'static str,
    pub(super) max_version_exclusive: &'static str,
}

pub(super) struct ChromeRootCertInfo {
    pub(super) root_cert_der: Input,
    pub(super) constraints: &'static [StaticChromeRootCertConstraints],
    pub(super) enforce_anchor_expiry: bool,
    pub(super) enforce_anchor_constraints: bool,
    pub(super) trust_anchor_id: &'static [u8],
    pub(super) crs_root_id: i32,
}

/// One entry of the generated table. The ranges index ROOT_STORE.
pub(super) const fn root(
    der: (usize, usize),
    constraints: &'static [StaticChromeRootCertConstraints],
    enforce_anchor_expiry: bool,
    enforce_anchor_constraints: bool,
    trust_anchor_id: (usize, usize),
    crs_root_id: i32,
) -> ChromeRootCertInfo {
    ChromeRootCertInfo {
        root_cert_der: Input::from_static(root_store_range(der)),
        constraints,
        enforce_anchor_expiry,
        enforce_anchor_constraints,
        trust_anchor_id: root_store_range(trust_anchor_id),
        crs_root_id,
    }
}

const fn root_store_range(range: (usize, usize)) -> &'static [u8] {
    ROOT_STORE.split_at(range.1).0.split_at(range.0).1
}

pub(super) const fn constraint(
    sct_not_after: i64,
    min_version: &'static str,
    max_version_exclusive: &'static str,
) -> StaticChromeRootCertConstraints {
    StaticChromeRootCertConstraints { sct_not_after, min_version, max_version_exclusive }
}

/// An absent version is invalid (it has no components).
#[derive(Clone, Debug, Default)]
pub(super) struct ChromeRootCertConstraints {
    pub(super) sct_not_after: i64,
    pub(super) min_version: base::Version,
    pub(super) max_version_exclusive: base::Version,
}

impl ChromeRootCertConstraints {
    fn new(input: &StaticChromeRootCertConstraints) -> Option<ChromeRootCertConstraints> {
        let mut out = ChromeRootCertConstraints { sct_not_after: input.sct_not_after, ..Default::default() };
        if !input.min_version.is_empty() {
            out.min_version = base::Version::new(input.min_version.as_bytes());
            if !out.min_version.is_valid() {
                return None;
            }
        }
        if !input.max_version_exclusive.is_empty() {
            out.max_version_exclusive = base::Version::new(input.max_version_exclusive.as_bytes());
            if !out.max_version_exclusive.is_valid() {
                return None;
            }
        }
        Some(out)
    }
}

pub(super) struct ChromeRootAnchor {
    pub(super) certificate: Arc<pki::ParsedCertificate>,
    pub(super) constraints: Vec<ChromeRootCertConstraints>,
    pub(super) enforce_anchor_expiry: bool,
    pub(super) enforce_anchor_constraints: bool,
    pub(super) crs_root_id: i32,
}

#[derive(Default)]
pub(super) struct ChromeRootStoreData {
    pub(super) trust_anchors: Vec<ChromeRootAnchor>,
    pub(super) version: i64,
}

impl ChromeRootStoreData {
    pub(super) fn create_from_compiled_root_store(&mut self) -> bool {
        self.init(&CHROME_ROOT_CERT_LIST, CHROME_ROOT_STORE_VERSION)
    }

    /// An Input owns or statically borrows its bytes, so there is no
    /// certs_are_static argument that decides whether to copy them.
    pub(super) fn init(&mut self, certs: &[ChromeRootCertInfo], version: i64) -> bool {
        let mut anchors = Vec::with_capacity(certs.len());
        for info in certs {
            let mut errors = pki::CertErrors::new();
            let Some(parsed) = parse_certificate_from_buffer(&info.root_cert_der, Some(&mut errors)) else {
                return false;
            };
            let mut constraints = Vec::with_capacity(info.constraints.len());
            for raw in info.constraints {
                let Some(constraint) = ChromeRootCertConstraints::new(raw) else {
                    return false;
                };
                constraints.push(constraint);
            }
            anchors.push(ChromeRootAnchor {
                certificate: parsed,
                constraints,
                enforce_anchor_expiry: info.enforce_anchor_expiry,
                enforce_anchor_constraints: info.enforce_anchor_constraints,
                crs_root_id: info.crs_root_id,
            });
        }
        if anchors.is_empty() {
            return false;
        }
        self.trust_anchors = anchors;
        self.version = version;
        true
    }
}

pub(super) struct AnchorExtraData {
    pub(super) crs_root_id: i32,
    pub(super) constraints: Vec<ChromeRootCertConstraints>,
}

pub(super) struct TrustStoreChrome {
    pub(super) anchors: pki::TrustStoreInMemory,
    /// Each key shares the complete DER of a certificate held by anchors.
    /// Inserting a duplicate keeps the first key and replaces its value, as
    /// flat_map::operator[] does.
    pub(super) anchor_extra_data: BTreeMap<Input, AnchorExtraData>,
    pub(super) version: i64,
}

impl TrustStoreChrome {
    pub(super) fn new(data: &ChromeRootStoreData) -> TrustStoreChrome {
        let mut s = TrustStoreChrome {
            anchors: pki::TrustStoreInMemory::default(),
            anchor_extra_data: BTreeMap::new(),
            version: data.version,
        };
        for anchor in &data.trust_anchors {
            if anchor.crs_root_id != 0 || !anchor.constraints.is_empty() {
                let extra = AnchorExtraData { crs_root_id: anchor.crs_root_id, constraints: anchor.constraints.clone() };
                s.anchor_extra_data.insert(anchor.certificate.cert.clone(), extra);
            }
            let mut trust = pki::for_trust_anchor();
            if anchor.enforce_anchor_expiry {
                trust = trust.with_enforce_anchor_expiry(true);
            }
            if anchor.enforce_anchor_constraints {
                trust = trust.with_enforce_anchor_constraints(true);
            }
            s.anchors.add_certificate(anchor.certificate.clone(), trust);
        }
        s
    }

    pub(super) fn contains(&self, cert: &Arc<pki::ParsedCertificate>) -> bool {
        self.anchors.contains(cert)
    }

    pub(super) fn contains_mtc_anchor(&self, anchor: &pki::MTCAnchor) -> bool {
        self.anchors.contains_mtc_anchor(anchor)
    }

    pub(super) fn get_crs_root_id_for_classical_cert(&self, cert: &pki::ParsedCertificate) -> i32 {
        self.get_anchor_data(cert).map_or(0, |anchor| anchor.crs_root_id)
    }

    pub(super) fn get_crs_root_id_for_cert(&self, path: &pki::CertPathBuilderResultPath) -> i32 {
        if path.trust_anchor.mtc.is_some() {
            return 0;
        }
        self.get_crs_root_id_for_classical_cert(&path.certs[path.certs.len() - 1])
    }

    pub(super) fn get_constraints_for_classical_cert(&self, cert: &pki::ParsedCertificate) -> &[ChromeRootCertConstraints] {
        match self.get_anchor_data(cert) {
            Some(anchor) => &anchor.constraints,
            None => &[],
        }
    }

    pub(super) fn get_constraints_for_cert(&self, path: &pki::CertPathBuilderResultPath) -> &[ChromeRootCertConstraints] {
        if path.trust_anchor.mtc.is_some() {
            // kVerifyMTCs is disabled, so the compiled store has no MTC issuers.
            return &[];
        }
        self.get_constraints_for_classical_cert(&path.certs[path.certs.len() - 1])
    }

    pub(super) fn get_anchor_data(&self, cert: &pki::ParsedCertificate) -> Option<&AnchorExtraData> {
        self.anchor_extra_data.get(&cert.cert)
    }
}

impl CertIssuerSource for TrustStoreChrome {
    fn sync_get_issuers_of(&self, cert: &Arc<pki::ParsedCertificate>, issuers: &mut pki::ParsedCertificateList) {
        self.anchors.sync_get_issuers_of(cert, issuers);
    }
}

impl TrustStore for TrustStoreChrome {
    fn get_trust(&self, cert: &Arc<pki::ParsedCertificate>) -> pki::CertificateTrust {
        self.anchors.get_trust(cert)
    }

    fn get_trusted_mtc_issuer_of(&self, cert: &Arc<pki::ParsedCertificate>) -> Option<Arc<pki::MTCAnchor>> {
        self.anchors.get_trusted_mtc_issuer_of(cert)
    }
}

pub fn get_trust_anchor_ids_from_compiled_in_root_store() -> Vec<Vec<u8>> {
    CHROME_ROOT_CERT_LIST
        .iter()
        .filter(|anchor| !anchor.trust_anchor_id.is_empty())
        .map(|anchor| anchor.trust_anchor_id.to_vec())
        .collect()
}
