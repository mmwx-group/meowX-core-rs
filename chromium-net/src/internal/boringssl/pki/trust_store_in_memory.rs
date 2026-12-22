// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/trust_store_in_memory.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::*;
use crate::internal::boringssl::pki::der::Input;

struct TrustEntry {
    cert: Arc<ParsedCertificate>,
    trust: CertificateTrust,
}

#[derive(Default)]
pub struct TrustStoreInMemory {
    entries: BTreeMap<Input, Vec<TrustEntry>>,
    trusted_mtc_anchors: BTreeMap<Input, Arc<MTCAnchor>>,
    distrusted_spkis: BTreeSet<Input>,
}

impl TrustStoreInMemory {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.trusted_mtc_anchors.is_empty()
    }

    /// As in TrustStoreInMemory::Clear, SPKI distrust entries survive Clear.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.trusted_mtc_anchors.clear();
    }

    pub fn add_trust_anchor(&mut self, c: Arc<ParsedCertificate>) {
        self.add_certificate(c, for_trust_anchor());
    }

    pub fn add_trust_anchor_with_expiration(&mut self, c: Arc<ParsedCertificate>) {
        self.add_certificate(c, for_trust_anchor().with_enforce_anchor_expiry(true));
    }

    pub fn add_trust_anchor_with_constraints(&mut self, c: Arc<ParsedCertificate>) {
        self.add_certificate(c, for_trust_anchor().with_enforce_anchor_constraints(true));
    }

    pub fn add_distrusted_certificate_for_test(&mut self, c: Arc<ParsedCertificate>) {
        self.add_certificate(c, for_distrusted());
    }

    pub fn add_distrusted_certificate_by_spki(&mut self, spki: Input) {
        self.distrusted_spkis.insert(spki);
    }

    pub fn add_certificate_with_unspecified_trust(&mut self, c: Arc<ParsedCertificate>) {
        self.add_certificate(c, for_unspecified());
    }

    pub fn add_mtc_trust_anchor(&mut self, anchor: Arc<MTCAnchor>) -> bool {
        if !anchor.is_valid() {
            return false;
        }
        let subject = anchor.normalized_subject().clone();
        if self.trusted_mtc_anchors.contains_key(&subject) {
            return false;
        }
        self.trusted_mtc_anchors.insert(subject, anchor);
        true
    }

    pub fn contains(&self, cert: &Arc<ParsedCertificate>) -> bool {
        self.get_entry(cert).is_some()
    }

    pub fn contains_mtc_anchor(&self, anchor: &MTCAnchor) -> bool {
        self.trusted_mtc_anchors.contains_key(anchor.normalized_subject())
    }

    pub fn add_certificate(&mut self, cert: Arc<ParsedCertificate>, trust: CertificateTrust) {
        self.entries.entry(cert.normalized_subject.clone()).or_default().push(TrustEntry { cert, trust });
    }

    fn get_entry(&self, cert: &Arc<ParsedCertificate>) -> Option<&TrustEntry> {
        let group = self.entries.get(&cert.normalized_subject)?;
        group.iter().find(|entry| Arc::ptr_eq(cert, &entry.cert) || cert.cert == entry.cert.cert)
    }
}

impl CertIssuerSource for TrustStoreInMemory {
    fn sync_get_issuers_of(&self, cert: &Arc<ParsedCertificate>, issuers: &mut ParsedCertificateList) {
        for entry in self.entries.get(&cert.normalized_issuer).into_iter().flatten() {
            issuers.push(entry.cert.clone());
        }
    }
}

impl TrustStore for TrustStoreInMemory {
    fn get_trust(&self, cert: &Arc<ParsedCertificate>) -> CertificateTrust {
        if self.distrusted_spkis.contains(&cert.tbs.spki_tlv) {
            return for_distrusted();
        }
        if let Some(e) = self.get_entry(cert) {
            return e.trust;
        }
        for_unspecified()
    }

    fn get_trusted_mtc_issuer_of(&self, cert: &Arc<ParsedCertificate>) -> Option<Arc<MTCAnchor>> {
        self.trusted_mtc_anchors.get(&cert.normalized_issuer).cloned()
    }
}
