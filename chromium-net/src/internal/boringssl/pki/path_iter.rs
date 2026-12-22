// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/path_builder.cc at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::cmp::Ordering;
use std::collections::hash_map::{Entry, RandomState};
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha::sha256;
use crate::internal::boringssl::pki::der::Input;

fn finger_print_parsed_certificate(c: &ParsedCertificate) -> String {
    hex_encode(&sha256(&c.cert))
}

fn cert_debug_string(c: &ParsedCertificate) -> String {
    let mut subject = RDNSequence::new();
    let mut name = String::new();
    if !parse_name(&c.tbs.subject_tlv, &mut subject) || !convert_to_rfc2253(&subject, &mut name) {
        name = "???".to_string();
    }
    format!("{} {}", finger_print_parsed_certificate(c), name)
}

fn path_debug_string(certs: &ParsedCertificateList) -> String {
    certs.iter().map(|cert| format!(" {}", cert_debug_string(cert))).collect::<Vec<_>>().join("\n")
}

/// A default entry (no certificate) means that there is no next issuer.
#[derive(Clone, Default)]
struct IssuerEntry {
    cert: Option<Arc<ParsedCertificate>>,
    trust: TrustAnchor,
    trust_and_key_id_match_ordering: i32,
}

impl IssuerEntry {
    /// Only for the entries of CertIssuersIter::issuers, which all have one.
    fn cert(&self) -> &Arc<ParsedCertificate> {
        self.cert.as_ref().expect("issuer entry without a certificate")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyIdentifierMatch {
    Match,
    NoData,
    Mismatch,
}

fn calculate_key_identifier_match(target: &ParsedCertificate, issuer: &ParsedCertificate) -> KeyIdentifierMatch {
    let Some(aki) = &target.authority_key_identifier else {
        return KeyIdentifierMatch::NoData;
    };
    if let (Some(key_identifier), Some(subject_key_identifier)) = (&aki.key_identifier, &issuer.subject_key_identifier) {
        if key_identifier != subject_key_identifier {
            return KeyIdentifierMatch::Mismatch;
        }
        return KeyIdentifierMatch::Match;
    }
    KeyIdentifierMatch::NoData
}

const TRUSTED_AND_KEY_ID_MATCH: i32 = 0;
const TRUSTED_AND_KEY_ID_NO_DATA: i32 = 1;
const KEY_ID_MATCH: i32 = 2;
const KEY_ID_NO_DATA: i32 = 3;
const TRUSTED_AND_KEY_ID_MISMATCH: i32 = 4;
const KEY_ID_MISMATCH: i32 = 5;
const DISTRUSTED_AND_KEY_ID_MATCH: i32 = 6;
const DISTRUSTED_AND_KEY_ID_NO_DATA: i32 = 7;
const DISTRUSTED_AND_KEY_ID_MISMATCH: i32 = 8;

fn trust_and_key_identifier_match_to_order(target: &ParsedCertificate, issuer: &ParsedCertificate, issuer_trust: &CertificateTrust) -> i32 {
    let key_id_match = calculate_key_identifier_match(target, issuer);
    match issuer_trust.r#type {
        CertificateTrustType::TrustedAnchor | CertificateTrustType::TrustedAnchorOrLeaf => match key_id_match {
            KeyIdentifierMatch::Match => TRUSTED_AND_KEY_ID_MATCH,
            KeyIdentifierMatch::NoData => TRUSTED_AND_KEY_ID_NO_DATA,
            KeyIdentifierMatch::Mismatch => TRUSTED_AND_KEY_ID_MISMATCH,
        },
        CertificateTrustType::Unspecified | CertificateTrustType::TrustedLeaf => match key_id_match {
            KeyIdentifierMatch::Match => KEY_ID_MATCH,
            KeyIdentifierMatch::NoData => KEY_ID_NO_DATA,
            KeyIdentifierMatch::Mismatch => KEY_ID_MISMATCH,
        },
        CertificateTrustType::Distrusted => match key_id_match {
            KeyIdentifierMatch::Match => DISTRUSTED_AND_KEY_ID_MATCH,
            KeyIdentifierMatch::NoData => DISTRUSTED_AND_KEY_ID_NO_DATA,
            KeyIdentifierMatch::Mismatch => DISTRUSTED_AND_KEY_ID_MISMATCH,
        },
    }
}

/// The sources and the trust store belong to CertPathIter and are passed to
/// each call that needs them.
pub(super) struct CertIssuersIter {
    cert: Arc<ParsedCertificate>,
    issuers: Vec<IssuerEntry>,
    cur_issuer: usize,
    skipped_issuer_count: usize,
    issuers_need_sort: bool,
    pub(super) issuer_seed: RandomState,
    pub(super) present_issuers: HashMap<u64, Input>,
    did_initial_query: bool,
    did_async_issuer_query: bool,
    cur_async_request: usize,
    pending_async_requests: Vec<Option<Box<dyn IssuerRequest>>>,
}

impl CertIssuersIter {
    pub(super) fn new(cert: Arc<ParsedCertificate>) -> CertIssuersIter {
        CertIssuersIter {
            cert,
            issuers: Vec::new(),
            cur_issuer: 0,
            skipped_issuer_count: 0,
            issuers_need_sort: false,
            issuer_seed: RandomState::new(),
            present_issuers: HashMap::new(),
            did_initial_query: false,
            did_async_issuer_query: false,
            cur_async_request: 0,
            pending_async_requests: Vec::new(),
        }
    }

    fn had_non_skipped_issuers(&self) -> bool {
        self.issuers.len() > self.skipped_issuer_count
    }

    fn has_current_issuer(&self) -> bool {
        self.cur_issuer < self.issuers.len()
    }

    fn get_next_issuer(&mut self, sources: &[&dyn CertIssuerSource], store: &dyn TrustStore) -> IssuerEntry {
        if !self.did_initial_query {
            self.did_initial_query = true;
            for source in sources {
                let mut issuers = ParsedCertificateList::new();
                source.sync_get_issuers_of(&self.cert, &mut issuers);
                self.add_issuers(issuers, store);
            }
            self.maybe_add_mtc_issuer(store);
        }
        if !self.has_current_issuer() {
            if !self.did_async_issuer_query {
                self.do_async_issuer_query(sources);
            }
            while !self.has_current_issuer() && self.cur_async_request < self.pending_async_requests.len() {
                let mut issuers = ParsedCertificateList::new();
                if let Some(request) = &mut self.pending_async_requests[self.cur_async_request] {
                    request.get_next(&mut issuers);
                }
                if issuers.is_empty() {
                    self.pending_async_requests[self.cur_async_request] = None;
                    self.cur_async_request += 1;
                } else {
                    self.add_issuers(issuers, store);
                }
            }
        }
        if self.has_current_issuer() {
            self.sort_remaining_issuers();
            let entry = self.issuers[self.cur_issuer].clone();
            self.cur_issuer += 1;
            return entry;
        }
        IssuerEntry::default()
    }

    /// Entries are never removed, so a collision can advance to the next slot
    /// without breaking later lookups.
    pub(super) fn remember_issuer(&mut self, cert: &Input) -> bool {
        let mut slot = self.issuer_seed.hash_one(cert);
        loop {
            match self.present_issuers.entry(slot) {
                Entry::Vacant(entry) => {
                    entry.insert(cert.clone());
                    return true;
                }
                Entry::Occupied(old) => {
                    if old.get() == cert {
                        return false;
                    }
                }
            }
            slot = slot.wrapping_add(1);
        }
    }

    fn add_issuers(&mut self, new_issuers: ParsedCertificateList, store: &dyn TrustStore) {
        for issuer in new_issuers {
            if !self.remember_issuer(&issuer.cert) {
                continue;
            }
            let trust = store.get_trust(&issuer);
            self.issuers.push(IssuerEntry {
                trust_and_key_id_match_ordering: trust_and_key_identifier_match_to_order(&self.cert, &issuer, &trust),
                cert: Some(issuer),
                trust: TrustAnchor { trust, mtc: None },
            });
            self.issuers_need_sort = true;
        }
    }

    fn maybe_add_mtc_issuer(&mut self, store: &dyn TrustStore) {
        let Some(mtc_trust_anchor) = store.get_trusted_mtc_issuer_of(&self.cert) else {
            return;
        };
        let trust_anchor_cert = mtc_trust_anchor.as_cert().clone();
        self.remember_issuer(&trust_anchor_cert.cert);
        self.issuers.push(IssuerEntry {
            cert: Some(trust_anchor_cert),
            trust: TrustAnchor { trust: mtc_trust_anchor.cert_trust(), mtc: Some(mtc_trust_anchor) },
            trust_and_key_id_match_ordering: TRUSTED_AND_KEY_ID_MATCH,
        });
        self.issuers_need_sort = true;
    }

    fn do_async_issuer_query(&mut self, sources: &[&dyn CertIssuerSource]) {
        assert!(!self.did_async_issuer_query, "duplicate asynchronous issuer query");
        self.did_async_issuer_query = true;
        self.cur_async_request = 0;
        for cert_issuer_source in sources {
            let mut request = None;
            cert_issuer_source.async_get_issuers_of(&self.cert, &mut request);
            if request.is_some() {
                self.pending_async_requests.push(request);
            }
        }
    }

    fn sort_remaining_issuers(&mut self) {
        if !self.issuers_need_sort {
            return;
        }
        self.issuers[self.cur_issuer..].sort_by(|a, b| {
            let by_order = a.trust_and_key_id_match_ordering.cmp(&b.trust_and_key_id_match_ordering);
            if by_order != Ordering::Equal {
                return by_order;
            }
            // Self-issued certificates first.
            let (a, b) = (a.cert(), b.cert());
            let by_self_issued = is_self_issued(b).cmp(&is_self_issued(a));
            if by_self_issued != Ordering::Equal {
                return by_self_issued;
            }
            // Newer certificates first, then the later expiry.
            compare_times(&b.tbs.validity_not_before, &a.tbs.validity_not_before)
                .then_with(|| compare_times(&b.tbs.validity_not_after, &a.tbs.validity_not_after))
        });
        self.issuers_need_sort = false;
    }
}

fn compare_times(a: &der::GeneralizedTime, b: &der::GeneralizedTime) -> Ordering {
    if a.less(b) {
        Ordering::Less
    } else if b.less(a) {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// Subject, SAN extension value and SPKI, compared in tuple order.
type CertPathKey<'a> = (&'a Input, &'a Input, &'a Input);

fn get_key(cert: &ParsedCertificate) -> CertPathKey<'_> {
    (&cert.normalized_subject, &cert.subject_alt_names_extension.value, &cert.tbs.spki_tlv)
}

#[derive(Default)]
struct CertIssuerIterPath {
    cur_path: Vec<CertIssuersIter>,
    present_certs: ParsedCertificateList,
}

impl CertIssuerIterPath {
    fn find_key(&self, key: CertPathKey) -> Result<usize, usize> {
        self.present_certs.binary_search_by(|other| get_key(other).cmp(&key))
    }

    fn is_present(&self, c: &ParsedCertificate) -> bool {
        self.find_key(get_key(c)).is_ok()
    }

    fn append(&mut self, cert_issuers_iter: CertIssuersIter) {
        let i = self.find_key(get_key(&cert_issuers_iter.cert)).expect_err("duplicate certificate on issuer path");
        self.present_certs.insert(i, cert_issuers_iter.cert.clone());
        self.cur_path.push(cert_issuers_iter);
    }

    fn pop(&mut self) {
        let last = self.cur_path.pop().expect("empty issuer path");
        let i = self.find_key(get_key(&last.cert)).expect("missing certificate on issuer path");
        self.present_certs.remove(i);
    }

    fn copy_path(&self) -> ParsedCertificateList {
        self.cur_path.iter().map(|n| n.cert.clone()).collect()
    }

    fn back(&mut self) -> &mut CertIssuersIter {
        self.cur_path.last_mut().expect("empty issuer path")
    }

    fn empty(&self) -> bool {
        self.cur_path.is_empty()
    }

    fn length(&self) -> usize {
        self.cur_path.len()
    }

    fn path_debug_string(&self) -> String {
        path_debug_string(&self.copy_path())
    }
}

pub(super) struct CertPathIter<'a> {
    next_issuer: IssuerEntry,
    cur_path: CertIssuerIterPath,
    sources: Vec<&'a dyn CertIssuerSource>,
    store: &'a dyn TrustStore,
}

impl<'a> CertPathIter<'a> {
    pub(super) fn new(cert: Arc<ParsedCertificate>, store: &'a dyn TrustStore) -> CertPathIter<'a> {
        let trust = TrustAnchor { trust: store.get_trust(&cert), mtc: None };
        CertPathIter {
            next_issuer: IssuerEntry { cert: Some(cert), trust, trust_and_key_id_match_ordering: 0 },
            cur_path: CertIssuerIterPath::default(),
            sources: Vec::new(),
            store,
        }
    }

    pub(super) fn add_cert_issuer_source(&mut self, source: &'a dyn CertIssuerSource) {
        self.sources.push(source);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn get_next_path(
        &mut self,
        certs: &mut ParsedCertificateList,
        anchor: &mut TrustAnchor,
        errors: &mut CertPathErrors,
        delegate: &dyn CertPathBuilderDelegate,
        iterations: &mut u32,
        max_iterations: u32,
        max_depth: u32,
    ) -> bool {
        certs.clear();
        *anchor = TrustAnchor { trust: for_unspecified(), mtc: None };
        let path = &mut self.cur_path;
        let next = &mut self.next_issuer;
        loop {
            if delegate.is_deadline_expired() {
                if path.empty() {
                    certs.extend(next.cert.clone());
                } else {
                    *certs = path.copy_path();
                }
                errors.get_other_errors().add_error(K_DEADLINE_EXCEEDED);
                return false;
            }
            if max_depth > 0 && path.length() as u32 >= max_depth {
                *certs = path.copy_path();
                errors.get_other_errors().add_error(K_DEPTH_LIMIT_EXCEEDED);
                if delegate.is_debug_log_enabled() {
                    delegate.debug_log(&format!(
                        "CertPathIter reached depth limit. Returning partial path and backtracking:\n{}",
                        path_debug_string(certs)
                    ));
                }
                path.pop();
                return true;
            }
            if next.cert.is_none() {
                if path.empty() {
                    if delegate.is_debug_log_enabled() {
                        delegate.debug_log("CertPathIter exhausted all paths...");
                    }
                    return false;
                }
                *iterations += 1;
                if max_iterations > 0 && *iterations > max_iterations {
                    *certs = path.copy_path();
                    errors.get_other_errors().add_error(K_ITERATION_LIMIT_EXCEEDED);
                    return false;
                }
                *next = path.back().get_next_issuer(&self.sources, self.store);
                if next.cert.is_none() {
                    if !path.back().had_non_skipped_issuers() {
                        *certs = path.copy_path();
                        errors.get_errors_for_cert(certs.len() - 1).add_error(K_NO_ISSUERS_FOUND);
                        if delegate.is_debug_log_enabled() {
                            delegate.debug_log(&format!(
                                "CertPathIter returning partial path and backtracking:\n{}",
                                path_debug_string(certs)
                            ));
                        }
                        path.pop();
                        return true;
                    }
                    if delegate.is_debug_log_enabled() {
                        delegate.debug_log("CertPathIter backtracking...");
                    }
                    path.pop();
                    continue;
                }
            }
            let next_cert = next.cert.clone().expect("the next issuer was just found");
            match next.trust.trust.r#type {
                CertificateTrustType::TrustedAnchor => {
                    if path.empty() {
                        if delegate.is_debug_log_enabled() {
                            delegate.debug_log("Leaf is a trust anchor, considering as UNSPECIFIED");
                        }
                        next.trust.override_cert_trust(for_unspecified());
                    }
                }
                CertificateTrustType::TrustedLeaf => {
                    if !path.empty() {
                        if delegate.is_debug_log_enabled() {
                            delegate.debug_log("Issuer is a trust leaf, considering as UNSPECIFIED");
                        }
                        next.trust.override_cert_trust(for_unspecified());
                    }
                }
                _ => {}
            }
            match next.trust.trust.r#type {
                CertificateTrustType::TrustedLeaf | CertificateTrustType::TrustedAnchorOrLeaf => {
                    if path.empty()
                        && next.trust.trust.require_leaf_self_signed
                        && !verify_certificate_is_self_signed(&next_cert, delegate.get_verify_cache(), None)
                    {
                        if delegate.is_debug_log_enabled() {
                            delegate.debug_log(
                                "Leaf is trusted with require_leaf_selfsigned but is not self-signed, considering as UNSPECIFIED",
                            );
                        }
                        next.trust.override_cert_trust(for_unspecified());
                    }
                }
                CertificateTrustType::TrustedAnchor | CertificateTrustType::Distrusted | CertificateTrustType::Unspecified => {}
            }

            match next.trust.trust.r#type {
                CertificateTrustType::Distrusted
                | CertificateTrustType::TrustedAnchor
                | CertificateTrustType::TrustedAnchorOrLeaf
                | CertificateTrustType::TrustedLeaf => {
                    *certs = path.copy_path();
                    certs.push(next_cert);
                    if delegate.is_debug_log_enabled() {
                        delegate.debug_log(&format!("CertPathIter returning path:\n{}", path_debug_string(certs)));
                    }
                    *anchor = std::mem::take(next).trust;
                    return true;
                }
                CertificateTrustType::Unspecified => {
                    *next = IssuerEntry::default();
                    if path.is_present(&next_cert) {
                        path.back().skipped_issuer_count += 1;
                        if delegate.is_debug_log_enabled() {
                            delegate.debug_log(&format!("CertPathIter skipping dupe cert: {}", cert_debug_string(&next_cert)));
                        }
                        continue;
                    }
                    path.append(CertIssuersIter::new(next_cert));
                    if delegate.is_debug_log_enabled() {
                        delegate.debug_log(&format!("CertPathIter cur_path_ =\n{}", path.path_debug_string()));
                    }
                }
            }
        }
    }
}
