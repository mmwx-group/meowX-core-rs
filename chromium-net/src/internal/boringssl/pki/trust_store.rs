// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/trust_store.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::Input;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CertificateTrustType {
    #[default]
    Distrusted,
    Unspecified,
    TrustedAnchor,
    TrustedAnchorOrLeaf,
    TrustedLeaf,
}

use CertificateTrustType::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CertificateTrust {
    pub r#type: CertificateTrustType,
    pub enforce_anchor_expiry: bool,
    pub enforce_anchor_constraints: bool,
    pub require_anchor_basic_constraints: bool,
    pub require_leaf_self_signed: bool,
}

fn for_type(r#type: CertificateTrustType) -> CertificateTrust {
    CertificateTrust { r#type, ..CertificateTrust::default() }
}

pub fn for_trust_anchor() -> CertificateTrust {
    for_type(TrustedAnchor)
}

pub fn for_trust_anchor_or_leaf() -> CertificateTrust {
    for_type(TrustedAnchorOrLeaf)
}

pub fn for_trusted_leaf() -> CertificateTrust {
    for_type(TrustedLeaf)
}

pub fn for_unspecified() -> CertificateTrust {
    for_type(Unspecified)
}

pub fn for_distrusted() -> CertificateTrust {
    for_type(Distrusted)
}

const UNSPECIFIED_STR: &str = "UNSPECIFIED";
const DISTRUSTED_STR: &str = "DISTRUSTED";
const TRUSTED_ANCHOR_STR: &str = "TRUSTED_ANCHOR";
const TRUSTED_ANCHOR_OR_LEAF_STR: &str = "TRUSTED_ANCHOR_OR_LEAF";
const TRUSTED_LEAF_STR: &str = "TRUSTED_LEAF";
const ENFORCE_EXPIRY: &str = "enforce_anchor_expiry";
const ENFORCE_CONSTRAINTS: &str = "enforce_anchor_constraints";
const REQUIRE_BASIC: &str = "require_anchor_basic_constraints";
const REQUIRE_SELF_SIGNED: &str = "require_leaf_selfsigned";

impl CertificateTrust {
    pub fn with_enforce_anchor_expiry(mut self, v: bool) -> CertificateTrust {
        self.enforce_anchor_expiry = v;
        self
    }

    pub fn with_enforce_anchor_constraints(mut self, v: bool) -> CertificateTrust {
        self.enforce_anchor_constraints = v;
        self
    }

    pub fn with_require_anchor_basic_constraints(mut self, v: bool) -> CertificateTrust {
        self.require_anchor_basic_constraints = v;
        self
    }

    pub fn with_require_leaf_self_signed(mut self, v: bool) -> CertificateTrust {
        self.require_leaf_self_signed = v;
        self
    }

    pub fn is_trust_anchor(&self) -> bool {
        match self.r#type {
            Distrusted | Unspecified | TrustedLeaf => false,
            TrustedAnchor | TrustedAnchorOrLeaf => true,
        }
    }

    pub fn is_trust_leaf(&self) -> bool {
        match self.r#type {
            TrustedLeaf | TrustedAnchorOrLeaf => true,
            Distrusted | Unspecified | TrustedAnchor => false,
        }
    }

    pub fn is_distrusted(&self) -> bool {
        self.r#type == Distrusted
    }

    pub fn has_unspecified_trust(&self) -> bool {
        self.r#type == Unspecified
    }

    pub fn to_debug_string(&self) -> String {
        let mut result = match self.r#type {
            Unspecified => UNSPECIFIED_STR,
            Distrusted => DISTRUSTED_STR,
            TrustedAnchor => TRUSTED_ANCHOR_STR,
            TrustedAnchorOrLeaf => TRUSTED_ANCHOR_OR_LEAF_STR,
            TrustedLeaf => TRUSTED_LEAF_STR,
        }
        .to_string();
        for (set, name) in [
            (self.enforce_anchor_expiry, ENFORCE_EXPIRY),
            (self.enforce_anchor_constraints, ENFORCE_CONSTRAINTS),
            (self.require_anchor_basic_constraints, REQUIRE_BASIC),
            (self.require_leaf_self_signed, REQUIRE_SELF_SIGNED),
        ] {
            if set {
                result.push('+');
                result.push_str(name);
            }
        }
        result
    }
}

pub fn certificate_trust_from_debug_string(s: &str) -> Option<CertificateTrust> {
    let split = split_string(s.as_bytes(), b'+');
    let is = |a: &[u8], b: &str| is_equal_no_case(a, b.as_bytes());
    let first = *split.first()?;
    let mut trust = if is(first, UNSPECIFIED_STR) {
        for_unspecified()
    } else if is(first, DISTRUSTED_STR) {
        for_distrusted()
    } else if is(first, TRUSTED_ANCHOR_STR) {
        for_trust_anchor()
    } else if is(first, TRUSTED_ANCHOR_OR_LEAF_STR) {
        for_trust_anchor_or_leaf()
    } else if is(first, TRUSTED_LEAF_STR) {
        for_trusted_leaf()
    } else {
        return None;
    };
    for option in &split[1..] {
        if is(option, ENFORCE_EXPIRY) {
            trust = trust.with_enforce_anchor_expiry(true);
        } else if is(option, ENFORCE_CONSTRAINTS) {
            trust = trust.with_enforce_anchor_constraints(true);
        } else if is(option, REQUIRE_BASIC) {
            trust = trust.with_require_anchor_basic_constraints(true);
        } else if is(option, REQUIRE_SELF_SIGNED) {
            trust = trust.with_require_leaf_self_signed(true);
        } else {
            return None;
        }
    }
    Some(trust)
}

#[derive(Clone, Copy, Debug)]
pub struct TrustedSubtree {
    pub range: Subtree,
    pub hash: TreeHash,
}

#[derive(Clone, Debug)]
pub struct LogTrustedSubtrees {
    pub log_number: u16,
    pub trusted_subtrees: Vec<TrustedSubtree>,
}

#[derive(Debug)]
pub struct MTCAnchor {
    pub(super) ca_id: Vec<u8>,
    pub(super) ca_signature_algorithm: SignatureAlgorithm,
    pub(super) ca_key: Input,
    synthetic_cert: Option<Arc<ParsedCertificate>>,
    trusted_subtrees: Vec<LogTrustedSubtrees>,
}

impl MTCAnchor {
    pub fn new(ca_id: &[u8], algorithm: SignatureAlgorithm, ca_key: Input, logs: Vec<LogTrustedSubtrees>) -> MTCAnchor {
        MTCAnchor {
            ca_id: ca_id.to_vec(),
            ca_signature_algorithm: algorithm,
            ca_key,
            synthetic_cert: create_synthetic_cert(ca_id),
            trusted_subtrees: logs,
        }
    }

    pub fn is_valid(&self) -> bool {
        if self.synthetic_cert.is_none() {
            return false;
        }
        let mut min_log_number = 0;
        for log in &self.trusted_subtrees {
            if log.log_number <= min_log_number {
                return false;
            }
            min_log_number = log.log_number;
            let mut min_subtree = Subtree::default();
            for subtree in &log.trusted_subtrees {
                if !subtree.range.is_valid() || subtree.range.less(&min_subtree) {
                    return false;
                }
                min_subtree = subtree.range;
            }
        }
        true
    }

    /// The anchor must be valid.
    pub fn normalized_subject(&self) -> &Input {
        &self.as_cert().normalized_subject
    }

    pub fn cert_trust(&self) -> CertificateTrust {
        for_trust_anchor()
    }

    /// The anchor must be valid.
    pub fn as_cert(&self) -> &Arc<ParsedCertificate> {
        self.synthetic_cert.as_ref().expect("invalid MTC anchor")
    }

    pub fn subtree_hash(&self, log_number: u16, target: Subtree) -> Option<&TreeHash> {
        let log = self.trusted_subtrees.iter().find(|log| log.log_number == log_number)?;
        let subtrees = &log.trusted_subtrees;
        let i = subtrees.partition_point(|s| s.range.less(&target));
        if i == subtrees.len() || subtrees[i].range != target {
            return None;
        }
        Some(&subtrees[i].hash)
    }

    pub fn trusted_subtrees_debug_string(&self) -> String {
        if self.trusted_subtrees.is_empty() {
            return "none".to_string();
        }
        let mut result = String::new();
        for (i, log) in self.trusted_subtrees.iter().enumerate() {
            if i != 0 {
                result.push_str(", ");
            }
            result.push_str(&format!("log {}:", log.log_number));
            match (log.trusted_subtrees.first(), log.trusted_subtrees.last()) {
                (Some(first), Some(last)) => {
                    result.push_str(&format!("{} subtrees({}..{})", log.trusted_subtrees.len(), first.range.start, last.range.end));
                }
                _ => result.push_str("empty"),
            }
        }
        result
    }
}

fn create_synthetic_cert(id: &[u8]) -> Option<Arc<ParsedCertificate>> {
    let (mut b, mut cert, mut tbs, mut version, mut validity) =
        (bs::CBB::default(), bs::CBB::default(), bs::CBB::default(), bs::CBB::default(), bs::CBB::default());
    let (mut seq, mut set, mut log, mut sig) = (bs::CBB::default(), bs::CBB::default(), bs::CBB::default(), bs::CBB::default());
    if !b.init(0)
        || !b.add_asn1(&mut cert, bs::Tag::SEQUENCE)
        || !cert.add_asn1(&mut tbs, bs::Tag::SEQUENCE)
        || !tbs.add_asn1(&mut version, bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 0)
        || !version.add_asn1_uint64(2)
        || !tbs.add_asn1_uint64(0)
        || !tbs.add_asn1_element(bs::Tag::SEQUENCE, &[])
        || !tbs.add_asn1_element(bs::Tag::SEQUENCE, &[])
        || !tbs.add_asn1(&mut validity, bs::Tag::SEQUENCE)
        || !validity.add_asn1_element(bs::Tag::GENERALIZED_TIME, b"00000101000000Z")
        || !validity.add_asn1_element(bs::Tag::GENERALIZED_TIME, b"99991231235960Z")
        || !tbs.add_asn1(&mut seq, bs::Tag::SEQUENCE)
        || !seq.add_asn1(&mut set, bs::Tag::SET)
        || !set.add_asn1(&mut log, bs::Tag::SEQUENCE)
        || !log.add_asn1_element(bs::Tag::OBJECT, &[0x2b, 6, 1, 4, 1, 0x82, 0xda, 0x4b, 0x2f, 1])
    {
        panic!("failed to build synthetic certificate subject");
    }
    let text = bs::CBS::new(id).asn1_relative_oid_to_text()?;
    if !log.add_asn1_element(bs::Tag::UTF8_STRING, text.as_bytes())
        || !tbs.add_asn1_element(bs::Tag::SEQUENCE, &[])
        || !cert.add_asn1_element(bs::Tag::SEQUENCE, &[])
        || !cert.add_asn1(&mut sig, bs::Tag::BIT_STRING)
        || !sig.add_u8(0)
        || !b.flush()
    {
        panic!("failed to finish synthetic certificate");
    }
    let der = b.data().to_vec();
    create_parsed_certificate_from_der(&der, ParseCertificateOptions::default(), None)
}

#[derive(Clone, Debug, Default)]
pub struct TrustAnchor {
    pub trust: CertificateTrust,
    pub mtc: Option<Arc<MTCAnchor>>,
}

impl TrustAnchor {
    pub fn override_cert_trust(&mut self, t: CertificateTrust) {
        self.trust = t;
    }
}

/// The empty methods of Go's TrustStoreBase are the default methods here and
/// in CertIssuerSource.
pub trait TrustStore: CertIssuerSource {
    fn get_trust(&self, cert: &Arc<ParsedCertificate>) -> CertificateTrust;

    fn get_trusted_mtc_issuer_of(&self, _cert: &Arc<ParsedCertificate>) -> Option<Arc<MTCAnchor>> {
        None
    }
}
