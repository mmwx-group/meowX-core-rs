// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/verify_certificate_chain.cc at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::evp;
use crate::internal::boringssl::pki::der::Input;

/// PolicySet stores the DER value of each OID, excluding its tag and length.
pub type PolicySet = BTreeSet<Input>;

pub fn any_policy_set() -> PolicySet {
    PolicySet::from([K_ANY_POLICY_OID.clone()])
}

#[derive(Default)]
struct PolicyNode {
    parent_policies: Vec<Input>,
    mapped: bool,
    reachable: bool,
}

type PolicyLevel = BTreeMap<Input, PolicyNode>;

#[derive(Default)]
struct LevelDetails {
    expected_policy_map: BTreeMap<Input, Vec<Input>>,
    has_any_policy: bool,
}

/// ValidPolicyGraph follows the inverted expected-policy map in
/// verify_certificate_chain.cc. A policy with no parents descends from anyPolicy.
#[derive(Default)]
struct ValidPolicyGraph {
    levels: Vec<PolicyLevel>,
    current_level: LevelDetails,
}

impl ValidPolicyGraph {
    fn init(&mut self) {
        self.set_null();
        self.start_level();
        self.add_any_policy_node();
    }

    fn is_null(&self) -> bool {
        !self.current_level.has_any_policy && self.levels.last().is_none_or(|level| level.is_empty())
    }

    fn set_null(&mut self) {
        self.levels.clear();
        self.current_level = LevelDetails::default();
    }

    fn start_level(&mut self) -> LevelDetails {
        if let Some(level) = self.levels.last() {
            for (policy, node) in level {
                if !node.mapped {
                    self.current_level.expected_policy_map.entry(policy.clone()).or_default().push(policy.clone());
                }
            }
        }
        self.levels.push(PolicyLevel::new());
        std::mem::take(&mut self.current_level)
    }

    fn get_user_constrained_policy_set(&mut self, initial: &PolicySet) -> PolicySet {
        let mut result = PolicySet::new();
        let any = initial.contains(&K_ANY_POLICY_OID);
        let Some(last) = self.levels.last_mut() else {
            return result;
        };
        if self.current_level.has_any_policy {
            if any {
                return any_policy_set();
            }
            return initial.clone();
        }
        for node in last.values_mut() {
            node.reachable = true;
        }
        for i in (0..self.levels.len()).rev() {
            let (parents, levels) = self.levels.split_at_mut(i);
            for (policy, node) in &levels[0] {
                if !node.reachable {
                    continue;
                }
                if node.parent_policies.is_empty() {
                    if any || initial.contains(policy) {
                        result.insert(policy.clone());
                    }
                } else if let Some(parent_level) = parents.last_mut() {
                    for parent in &node.parent_policies {
                        if let Some(n) = parent_level.get_mut(parent) {
                            n.reachable = true;
                        }
                    }
                }
            }
        }
        result
    }

    fn add_any_policy_node(&mut self) {
        self.current_level.has_any_policy = true;
    }

    fn add_node(&mut self, policy: &Input, parents: Vec<Input>) {
        self.add_node_returning_iterator(policy, parents);
    }

    fn add_node_with_parent_any_policy(&mut self, policy: &Input) {
        self.add_node(policy, Vec::new());
    }

    fn add_policy_mapping(&mut self, issuer: &Input, subject: &Input) {
        let Some(level) = self.levels.last() else {
            return;
        };
        if !level.contains_key(issuer) && !self.current_level.has_any_policy {
            return;
        }
        // Finds the existing node, or adds one descending from anyPolicy.
        self.add_node_returning_iterator(issuer, Vec::new()).mapped = true;
        self.current_level.expected_policy_map.entry(subject.clone()).or_default().push(issuer.clone());
    }

    fn delete_node(&mut self, policy: &Input) {
        if let Some(level) = self.levels.last_mut() {
            level.remove(policy);
        }
    }

    fn add_node_returning_iterator(&mut self, policy: &Input, parents: Vec<Input>) -> &mut PolicyNode {
        let level = self.levels.last_mut().expect("no current policy level");
        level.entry(policy.clone()).or_insert_with(|| PolicyNode { parent_policies: parents, ..PolicyNode::default() })
    }
}

#[derive(Clone, Debug)]
pub struct MTCCosigner {
    pub signature_algorithm: SignatureAlgorithm,
    pub key: Input,
}

pub trait VerifyCertificateChainDelegate {
    fn is_signature_algorithm_acceptable(&self, algorithm: SignatureAlgorithm, errors: &mut CertErrors) -> bool;
    fn is_public_key_acceptable(&self, key: &evp::PKey, errors: &mut CertErrors) -> bool;
    fn get_verify_cache(&self) -> Option<&dyn SignatureVerifyCache>;
    fn accept_pre_certificates(&self) -> bool;
    fn get_mtc_cosigner(&self, id: &[u8]) -> Option<MTCCosigner>;
    fn is_cosignature_verification_result_acceptable(&self, anchor: &MTCAnchor, valid_additional_cosigners: &[Vec<u8>]) -> bool;
    fn is_debug_log_enabled(&self) -> bool;
    fn debug_log(&self, msg: &str);
}

pub(super) struct PathVerifier<'a> {
    valid_policy_graph: ValidPolicyGraph,
    pub(super) user_constrained_policy_set: PolicySet,
    pub(super) name_constraints_list: Vec<&'a NameConstraints>,
    pub(super) explicit_policy: usize,
    pub(super) inhibit_any_policy: usize,
    pub(super) policy_mapping: usize,
    pub(super) working_public_key: Option<evp::PKey>,
    pub(super) working_normalized_issuer_name: Input,
    pub(super) working_mtc_anchor: Option<Arc<MTCAnchor>>,
    pub(super) max_path_length: usize,
    pub(super) delegate: &'a dyn VerifyCertificateChainDelegate,
}

impl<'a> PathVerifier<'a> {
    pub(super) fn new(delegate: &'a dyn VerifyCertificateChainDelegate) -> PathVerifier<'a> {
        PathVerifier {
            valid_policy_graph: ValidPolicyGraph::default(),
            user_constrained_policy_set: PolicySet::new(),
            name_constraints_list: Vec::new(),
            explicit_policy: 0,
            inhibit_any_policy: 0,
            policy_mapping: 0,
            working_public_key: None,
            working_normalized_issuer_name: Input::default(),
            working_mtc_anchor: None,
            max_path_length: 0,
            delegate,
        }
    }

    pub(super) fn init_policy_graph(&mut self) {
        self.valid_policy_graph.init();
    }

    pub(super) fn constrain_policies(&mut self, initial: &PolicySet) {
        self.user_constrained_policy_set = self.valid_policy_graph.get_user_constrained_policy_set(initial);
    }

    pub(super) fn verify_policies(&mut self, cert: &ParsedCertificate, target: bool, errors: &mut CertErrors) {
        let g = &mut self.valid_policy_graph;
        if cert.has_policy_oids && !g.is_null() {
            let mut prev = g.start_level();
            let mut cert_has_any_policy = false;
            for oid in &cert.policy_oids {
                if *oid == K_ANY_POLICY_OID {
                    cert_has_any_policy = true;
                    continue;
                }
                if let Some(parents) = prev.expected_policy_map.remove(oid) {
                    g.add_node(oid, parents);
                } else if prev.has_any_policy {
                    g.add_node_with_parent_any_policy(oid);
                }
            }
            if cert_has_any_policy && (self.inhibit_any_policy > 0 || !target && is_self_issued(cert)) {
                for (id, parents) in prev.expected_policy_map {
                    g.add_node(&id, parents);
                }
                if prev.has_any_policy {
                    g.add_any_policy_node();
                }
            }
        }
        if !cert.has_policy_oids {
            g.set_null();
        }
        if self.explicit_policy == 0 && g.is_null() {
            errors.add_error(K_NO_VALID_POLICY);
        }
    }

    pub(super) fn verify_policy_mappings(&mut self, cert: &ParsedCertificate, errors: &mut CertErrors) {
        if !cert.has_policy_mappings {
            return;
        }
        let g = &mut self.valid_policy_graph;
        for m in &cert.policy_mappings {
            if m.issuer_domain_policy == K_ANY_POLICY_OID || m.subject_domain_policy == K_ANY_POLICY_OID {
                g.set_null();
                errors.add_error(K_POLICY_MAPPING_ANY_POLICY);
                return;
            }
        }
        if self.policy_mapping > 0 {
            for m in &cert.policy_mappings {
                g.add_policy_mapping(&m.issuer_domain_policy, &m.subject_domain_policy);
            }
        }
        if self.policy_mapping == 0 {
            for m in &cert.policy_mappings {
                g.delete_node(&m.issuer_domain_policy);
            }
        }
    }

    pub(super) fn apply_policy_constraints(&mut self, cert: &ParsedCertificate) {
        if cert.has_policy_constraints {
            if let Some(n) = cert.policy_constraints.require_explicit_policy {
                self.explicit_policy = self.explicit_policy.min(usize::from(n));
            }
            if let Some(n) = cert.policy_constraints.inhibit_policy_mapping {
                self.policy_mapping = self.policy_mapping.min(usize::from(n));
            }
        }
        if let Some(n) = cert.inhibit_any_policy {
            self.inhibit_any_policy = self.inhibit_any_policy.min(usize::from(n));
        }
    }
}
