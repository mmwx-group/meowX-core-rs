// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/ev_root_ca_metadata.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashMap;
use std::sync::LazyLock;

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::{self, der::Input};

pub(super) const MAX_OIDS_PER_CA: usize = 2;

pub(super) struct EVMetadataEntry {
    pub(super) fingerprint: [u8; 32],
    pub(super) policy_oids: [&'static str; MAX_OIDS_PER_CA],
}

pub(super) struct EVRootCAMetadata {
    pub(super) ev_policy: HashMap<[u8; 32], Vec<Input>>,
    pub(super) policy_oids: pki::PolicySet,
}

static EV_METADATA: LazyLock<EVRootCAMetadata> = LazyLock::new(|| EVRootCAMetadata::new(&EV_ROOT_CA_METADATA_LIST));

pub(super) fn get_ev_root_ca_metadata() -> &'static EVRootCAMetadata {
    &EV_METADATA
}

pub(super) fn oid_string_to_der(policy: &str) -> Input {
    let mut cbb = bs::CBB::default();
    if !cbb.init(32) || !cbb.add_asn1_oid_from_text(policy.as_bytes()) {
        return Input::default();
    }
    let der = Input::copy_from_slice(&cbb.data());
    der
}

impl EVRootCAMetadata {
    pub(super) fn is_ev_policy_oid(&self, oid: &Input) -> bool {
        self.policy_oids.contains(oid)
    }

    pub(super) fn has_ev_policy_oid(&self, fingerprint: &[u8; 32], oid: &Input) -> bool {
        self.ev_policy.get(fingerprint).is_some_and(|oids| oids.contains(oid))
    }

    pub(super) fn new(roots: &[EVMetadataEntry]) -> EVRootCAMetadata {
        let mut m = EVRootCAMetadata { ev_policy: HashMap::new(), policy_oids: pki::PolicySet::new() };
        for root in roots {
            for policy in root.policy_oids {
                if policy.is_empty() {
                    break;
                }
                let policy_der = oid_string_to_der(policy);
                if policy_der.empty() {
                    continue;
                }
                m.ev_policy.entry(root.fingerprint).or_default().push(policy_der.clone());
                m.policy_oids.insert(policy_der);
            }
        }
        m
    }
}
