// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/crl_set.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashMap;
use std::sync::LazyLock;

use crate::internal::base;
use crate::internal::boringssl::crypto::fipsmodule::sha::sha256;
use crate::internal::boringssl::pki::der::Input;

pub(super) static BLOCKED_SPKIS: &[u8] = include_bytes!("SPKIBlockList.bin");

pub(super) static KNOWN_INTERCEPTION: &[u8] = include_bytes!("KnownInterceptionList.bin");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CRLSetResult {
    Revoked,
    Unknown,
    Good,
}

#[derive(Default)]
pub(super) struct CRLSet {
    pub(super) not_after: u64,
    pub(super) crls: HashMap<[u8; 32], Vec<Vec<u8>>>,
    pub(super) blocked_spkis: Input,
    pub(super) known_interception_spkis: Input,
    pub(super) limited_subjects: HashMap<[u8; 32], Vec<[u8; 32]>>,
}

/// CRLSet::BuiltinCRLSet parses an empty sequence-zero set augmented
/// with the two lists from the compiled root-store data.
pub(super) static BUILTIN_CRL_SET: LazyLock<CRLSet> = LazyLock::new(|| CRLSet {
    blocked_spkis: Input::from_static(BLOCKED_SPKIS),
    known_interception_spkis: Input::from_static(KNOWN_INTERCEPTION),
    ..CRLSet::default()
});

pub(super) fn in_hash_list(raw: &[u8], hash: &[u8; 32]) -> bool {
    let (mut low, mut high) = (0, raw.len() / 32);
    while low < high {
        let mid = low + (high - low) / 2;
        if raw[mid * 32..(mid + 1) * 32] < hash[..] {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    low < raw.len() / 32 && raw[low * 32..(low + 1) * 32] == hash[..]
}

impl CRLSet {
    pub(super) fn check_spki(&self, hash: &[u8; 32]) -> CRLSetResult {
        if in_hash_list(&self.blocked_spkis, hash) {
            return CRLSetResult::Revoked;
        }
        CRLSetResult::Good
    }

    pub(super) fn check_subject(&self, encoded_subject: &[u8], hash: &[u8; 32]) -> CRLSetResult {
        let digest = sha256(encoded_subject);
        let Some(allowed) = self.limited_subjects.get(&digest) else {
            return CRLSetResult::Good;
        };
        if allowed.contains(hash) {
            return CRLSetResult::Good;
        }
        CRLSetResult::Revoked
    }

    pub(super) fn check_serial(&self, mut serial: &[u8], issuer_hash: &[u8; 32]) -> CRLSetResult {
        if !serial.is_empty() && serial[0] & 0x80 != 0 {
            return CRLSetResult::Unknown;
        }
        while serial.len() > 1 && serial[0] == 0 {
            serial = &serial[1..];
        }
        let Some(serials) = self.crls.get(issuer_hash) else {
            return CRLSetResult::Unknown;
        };
        if serials.iter().any(|issuer_serial| issuer_serial == serial) {
            return CRLSetResult::Revoked;
        }
        CRLSetResult::Good
    }

    pub(super) fn is_known_interception_key(&self, hash: &[u8; 32]) -> bool {
        in_hash_list(&self.known_interception_spkis, hash)
    }

    pub(super) fn is_expired(&self) -> bool {
        if self.not_after == 0 {
            return false;
        }
        let now = base::time_now().unix() as u64;
        now > self.not_after
    }
}
