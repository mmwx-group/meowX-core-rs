// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/expiring_cache.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashMap;

use super::*;
use crate::internal::base::Time;

/// ExpiringCache specialized for CertVerificationCache.
#[derive(Default)]
pub(super) struct VerificationCache {
    pub(super) entries: HashMap<[u8; 32], CacheEntry>,
}

pub(super) struct CacheEntry {
    pub(super) cached_result: CachedResult,
    pub(super) validity: CacheValidityPeriod,
}

impl VerificationCache {
    pub(super) fn get(&mut self, key: &[u8; 32], now: Time) -> Option<&CachedResult> {
        if !self.entries.get(key)?.validity.valid(now) {
            self.entries.remove(key);
            return None;
        }
        self.entries.get(key).map(|entry| &entry.cached_result)
    }

    pub(super) fn put(&mut self, key: [u8; 32], value: CachedResult, now: Time, expiration: CacheValidityPeriod) {
        if !self.entries.contains_key(&key) && self.entries.len() == MAX_CACHE_ENTRIES {
            self.compact(now);
        }
        self.entries.insert(key, CacheEntry { cached_result: value, validity: expiration });
    }

    fn compact(&mut self, now: Time) {
        self.entries.retain(|_, entry| entry.validity.valid(now));

        // ExpiringCache evicts in RequestParams::operator< order.
        while self.entries.len() >= MAX_CACHE_ENTRIES {
            let Some(first) = self.entries.keys().min().copied() else {
                return;
            };
            self.entries.remove(&first);
        }
    }
}
