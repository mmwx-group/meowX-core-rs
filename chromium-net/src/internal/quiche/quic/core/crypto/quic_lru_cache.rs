// Copyright (c) 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_lru_cache.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::{BTreeMap, HashMap};

use super::*;

/// QuicLRUCache specialized for the client ticket cache. Go links the
/// entries in a list. Here each entry has a position, which only grows.
#[derive(Default)]
pub(super) struct QuicLRUCache {
    /// Position to key, the least recently used first.
    pub(super) order: BTreeMap<u64, String>,
    pub(super) entries: HashMap<String, (u64, CacheEntry)>,
    last_position: u64,
}

impl QuicLRUCache {
    fn next_position(&mut self) -> u64 {
        self.last_position += 1;
        self.last_position
    }

    pub(super) fn insert(&mut self, key: &str, value: CacheEntry) {
        self.erase(key);
        let position = self.next_position();
        self.entries.insert(key.to_string(), (position, value));
        self.order.insert(position, key.to_string());
        if self.entries.len() > DEFAULT_MAX_ENTRIES {
            if let Some((_, key)) = self.order.pop_first() {
                self.entries.remove(&key);
            }
        }
    }

    pub(super) fn lookup(&mut self, key: &str) -> Option<&mut CacheEntry> {
        let position = self.next_position();
        let (at, entry) = self.entries.get_mut(key)?;
        // QuicheLinkedHashMap erases then re-inserts the same value at the back.
        let key = self.order.remove(at)?;
        self.order.insert(position, key);
        *at = position;
        Some(entry)
    }

    pub(super) fn erase(&mut self, key: &str) {
        if let Some((position, _)) = self.entries.remove(key) {
            self.order.remove(&position);
        }
    }
}
