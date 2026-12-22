// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/quiche_linked_hash_map.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashMap;
use std::hash::Hash;

/// The default quiche_linked_hash_map_use_stable_block_list setting selects
/// std::list. An iterator is stable across insertions and across the erasure of
/// other entries; here it is the entry's slot instead of a node pointer.
pub(super) struct QuicheLinkedHashMap<K, V> {
    first: Option<LinkedHashMapIterator>,
    last: Option<LinkedHashMapIterator>,
    index: HashMap<K, LinkedHashMapIterator>,
    slots: Vec<Option<LinkedHashMapEntry<K, V>>>,
    free: Vec<LinkedHashMapIterator>,
}

pub(super) type LinkedHashMapIterator = usize;

struct LinkedHashMapEntry<K, V> {
    key: K,
    value: V,
    prev: Option<LinkedHashMapIterator>,
    next: Option<LinkedHashMapIterator>,
}

impl<K, V> Default for QuicheLinkedHashMap<K, V> {
    fn default() -> Self {
        QuicheLinkedHashMap { first: None, last: None, index: HashMap::new(), slots: Vec::new(), free: Vec::new() }
    }
}

impl<K: Copy + Eq + Hash, V> QuicheLinkedHashMap<K, V> {
    fn entry(&self, it: LinkedHashMapIterator) -> &LinkedHashMapEntry<K, V> {
        self.slots[it].as_ref().expect("erased iterator")
    }
    fn entry_mut(&mut self, it: LinkedHashMapIterator) -> &mut LinkedHashMapEntry<K, V> {
        self.slots[it].as_mut().expect("erased iterator")
    }

    pub(super) fn begin(&self) -> Option<LinkedHashMapIterator> {
        self.first
    }
    pub(super) fn next(&self, it: LinkedHashMapIterator) -> Option<LinkedHashMapIterator> {
        self.entry(it).next
    }
    pub(super) fn key(&self, it: LinkedHashMapIterator) -> K {
        self.entry(it).key
    }
    pub(super) fn value(&self, it: LinkedHashMapIterator) -> &V {
        &self.entry(it).value
    }
    pub(super) fn value_mut(&mut self, it: LinkedHashMapIterator) -> &mut V {
        &mut self.entry_mut(it).value
    }

    pub(super) fn empty(&self) -> bool {
        self.first.is_none()
    }

    pub(super) fn pop_front(&mut self) {
        let key = self.key(self.first.expect("pop_front on an empty map"));
        self.erase(&key);
    }

    pub(super) fn erase(&mut self, key: &K) -> bool {
        let Some(found) = self.index.remove(key) else {
            return false;
        };
        let entry = self.slots[found].take().expect("indexed entry");
        self.free.push(found);
        match entry.prev {
            None => self.first = entry.next,
            Some(prev) => self.entry_mut(prev).next = entry.next,
        }
        match entry.next {
            None => self.last = entry.prev,
            Some(next) => self.entry_mut(next).prev = entry.prev,
        }
        true
    }

    pub(super) fn find(&self, key: &K) -> Option<LinkedHashMapIterator> {
        self.index.get(key).copied()
    }

    pub(super) fn contains(&self, key: &K) -> bool {
        self.find(key).is_some()
    }

    pub(super) fn size(&self) -> usize {
        self.index.len()
    }

    /// InsertInternal. Inserting an existing key preserves its position and value.
    pub(super) fn insert(&mut self, key: K, value: V) -> (LinkedHashMapIterator, bool) {
        if let Some(existing) = self.find(&key) {
            return (existing, false);
        }
        let entry = Some(LinkedHashMapEntry { key, value, prev: self.last, next: None });
        let it = match self.free.pop() {
            Some(it) => {
                self.slots[it] = entry;
                it
            }
            None => {
                self.slots.push(entry);
                self.slots.len() - 1
            }
        };
        match self.last {
            None => self.first = Some(it),
            Some(last) => self.entry_mut(last).next = Some(it),
        }
        self.last = Some(it);
        self.index.insert(key, it);
        (it, true)
    }

    /// Rust helper for the range loops of Go: the keys in insertion order.
    pub(super) fn keys(&self) -> Vec<K> {
        let mut keys = Vec::with_capacity(self.size());
        let mut it = self.first;
        while let Some(i) = it {
            keys.push(self.key(i));
            it = self.next(i);
        }
        keys
    }

    #[cfg(test)]
    pub(super) fn last(&self) -> Option<LinkedHashMapIterator> {
        self.last
    }
}
