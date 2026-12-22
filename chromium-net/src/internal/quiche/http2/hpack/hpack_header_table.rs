// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/hpack_header_table.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::collections::HashMap;

use super::*;

/// Return value of get_by_name() and get_by_name_and_value() if matching entry
/// is not found. This value is never used in HPACK for indexing entries, see
/// https://httpwg.org/specs/rfc7541.html#index.address.space.
pub const HPACK_ENTRY_NOT_FOUND: u64 = 0;

/// A data structure for the static table (2.3.1) and the dynamic table (2.3.2).
pub struct HpackHeaderTable {
    // |static_entries|, |static_index|, and |static_name_index| are owned by
    // HpackStaticTable singleton.
    pub(super) static_entries: &'static [HpackEntry],
    /// Stores HpackEntries.
    pub(super) dynamic_entries: ChunkedQueue,
    pub(super) static_index: &'static HashMap<HpackLookupEntry, u64>,
    pub(super) static_name_index: &'static HashMap<Vec<u8>, u64>,
    // Track the most recently inserted HpackEntry for a given header name and
    // value, and for a given header name. C++ and Go store a pointer to the
    // entry in |dynamic_entries|; here the value is the added_index of that
    // entry, which identifies it just the same.
    pub(super) dynamic_index: HashMap<HpackLookupEntry, u64>,
    pub(super) dynamic_name_index: HashMap<Vec<u8>, u64>,
    /// Last acknowledged value for SETTINGS_HEADER_TABLE_SIZE.
    pub(super) settings_size_bound: u64,
    // Estimated current and maximum byte size of the table.
    // |max_size| <= |settings_size_bound|
    pub(super) size: u64,
    pub(super) max_size: u64,
    /// Total number of dynamic table insertions so far
    /// (including entries that have been evicted).
    pub(super) dynamic_table_insertions: u64,
}

impl HpackHeaderTable {
    pub fn new() -> HpackHeaderTable {
        HpackHeaderTable {
            static_entries: obtain_hpack_static_table().get_static_entries(),
            dynamic_entries: ChunkedQueue::default(),
            static_index: obtain_hpack_static_table().get_static_index(),
            static_name_index: obtain_hpack_static_table().get_static_name_index(),
            dynamic_index: HashMap::new(),
            dynamic_name_index: HashMap::new(),
            settings_size_bound: DEFAULT_HEADER_TABLE_SIZE_SETTING,
            size: 0,
            max_size: DEFAULT_HEADER_TABLE_SIZE_SETTING,
            dynamic_table_insertions: 0,
        }
    }

    /// Last-acknowledged value of SETTINGS_HEADER_TABLE_SIZE.
    pub fn settings_size_bound(&self) -> u64 {
        self.settings_size_bound
    }

    // Current and maximum estimated byte size of the table, as described in
    // 4.1. Notably, this is /not/ the number of entries in the table.
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn max_size(&self) -> u64 {
        self.max_size
    }

    /// Returns the index of the lowest-index entry matching |name|,
    /// or HPACK_ENTRY_NOT_FOUND if no matching entry is found.
    pub fn get_by_name(&self, name: &[u8]) -> u64 {
        if let Some(&i) = self.static_name_index.get(name) {
            return 1 + i;
        }
        if let Some(&added_index) = self.dynamic_name_index.get(name) {
            return self.dynamic_table_insertions - added_index + STATIC_TABLE_SIZE;
        }
        HPACK_ENTRY_NOT_FOUND
    }

    /// Returns the index of the lowest-index entry matching |name| and |value|,
    /// or HPACK_ENTRY_NOT_FOUND if no matching entry is found.
    pub fn get_by_name_and_value(&self, name: &[u8], value: &[u8]) -> u64 {
        let query = HpackLookupEntry {
            name: name.to_vec(),
            value: value.to_vec(),
        };
        if let Some(&i) = self.static_index.get(&query) {
            return 1 + i;
        }
        if let Some(&added_index) = self.dynamic_index.get(&query) {
            return self.dynamic_table_insertions - added_index + STATIC_TABLE_SIZE;
        }
        HPACK_ENTRY_NOT_FOUND
    }

    /// Sets the maximum size of the header table, evicting entries if
    /// necessary as described in 5.2. The value of max_size must not exceed
    /// settings_size_bound().
    pub fn set_max_size(&mut self, max_size: u64) {
        if max_size > self.settings_size_bound {
            panic!("HPACK limit exceeds SETTINGS");
        }
        self.max_size = max_size;
        if self.size > self.max_size {
            self.evict(self.eviction_count_to_reclaim(self.size - self.max_size));
            if self.size > self.max_size {
                panic!("incomplete eviction");
            }
        }
    }

    /// Sets the SETTINGS_HEADER_TABLE_SIZE bound of the table. Will call
    /// set_max_size() as needed to preserve max_size() <= settings_size_bound().
    pub fn set_settings_header_table_size(&mut self, settings_size: u64) {
        self.settings_size_bound = settings_size;
        self.set_max_size(self.settings_size_bound);
    }

    /// Determine the set of entries which would be evicted by the insertion
    /// of |name| & |value| into the table, as per section 4.4. No eviction
    /// actually occurs. The set is returned as the range [begin, end).
    /// (Exported in Go; the iterator type it returns is not, hence pub(super).)
    pub(super) fn eviction_set(&self, name: &[u8], value: &[u8]) -> (EntryIterator, EntryIterator) {
        let eviction_count = self.eviction_count_for_entry(name, value);
        let begin = self.dynamic_entries.begin();
        let mut end = begin;
        for _ in 0..eviction_count {
            end.incr(&self.dynamic_entries);
        }
        (begin, end)
    }

    /// Returns number of evictions required to enter |name| & |value|.
    pub(super) fn eviction_count_for_entry(&self, name: &[u8], value: &[u8]) -> usize {
        let available_size = self.max_size - self.size;
        let entry_size = entry_size(name, value);
        if entry_size <= available_size {
            // No evictions are required.
            return 0;
        }
        self.eviction_count_to_reclaim(entry_size - available_size)
    }

    /// Returns number of evictions required to reclaim |reclaim_size| table size.
    pub(super) fn eviction_count_to_reclaim(&self, mut reclaim_size: u64) -> usize {
        let mut count = 0;
        let mut it = self.dynamic_entries.begin();
        while it != self.dynamic_entries.end() && reclaim_size != 0 {
            let mut n = it.entry(&self.dynamic_entries).size();
            if reclaim_size < n {
                n = reclaim_size;
            }
            reclaim_size -= n;
            count += 1;
            it.incr(&self.dynamic_entries);
        }
        count
    }

    /// Evicts |count| oldest entries from the table.
    pub(super) fn evict(&mut self, count: usize) {
        for _ in 0..count {
            let entry = self.dynamic_entries.front();
            self.size -= entry.size();
            let query = HpackLookupEntry {
                name: entry.name().to_vec(),
                value: entry.value().to_vec(),
            };
            // Duplicates index the newest entry. Evicting an older entry must not
            // remove the newer entry's name or name-value index.
            if self.dynamic_index.get(&query) == Some(&entry.added_index()) {
                self.dynamic_index.remove(&query);
            }
            if self.dynamic_name_index.get(entry.name()) == Some(&entry.added_index()) {
                self.dynamic_name_index.remove(entry.name());
            }
            self.dynamic_entries.pop_front();
        }
        if self.dynamic_entries.empty() {
            self.dynamic_index.clear();
            self.dynamic_name_index.clear();
        }
    }

    /// Adds an entry for the representation, evicting entries as needed.
    pub fn try_add_entry(&mut self, name: &[u8], value: &[u8]) {
        self.evict(self.eviction_count_for_entry(name, value));
        let entry_size = entry_size(name, value);
        if entry_size > self.max_size - self.size {
            // Entire table has been emptied, but there's still insufficient room.
            return;
        }
        let entry = HpackEntry::new(name.to_vec(), value.to_vec(), self.dynamic_table_insertions);
        self.dynamic_entries.push_back(entry);
        // This needs to be incremented before we use dynamic_index and
        // dynamic_name_index next time.
        self.dynamic_table_insertions += 1;
        self.size += entry_size;

        let new_entry = self.dynamic_entries.back();
        let key = HpackLookupEntry {
            name: new_entry.name().to_vec(),
            value: new_entry.value().to_vec(),
        };
        // An entry with the same name and value, or with the same name, may
        // already exist in the dynamic index. It is replaced with the newly
        // added entry.
        self.dynamic_index.insert(key, new_entry.added_index());
        self.dynamic_name_index
            .insert(new_entry.name().to_vec(), new_entry.added_index());
    }
}
