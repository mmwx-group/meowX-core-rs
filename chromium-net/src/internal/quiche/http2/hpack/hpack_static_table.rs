// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/hpack_static_table.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::collections::HashMap;

use super::*;

/// Number of entries in the HPACK static table.
pub const STATIC_TABLE_SIZE: u64 = 61;

/// HpackStaticTable provides |static_entries| and |static_index| for HPACK
/// encoding and decoding contexts. Once initialized, an instance is read only
/// and may be accessed only through its const interface. Such an instance may
/// be shared across multiple HPACK contexts.
#[derive(Debug, Default)]
pub struct HpackStaticTable {
    pub(super) static_entries: Vec<HpackEntry>,
    pub(super) static_index: HashMap<HpackLookupEntry, u64>,
    pub(super) static_name_index: HashMap<Vec<u8>, u64>,
}

impl HpackStaticTable {
    /// Prepares HpackStaticTable by filling up static_entries and static_index
    /// from an array of struct HpackStaticEntry. Must be called exactly once.
    pub fn initialize(&mut self, static_entry_table: &[HpackStaticEntry]) {
        if self.is_initialized() {
            panic!("duplicate static table initialization");
        }
        self.static_entries = Vec::with_capacity(static_entry_table.len());
        for it in static_entry_table {
            let (name, value) = (it.name, it.value);
            self.static_entries
                .push(HpackEntry::new(name.to_vec(), value.to_vec(), 0));
        }
        self.static_index = HashMap::new();
        self.static_name_index = HashMap::new();
        let mut insertion_count: u64 = 0;
        for entry in &self.static_entries {
            let key = HpackLookupEntry {
                name: entry.name().to_vec(),
                value: entry.value().to_vec(),
            };
            if self.static_index.contains_key(&key) {
                panic!("duplicate static entry");
            }
            self.static_index.insert(key, insertion_count);
            // Multiple static entries may have the same name, so inserts may fail.
            if !self.static_name_index.contains_key(entry.name()) {
                self.static_name_index
                    .insert(entry.name().to_vec(), insertion_count);
            }
            insertion_count += 1;
        }
    }

    /// Returns whether initialize() has been called.
    pub fn is_initialized(&self) -> bool {
        !self.static_entries.is_empty()
    }

    // Accessors. The returned views are shared and must not be mutated.
    pub fn get_static_entries(&self) -> &[HpackEntry] {
        &self.static_entries
    }

    pub fn get_static_index(&self) -> &HashMap<HpackLookupEntry, u64> {
        &self.static_index
    }

    pub fn get_static_name_index(&self) -> &HashMap<Vec<u8>, u64> {
        &self.static_name_index
    }
}
