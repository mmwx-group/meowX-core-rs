// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_decoder_tables.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::common::QuicheCircularDeque;
use crate::internal::quiche::http2::decoder::DEFAULT_HEADER_TABLE_SIZE;

/// HpackDecoderDynamicTable implements HPACK compression feature "indexed
/// headers"; previously sent headers may be referenced later by their index
/// in the dynamic table. See these sections of the RFC:
///   http://httpwg.org/specs/rfc7541.html#dynamic.table
///   http://httpwg.org/specs/rfc7541.html#dynamic.table.management
#[derive(Debug, Default)]
pub struct HpackDecoderDynamicTable {
    pub(super) table: QuicheCircularDeque<HpackEntry>,
    /// The last received DynamicTableSizeUpdate value, initialized to
    /// SETTINGS_HEADER_TABLE_SIZE.
    pub(super) size_limit: u64,
    pub(super) current_size: u64,
}

impl HpackDecoderDynamicTable {
    /// Sets a new size limit, received from the peer; performs evictions if
    /// necessary to ensure that the current size does not exceed the new limit.
    /// The caller needs to have validated that size_limit does not
    /// exceed the acknowledged value of SETTINGS_HEADER_TABLE_SIZE.
    pub fn dynamic_table_size_update(&mut self, limit: u64) {
        self.ensure_size_no_more_than(limit);
        self.size_limit = limit;
    }

    /// Insert entry if possible.
    /// If entry is too large to insert, then dynamic table will be empty.
    pub fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let entry = HpackEntry::new(name, value, 0);
        let entry_size = entry.size();
        if entry_size > self.size_limit {
            self.table.clear();
            self.current_size = 0;
            return;
        }
        let insert_limit = self.size_limit - entry_size;
        self.ensure_size_no_more_than(insert_limit);
        self.table.push_front(entry);
        self.current_size += entry_size;
    }

    /// If index is valid, returns the entry, otherwise returns None.
    pub fn lookup(&self, index: u64) -> Option<&HpackEntry> {
        if index < self.table.size() as u64 {
            return Some(self.table.at(index as usize));
        }
        None
    }

    /// Drop older entries to ensure the size is not greater than limit.
    pub(super) fn ensure_size_no_more_than(&mut self, limit: u64) {
        while self.current_size > limit {
            self.remove_last_entry();
        }
    }

    /// Removes the oldest dynamic table entry.
    pub(super) fn remove_last_entry(&mut self) {
        if !self.table.empty() {
            self.current_size -= self.table.back().size();
            self.table.pop_back();
        }
    }
}

#[derive(Debug)]
pub struct HpackDecoderTables {
    pub(super) static_entries: &'static [HpackEntry],
    pub(super) dynamic_table: HpackDecoderDynamicTable,
}

impl HpackDecoderTables {
    pub(super) fn new() -> HpackDecoderTables {
        HpackDecoderTables {
            static_entries: obtain_hpack_static_table().get_static_entries(),
            dynamic_table: HpackDecoderDynamicTable {
                size_limit: DEFAULT_HEADER_TABLE_SIZE as u64,
                ..HpackDecoderDynamicTable::default()
            },
        }
    }

    /// Sets a new size limit, received from the peer; performs evictions if
    /// necessary to ensure that the current size does not exceed the new limit.
    /// The caller needs to have validated that size_limit does not
    /// exceed the acknowledged value of SETTINGS_HEADER_TABLE_SIZE.
    pub(super) fn dynamic_table_size_update(&mut self, size_limit: u64) {
        self.dynamic_table.dynamic_table_size_update(size_limit);
    }

    /// Insert entry if possible.
    /// If entry is too large to insert, then dynamic table will be empty.
    pub(super) fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        self.dynamic_table.insert(name, value);
    }

    /// If index is valid, returns the entry, otherwise returns None.
    pub fn lookup(&self, index: u64) -> Option<&HpackEntry> {
        if index == 0 {
            return None;
        }
        if index < FIRST_DYNAMIC_TABLE_INDEX {
            return Some(&self.static_entries[(index - 1) as usize]);
        }
        self.dynamic_table.lookup(index - FIRST_DYNAMIC_TABLE_INDEX)
    }

    /// The size limit that the peer (the HPACK encoder) has told the decoder it is
    /// currently operating with. Defaults to SETTINGS_HEADER_TABLE_SIZE, 4096.
    pub(super) fn header_table_size_limit(&self) -> u64 {
        self.dynamic_table.size_limit
    }

    /// Sum of the sizes of the dynamic table entries.
    pub(super) fn current_header_table_size(&self) -> u64 {
        self.dynamic_table.current_size
    }
}
