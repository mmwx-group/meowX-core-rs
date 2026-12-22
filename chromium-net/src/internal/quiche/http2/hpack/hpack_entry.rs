// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/hpack_entry.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

/// The constant amount added to name().len() and value().len() to
/// get the size of an HpackEntry as defined in 5.1.
pub const HPACK_ENTRY_SIZE_OVERHEAD: u64 = 32;

/// A structure for looking up entries in the static and dynamic tables.
/// C++ and Go hold views of the strings here; a key stored in a Rust map has
/// to own its bytes, so a lookup builds an owned key too.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HpackLookupEntry {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

/// A structure for an entry in the static table (3.3.1)
/// and the header table (3.3.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HpackEntry {
    pub(super) name: Vec<u8>,
    pub(super) value: Vec<u8>,
    pub(super) added_index: u64,
}

impl HpackEntry {
    pub fn new(name: Vec<u8>, value: Vec<u8>, added_index: u64) -> HpackEntry {
        HpackEntry {
            name,
            value,
            added_index,
        }
    }

    pub fn name(&self) -> &[u8] {
        &self.name
    }

    pub fn value(&self) -> &[u8] {
        &self.value
    }

    pub fn added_index(&self) -> u64 {
        self.added_index
    }

    /// Returns the size of an entry as defined in 5.1.
    pub fn size(&self) -> u64 {
        entry_size(self.name(), self.value())
    }

    /// The name and the value are arbitrary bytes; bytes that are not UTF-8
    /// show up as U+FFFD here.
    pub fn get_debug_string(&self) -> String {
        format!(
            "{{ name: \"{}\", value: \"{}\" }}",
            String::from_utf8_lossy(&self.name),
            String::from_utf8_lossy(&self.value)
        )
    }
}

/// HpackEntry::Size(name, value): returns the size of an entry as defined in 5.1.
pub fn entry_size(name: &[u8], value: &[u8]) -> u64 {
    name.len() as u64 + value.len() as u64 + HPACK_ENTRY_SIZE_OVERHEAD
}
