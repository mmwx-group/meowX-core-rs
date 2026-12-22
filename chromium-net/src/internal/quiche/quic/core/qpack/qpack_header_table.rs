// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_header_table.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::borrow::Borrow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::quiche::common::QuicheCircularDeque;
use crate::internal::quiche::http2::hpack;

pub type QpackEntry = hpack::HpackEntry;
pub type QpackLookupEntry = hpack::HpackLookupEntry;

pub const QPACK_ENTRY_SIZE_OVERHEAD: u64 = hpack::HPACK_ENTRY_SIZE_OVERHEAD;

/// The encoder keeps stable entry pointers for both indexes. Decoder
/// entries live in the deque and are looked up by index.
///
/// QpackHeaderTableBase::RemoveEntryFromEnd is virtual. The operations that
/// can evict take the derived table's part as `evict`, which sees the entry
/// and its absolute index before the entry is removed.
pub struct QpackHeaderTableBase<T: Default + Borrow<QpackEntry>> {
    pub(super) dynamic_entries: QuicheCircularDeque<T>,
    dynamic_table_size: u64,
    dynamic_table_capacity: u64,
    maximum_dynamic_table_capacity: u64,
    max_entries: u64,
    dropped_entry_count: u64,
    dynamic_table_entry_referenced: bool,
}

impl<T: Default + Borrow<QpackEntry>> QpackHeaderTableBase<T> {
    fn new() -> QpackHeaderTableBase<T> {
        QpackHeaderTableBase {
            dynamic_entries: QuicheCircularDeque::new(),
            dynamic_table_size: 0,
            dynamic_table_capacity: 0,
            maximum_dynamic_table_capacity: 0,
            max_entries: 0,
            dropped_entry_count: 0,
            dynamic_table_entry_referenced: false,
        }
    }

    pub fn entry_fits_dynamic_table_capacity(&self, name: &[u8], value: &[u8]) -> bool {
        hpack::entry_size(name, value) <= self.dynamic_table_capacity
    }

    /// The caller has checked that the entry fits the capacity.
    fn insert_entry(&mut self, entry: T, evict: &mut dyn FnMut(&QpackEntry, u64)) -> u64 {
        let index = self.dropped_entry_count + self.dynamic_entries.size() as u64;
        let entry_size = entry.borrow().size();
        self.evict_down_to_capacity(self.dynamic_table_capacity - entry_size, evict);
        self.dynamic_table_size += entry_size;
        self.dynamic_entries.push_back(entry);
        index
    }

    fn set_dynamic_table_capacity(&mut self, capacity: u64, evict: &mut dyn FnMut(&QpackEntry, u64)) -> bool {
        if capacity > self.maximum_dynamic_table_capacity {
            return false;
        }
        self.dynamic_table_capacity = capacity;
        self.evict_down_to_capacity(capacity, evict);
        true
    }

    pub fn set_maximum_dynamic_table_capacity(&mut self, maximum_dynamic_table_capacity: u64) -> bool {
        if self.maximum_dynamic_table_capacity == 0 {
            self.maximum_dynamic_table_capacity = maximum_dynamic_table_capacity;
            self.max_entries = maximum_dynamic_table_capacity / 32;
            return true;
        }
        maximum_dynamic_table_capacity == self.maximum_dynamic_table_capacity
    }

    pub(super) fn set_dynamic_table_entry_referenced(&mut self) {
        self.dynamic_table_entry_referenced = true;
    }

    fn remove_entry_from_end(&mut self, evict: &mut dyn FnMut(&QpackEntry, u64)) {
        let entry: &QpackEntry = self.dynamic_entries.front().borrow();
        evict(entry, self.dropped_entry_count);
        let entry_size = entry.size();
        self.dynamic_table_size -= entry_size;
        self.dynamic_entries.pop_front();
        self.dropped_entry_count += 1;
    }

    fn evict_down_to_capacity(&mut self, capacity: u64, evict: &mut dyn FnMut(&QpackEntry, u64)) {
        while self.dynamic_table_size > capacity {
            self.remove_entry_from_end(evict);
        }
    }

    pub fn dynamic_table_size(&self) -> u64 {
        self.dynamic_table_size
    }
    pub fn dynamic_table_capacity(&self) -> u64 {
        self.dynamic_table_capacity
    }
    pub fn maximum_dynamic_table_capacity(&self) -> u64 {
        self.maximum_dynamic_table_capacity
    }
    pub fn max_entries(&self) -> u64 {
        self.max_entries
    }
    pub fn inserted_entry_count(&self) -> u64 {
        self.dynamic_entries.size() as u64 + self.dropped_entry_count
    }
    pub fn dropped_entry_count(&self) -> u64 {
        self.dropped_entry_count
    }
    pub fn dynamic_table_entry_referenced(&self) -> bool {
        self.dynamic_table_entry_referenced
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchType {
    NameAndValue,
    Name,
    NoMatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchResult {
    pub match_type: MatchType,
    pub is_static: bool,
    pub index: u64,
}

pub struct QpackEncoderHeaderTable {
    pub(super) base: QpackHeaderTableBase<Rc<QpackEntry>>,
    static_index: &'static HashMap<QpackLookupEntry, u64>,
    static_name_index: &'static HashMap<Vec<u8>, u64>,
    dynamic_index: HashMap<QpackLookupEntry, u64>,
    dynamic_name_index: HashMap<Vec<u8>, u64>,
}

impl std::ops::Deref for QpackEncoderHeaderTable {
    type Target = QpackHeaderTableBase<Rc<QpackEntry>>;
    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

/// QpackEncoderHeaderTable::RemoveEntryFromEnd, before the base class part.
fn remove_from_indices(
    dynamic_index: &mut HashMap<QpackLookupEntry, u64>,
    dynamic_name_index: &mut HashMap<Vec<u8>, u64>,
    entry: &QpackEntry,
    index: u64,
) {
    let query = QpackLookupEntry { name: entry.name().to_vec(), value: entry.value().to_vec() };
    if dynamic_index.get(&query) == Some(&index) {
        dynamic_index.remove(&query);
    }
    if dynamic_name_index.get(entry.name()) == Some(&index) {
        dynamic_name_index.remove(entry.name());
    }
}

impl QpackEncoderHeaderTable {
    #[allow(clippy::new_without_default)]
    pub fn new() -> QpackEncoderHeaderTable {
        QpackEncoderHeaderTable {
            base: QpackHeaderTableBase::new(),
            static_index: obtain_qpack_static_table().get_static_index(),
            static_name_index: obtain_qpack_static_table().get_static_name_index(),
            dynamic_index: HashMap::new(),
            dynamic_name_index: HashMap::new(),
        }
    }

    pub fn set_maximum_dynamic_table_capacity(&mut self, maximum_dynamic_table_capacity: u64) -> bool {
        self.base.set_maximum_dynamic_table_capacity(maximum_dynamic_table_capacity)
    }

    pub fn set_dynamic_table_capacity(&mut self, capacity: u64) -> bool {
        let (dynamic_index, dynamic_name_index) = (&mut self.dynamic_index, &mut self.dynamic_name_index);
        self.base.set_dynamic_table_capacity(capacity, &mut |entry, index| {
            remove_from_indices(dynamic_index, dynamic_name_index, entry, index)
        })
    }

    pub(super) fn set_dynamic_table_entry_referenced(&mut self) {
        self.base.set_dynamic_table_entry_referenced();
    }

    pub fn insert_entry(&mut self, name: &[u8], value: &[u8]) -> u64 {
        let entry = Rc::new(QpackEntry::new(name.to_vec(), value.to_vec(), 0));
        let (dynamic_index, dynamic_name_index) = (&mut self.dynamic_index, &mut self.dynamic_name_index);
        let index = self.base.insert_entry(entry, &mut |entry, index| {
            remove_from_indices(dynamic_index, dynamic_name_index, entry, index)
        });
        // Go also replaces the map keys, which are views into the entry. The
        // keys own their bytes here, so replacing the index is enough.
        self.dynamic_index.insert(QpackLookupEntry { name: name.to_vec(), value: value.to_vec() }, index);
        self.dynamic_name_index.insert(name.to_vec(), index);
        index
    }

    pub fn find_header_field(&self, name: &[u8], value: &[u8]) -> MatchResult {
        let query = QpackLookupEntry { name: name.to_vec(), value: value.to_vec() };
        if let Some(&index) = self.static_index.get(&query) {
            return MatchResult { match_type: MatchType::NameAndValue, is_static: true, index };
        }
        if let Some(&index) = self.dynamic_index.get(&query) {
            return MatchResult { match_type: MatchType::NameAndValue, is_static: false, index };
        }
        self.find_header_name(name)
    }

    pub fn find_header_name(&self, name: &[u8]) -> MatchResult {
        if let Some(&index) = self.static_name_index.get(name) {
            return MatchResult { match_type: MatchType::Name, is_static: true, index };
        }
        if let Some(&index) = self.dynamic_name_index.get(name) {
            return MatchResult { match_type: MatchType::Name, is_static: false, index };
        }
        MatchResult { match_type: MatchType::NoMatch, is_static: false, index: 0 }
    }

    pub fn max_insert_size_without_evicting_given_entry(&self, index: u64) -> u64 {
        if index > self.inserted_entry_count() {
            return self.dynamic_table_capacity();
        }
        let mut max_insert_size = self.dynamic_table_capacity() - self.dynamic_table_size();
        let mut entry_index = self.dropped_entry_count();
        for i in 0..self.dynamic_entries.size() {
            if entry_index >= index {
                break;
            }
            entry_index += 1;
            max_insert_size += self.dynamic_entries.at(i).size();
        }
        max_insert_size
    }

    pub fn draining_index(&self, draining_fraction: f32) -> u64 {
        let required_space = (draining_fraction * self.dynamic_table_capacity() as f32) as u64;
        let mut space_above_draining_index = self.dynamic_table_capacity() - self.dynamic_table_size();
        if self.dynamic_entries.empty() || space_above_draining_index >= required_space {
            return self.dropped_entry_count();
        }
        let mut it = 0;
        let mut entry_index = self.dropped_entry_count();
        while space_above_draining_index < required_space {
            space_above_draining_index += self.dynamic_entries.at(it).size();
            it += 1;
            entry_index += 1;
            if it == self.dynamic_entries.size() {
                return self.inserted_entry_count();
            }
        }
        entry_index
    }
}

pub trait Observer {
    fn on_insert_count_reached_threshold(&self);
    fn cancel(&self);
}

pub(super) struct RegisteredObserver {
    pub(super) required_insert_count: u64,
    /// Weak, because a blocked decoder also holds the table.
    pub(super) observer: Weak<dyn Observer>,
}

/// The table is shared by the QPACK decoder and its progressive decoders, and
/// an insertion runs observers that read the table again.
pub struct QpackDecoderHeaderTable {
    base: RefCell<QpackHeaderTableBase<QpackEntry>>,
    static_entries: &'static [QpackEntry],
    pub(super) observers: RefCell<Vec<RegisteredObserver>>,
}

impl QpackDecoderHeaderTable {
    #[allow(clippy::new_without_default)]
    pub fn new() -> QpackDecoderHeaderTable {
        QpackDecoderHeaderTable {
            base: RefCell::new(QpackHeaderTableBase::new()),
            static_entries: obtain_qpack_static_table().get_static_entries(),
            observers: RefCell::default(),
        }
    }

    pub fn close(&self) {
        for entry in self.observers.take() {
            if let Some(observer) = entry.observer.upgrade() {
                observer.cancel();
            }
        }
    }

    pub fn entry_fits_dynamic_table_capacity(&self, name: &[u8], value: &[u8]) -> bool {
        self.base.borrow().entry_fits_dynamic_table_capacity(name, value)
    }
    pub fn set_dynamic_table_capacity(&self, capacity: u64) -> bool {
        self.base.borrow_mut().set_dynamic_table_capacity(capacity, &mut |_, _| {})
    }
    pub fn set_maximum_dynamic_table_capacity(&self, maximum_dynamic_table_capacity: u64) -> bool {
        self.base.borrow_mut().set_maximum_dynamic_table_capacity(maximum_dynamic_table_capacity)
    }
    pub(super) fn set_dynamic_table_entry_referenced(&self) {
        self.base.borrow_mut().set_dynamic_table_entry_referenced();
    }
    pub fn maximum_dynamic_table_capacity(&self) -> u64 {
        self.base.borrow().maximum_dynamic_table_capacity()
    }
    pub fn max_entries(&self) -> u64 {
        self.base.borrow().max_entries()
    }
    pub fn inserted_entry_count(&self) -> u64 {
        self.base.borrow().inserted_entry_count()
    }
    pub fn dropped_entry_count(&self) -> u64 {
        self.base.borrow().dropped_entry_count()
    }
    pub fn dynamic_table_entry_referenced(&self) -> bool {
        self.base.borrow().dynamic_table_entry_referenced()
    }

    pub fn insert_entry(&self, name: &[u8], value: &[u8]) -> u64 {
        let entry = QpackEntry::new(name.to_vec(), value.to_vec(), 0);
        let index = self.base.borrow_mut().insert_entry(entry, &mut |_, _| {});
        loop {
            let observer = {
                let mut observers = self.observers.borrow_mut();
                match observers.first() {
                    Some(first) if first.required_insert_count <= self.inserted_entry_count() => {
                        observers.remove(0).observer
                    }
                    _ => break,
                }
            };
            if let Some(observer) = observer.upgrade() {
                observer.on_insert_count_reached_threshold();
            }
        }
        index
    }

    /// Returns a copy: inserting the entry again may evict the original.
    pub fn lookup_entry(&self, is_static: bool, mut index: u64) -> Option<QpackEntry> {
        if is_static {
            if index >= self.static_entries.len() as u64 {
                return None;
            }
            return Some(self.static_entries[index as usize].clone());
        }
        let base = self.base.borrow();
        if index < base.dropped_entry_count() {
            return None;
        }
        index -= base.dropped_entry_count();
        if index >= base.dynamic_entries.size() as u64 {
            return None;
        }
        Some(base.dynamic_entries.at(index as usize).clone())
    }

    pub fn register_observer(&self, required_insert_count: u64, observer: Weak<dyn Observer>) {
        let mut observers = self.observers.borrow_mut();
        let i = observers.partition_point(|entry| entry.required_insert_count <= required_insert_count);
        observers.insert(i, RegisteredObserver { required_insert_count, observer });
    }

    /// `observer` is identified by address, as the Go interface value is.
    pub fn unregister_observer(&self, required_insert_count: u64, observer: *const ()) {
        let mut observers = self.observers.borrow_mut();
        let mut i = observers.partition_point(|entry| entry.required_insert_count < required_insert_count);
        while i < observers.len() && observers[i].required_insert_count == required_insert_count {
            if observers[i].observer.as_ptr().cast::<()>() == observer {
                observers.remove(i);
                return;
            }
            i += 1;
        }
        panic!("QPACK observer not registered");
    }
}
