// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/http/http_header_block.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

//! Ordered HTTP header blocks and structured fields.

use std::cell::OnceCell;
use std::collections::HashMap;

use super::*;

pub(super) const INITIAL_MAP_BUCKETS: usize = 11;
pub(super) const COOKIE_KEY: &[u8] = b"cookie";
pub(super) const NULL_SEPARATOR: &[u8] = b"\x00";

pub(super) fn separator_for_key(key: &[u8]) -> &'static [u8] {
    if key == COOKIE_KEY {
        return b"; ";
    }
    NULL_SEPARATOR
}

/// HttpHeaderBlock::HeaderValue. `consolidated` is the lazily joined value;
/// an unset cell is the Go/C++ "not yet consolidated" state.
#[derive(Debug)]
pub struct HeaderValue {
    pub(super) fragments: Vec<Vec<u8>>,
    pub(super) consolidated: OnceCell<Vec<u8>>,
    pub(super) key: Vec<u8>,
    pub(super) size: usize,
    pub(super) separator_size: usize,
}

impl HeaderValue {
    pub(super) fn new(key: Vec<u8>, initial_value: &[u8]) -> HeaderValue {
        let separator_size = separator_for_key(&key).len();
        HeaderValue {
            key,
            fragments: vec![initial_value.to_vec()],
            consolidated: OnceCell::new(),
            size: initial_value.len(),
            separator_size,
        }
    }

    pub(super) fn consolidated_value(&self) -> &[u8] {
        if self.fragments.is_empty() {
            return b"";
        }
        self.consolidated.get_or_init(|| {
            if self.fragments.len() == 1 {
                self.fragments[0].clone()
            } else {
                write_fragments(&self.fragments, separator_for_key(&self.key))
            }
        })
    }

    pub(super) fn append(&mut self, fragment: &[u8]) {
        self.size += fragment.len() + self.separator_size;
        self.fragments.push(fragment.to_vec());
        self.consolidated = OnceCell::new();
    }

    pub fn value(&self) -> &[u8] {
        self.consolidated_value()
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub(super) fn as_pair(&self) -> Header {
        Header { name: self.key.clone(), value: self.consolidated_value().to_vec() }
    }
}

/// HeaderBlockIterator dereferences one ordered entry at a time. Repeated
/// values are joined on first access, as in HttpHeaderBlock::iterator.
#[derive(Clone, Copy)]
pub struct HeaderBlockIterator<'a> {
    block: &'a HttpHeaderBlock,
    it: usize,
}

impl<'a> HeaderBlockIterator<'a> {
    pub fn header(&self) -> Header {
        self.block.entries[self.it].as_pair()
    }
    pub fn next(&mut self) {
        self.it += 1;
    }
}

impl PartialEq for HeaderBlockIterator<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.block, other.block) && self.it == other.it
    }
}

/// HttpHeaderBlock stores the ordered entries and case-insensitive index of
/// QUICHE's linked hash map. Reading consolidated values can populate the
/// cache. The session owns the block until it publishes the field lines.
#[derive(Debug, Default)]
pub struct HttpHeaderBlock {
    pub(super) entries: Vec<HeaderValue>,
    pub(super) index: HashMap<Vec<u8>, usize>,
    pub(super) key_size: usize,
    pub(super) value_size: usize,
}

/// Clone iterates consolidated pairs. Like QUICHE, it calls AppendHeader
/// directly, so only the key storage contributes to the new byte counter.
impl Clone for HttpHeaderBlock {
    fn clone(&self) -> HttpHeaderBlock {
        let mut clone = HttpHeaderBlock::default();
        let mut it = self.begin();
        while it != self.end() {
            let p = it.header();
            clone.append_header(&p.name, &p.value);
            it.next();
        }
        clone
    }
}

impl HttpHeaderBlock {
    pub fn new() -> HttpHeaderBlock {
        HttpHeaderBlock::default()
    }

    pub fn begin(&self) -> HeaderBlockIterator<'_> {
        HeaderBlockIterator { block: self, it: 0 }
    }
    pub fn end(&self) -> HeaderBlockIterator<'_> {
        HeaderBlockIterator { block: self, it: self.entries.len() }
    }

    /// The consolidated name/value pairs in insertion order (begin()..end()).
    pub fn iter(&self) -> impl Iterator<Item = Header> + '_ {
        self.entries.iter().map(|e| e.as_pair())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn total_bytes_used(&self) -> usize {
        self.key_size + self.value_size
    }

    /// find returns None for end(). Finding an entry does not join its fragments.
    pub fn find(&self, key: &[u8]) -> Option<&HeaderValue> {
        let hash = StringPieceCaseHash;
        let i = *self.index.get(&hash.key(key))?;
        Some(&self.entries[i])
    }

    pub(super) fn find_mut(&mut self, key: &[u8]) -> Option<&mut HeaderValue> {
        let hash = StringPieceCaseHash;
        let i = *self.index.get(&hash.key(key))?;
        Some(&mut self.entries[i])
    }

    pub fn contains(&self, key: &[u8]) -> bool {
        self.find(key).is_some()
    }

    pub fn clear(&mut self) {
        self.key_size = 0;
        self.value_size = 0;
        self.entries = Vec::new();
        self.index = HashMap::new();
    }

    /// insert returns true for a new key, false for a replacement.
    pub fn insert(&mut self, key: &[u8], value: &[u8]) -> bool {
        self.value_size += value.len();
        let Some(iter) = self.find_mut(key) else {
            self.append_header(key, value);
            return true;
        };
        let size = iter.size;
        *iter = HeaderValue::new(std::mem::take(&mut iter.key), value);
        self.value_size -= size;
        false
    }

    pub fn for_each(&self, mut f: impl FnMut(&[u8], &[u8])) {
        for header_value in &self.entries {
            for value in &header_value.fragments {
                f(&header_value.key, value);
            }
        }
    }

    pub fn append_value_or_add_header(&mut self, key: &[u8], value: &[u8]) {
        self.value_size += value.len();
        let Some(iter) = self.find_mut(key) else {
            self.append_header(key, value);
            return;
        };
        iter.append(value);
        self.value_size += separator_for_key(key).len();
    }

    pub(super) fn append_header(&mut self, key: &[u8], value: &[u8]) {
        let backed_key = self.write_key(key);
        if self.index.is_empty() {
            self.index.reserve(INITIAL_MAP_BUCKETS);
        }
        let hash = StringPieceCaseHash;
        self.index.insert(hash.key(&backed_key), self.entries.len());
        self.entries.push(HeaderValue::new(backed_key, value));
    }

    pub(super) fn write_key(&mut self, key: &[u8]) -> Vec<u8> {
        self.key_size += key.len();
        key.to_vec()
    }

    /// Every field line in order, without joining repeated values
    /// (the test helper `Lines` of the Go baseline).
    pub fn lines(&self) -> Headers {
        let mut out = Headers::with_capacity(self.entries.len());
        self.for_each(|key, value| out.push(Header { name: key.to_vec(), value: value.to_vec() }));
        out
    }
}
