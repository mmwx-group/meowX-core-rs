// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/hpack_encoder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::common::{Header, Headers, HttpHeaderBlock};

/// Callback invoked for each header before HPACK encoding.
pub type HeaderListener = Box<dyn FnMut(&[u8], &[u8])>;

/// An indexing policy decides whether a header name-value pair is inserted
/// into the HPACK dynamic table.
pub type IndexingPolicy = Box<dyn FnMut(&[u8], &[u8]) -> bool>;

pub(super) struct RepresentationIterator {
    // The iterators own the two ranges and are consumed from the front.
    pub(super) pseudo_begin: std::vec::IntoIter<Header>,
    pub(super) regular_begin: std::vec::IntoIter<Header>,
}

impl RepresentationIterator {
    pub(super) fn new(pseudo_headers: Headers, regular_headers: Headers) -> RepresentationIterator {
        RepresentationIterator {
            pseudo_begin: pseudo_headers.into_iter(),
            regular_begin: regular_headers.into_iter(),
        }
    }

    pub(super) fn has_next(&self) -> bool {
        self.pseudo_begin.len() != 0 || self.regular_begin.len() != 0
    }

    pub(super) fn next(&mut self) -> Header {
        if self.pseudo_begin.len() != 0 {
            self.pseudo_begin.next().unwrap()
        } else {
            self.regular_begin.next().unwrap()
        }
    }
}

pub(super) fn no_op_listener(_name: &[u8], _value: &[u8]) {}

pub(super) fn default_policy(name: &[u8], _value: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    if name[0] == b':' {
        return name == b":authority";
    }
    true
}

pub struct HpackEncoder {
    pub(super) header_table: HpackHeaderTable,
    pub(super) output_stream: HpackOutputStream,
    pub(super) table_size_upper_bound: u64,
    pub(super) min_table_size_setting_received: u64,
    pub(super) listener: HeaderListener,
    pub(super) should_index: IndexingPolicy,
    pub(super) enable_dynamic_table: bool,
    pub(super) enable_huffman: bool,
    pub(super) should_emit_table_size: bool,
    pub(super) crumble_cookies: bool,
}

impl HpackEncoder {
    pub fn new() -> Self {
        HpackEncoder {
            header_table: HpackHeaderTable::new(),
            output_stream: HpackOutputStream::default(),
            table_size_upper_bound: u64::MAX,
            min_table_size_setting_received: u64::MAX,
            listener: Box::new(no_op_listener),
            should_index: Box::new(default_policy),
            enable_dynamic_table: true,
            enable_huffman: true,
            should_emit_table_size: false,
            crumble_cookies: true,
        }
    }

    pub fn current_header_table_size_setting(&self) -> u64 {
        self.header_table.settings_size_bound()
    }

    pub fn set_indexing_policy(&mut self, policy: IndexingPolicy) {
        self.should_index = policy;
    }

    pub fn set_header_listener(&mut self, listener: HeaderListener) {
        self.listener = listener;
    }

    pub fn disable_compression(&mut self) {
        self.enable_dynamic_table = false;
        self.enable_huffman = false;
    }

    pub fn disable_huffman(&mut self) {
        self.enable_huffman = false;
    }

    pub fn disable_cookie_crumbling(&mut self) {
        self.crumble_cookies = false;
    }

    pub fn get_dynamic_table_size(&self) -> u64 {
        self.header_table.size()
    }

    pub fn encode_header_block(&mut self, header_set: &HttpHeaderBlock) -> Vec<u8> {
        let mut pseudo_headers = Headers::new();
        let mut regular_headers = Headers::new();
        let crumble_cookies = self.crumble_cookies;
        header_set.for_each(|name, value| {
            let header = Header {
                name: name.to_vec(),
                value: value.to_vec(),
            };
            if name == b"cookie" {
                if crumble_cookies {
                    cookie_to_crumbs(&header, &mut regular_headers);
                } else {
                    regular_headers.push(header);
                }
            } else if !name.is_empty() && name[0] == b':' {
                pseudo_headers.push(header);
            } else {
                regular_headers.push(header);
            }
        });
        let mut iter = RepresentationIterator::new(pseudo_headers, regular_headers);
        self.encode_representations_iter(&mut iter)
    }

    pub fn apply_header_table_size_setting(&mut self, size_setting: u64) {
        if size_setting == self.header_table.settings_size_bound()
            && size_setting <= self.table_size_upper_bound
        {
            return;
        }
        if size_setting < self.header_table.settings_size_bound() {
            if size_setting < self.min_table_size_setting_received {
                self.min_table_size_setting_received = size_setting;
            }
        }
        self.header_table
            .set_settings_header_table_size(size_setting);
        if size_setting > self.table_size_upper_bound {
            self.header_table.set_max_size(self.table_size_upper_bound);
        }
        self.should_emit_table_size = true;
    }

    /// The private EncodeRepresentations(RepresentationIterator*) overload.
    /// Rust has no overloading; the public one keeps the plain name.
    pub(super) fn encode_representations_iter(
        &mut self,
        iter: &mut RepresentationIterator,
    ) -> Vec<u8> {
        self.maybe_emit_table_size();
        while iter.has_next() {
            let header = iter.next();
            (self.listener)(&header.name, &header.value);
            if self.enable_dynamic_table {
                let index = self
                    .header_table
                    .get_by_name_and_value(&header.name, &header.value);
                if index != HPACK_ENTRY_NOT_FOUND {
                    self.emit_index(index);
                } else if (self.should_index)(&header.name, &header.value) {
                    self.emit_indexed_literal(&header);
                } else {
                    self.emit_non_indexed_literal(&header);
                }
            } else {
                self.emit_non_indexed_literal(&header);
            }
        }
        self.output_stream.take_string()
    }

    pub fn set_header_table_size_bound(&mut self, max_size: u64) {
        self.table_size_upper_bound = max_size;
        self.enable_dynamic_table = self.table_size_upper_bound != 0;
        let mut new_dynamic_table_size = self.header_table.settings_size_bound();
        if self.table_size_upper_bound < new_dynamic_table_size {
            new_dynamic_table_size = self.table_size_upper_bound;
        }
        if self.header_table.max_size() != new_dynamic_table_size {
            self.header_table.set_max_size(new_dynamic_table_size);
            self.should_emit_table_size = true;
        }
    }

    pub(super) fn emit_index(&mut self, index: u64) {
        self.output_stream.append_prefix(INDEXED_OPCODE);
        self.output_stream.append_uint32(index as u32);
    }

    pub(super) fn emit_indexed_literal(&mut self, representation: &Header) {
        self.output_stream
            .append_prefix(LITERAL_INCREMENTAL_INDEX_OPCODE);
        self.emit_literal(representation);
        self.header_table
            .try_add_entry(&representation.name, &representation.value);
    }

    pub(super) fn emit_non_indexed_literal(&mut self, representation: &Header) {
        self.output_stream.append_prefix(LITERAL_NO_INDEX_OPCODE);
        let name_index = self.header_table.get_by_name(&representation.name);
        if self.enable_dynamic_table && name_index != HPACK_ENTRY_NOT_FOUND {
            self.output_stream.append_uint32(name_index as u32);
        } else {
            self.output_stream.append_uint32(0);
            self.emit_string(&representation.name);
        }
        self.emit_string(&representation.value);
    }

    pub(super) fn emit_literal(&mut self, representation: &Header) {
        let name_index = self.header_table.get_by_name(&representation.name);
        if name_index != HPACK_ENTRY_NOT_FOUND {
            self.output_stream.append_uint32(name_index as u32);
        } else {
            self.output_stream.append_uint32(0);
            self.emit_string(&representation.name);
        }
        self.emit_string(&representation.value);
    }

    pub(super) fn emit_string(&mut self, str: &[u8]) {
        let mut encoded_size = str.len();
        if self.enable_huffman {
            encoded_size = huffman_size(str);
        }
        if encoded_size < str.len() {
            self.output_stream
                .append_prefix(STRING_LITERAL_HUFFMAN_ENCODED);
            self.output_stream.append_uint32(encoded_size as u32);
            huffman_encode(str, encoded_size, self.output_stream.mutable_string());
        } else {
            self.output_stream
                .append_prefix(STRING_LITERAL_IDENTITY_ENCODED);
            self.output_stream.append_uint32(str.len() as u32);
            self.output_stream.append_bytes(str);
        }
    }

    pub(super) fn maybe_emit_table_size(&mut self) {
        if !self.should_emit_table_size {
            return;
        }
        let mut target_size = self.current_header_table_size_setting();
        if target_size > self.table_size_upper_bound {
            target_size = self.table_size_upper_bound;
        }
        if self.min_table_size_setting_received < target_size {
            self.output_stream
                .append_prefix(HEADER_TABLE_SIZE_UPDATE_OPCODE);
            self.output_stream
                .append_uint32(self.min_table_size_setting_received as u32);
        }
        self.output_stream
            .append_prefix(HEADER_TABLE_SIZE_UPDATE_OPCODE);
        self.output_stream.append_uint32(target_size as u32);
        self.min_table_size_setting_received = u64::MAX;
        self.should_emit_table_size = false;
    }

    pub fn encode_header_set(
        &mut self,
        header_set: &HttpHeaderBlock,
    ) -> Box<dyn ProgressiveEncoder> {
        Box::new(Encoderator::new(header_set, self))
    }

    pub fn encode_representations(
        &mut self,
        representations: &[Header],
    ) -> Box<dyn ProgressiveEncoder> {
        Box::new(Encoderator::new_from_representations(representations, self))
    }
}

pub(super) fn cookie_to_crumbs(cookie: &Header, out: &mut Headers) {
    // Trim the " \t" cutset from both ends (find_first_not_of / find_last_not_of).
    let mut cookie_value: &[u8] = &cookie.value;
    while let [b' ' | b'\t', rest @ ..] = cookie_value {
        cookie_value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = cookie_value {
        cookie_value = rest;
    }
    let mut pos = 0;
    loop {
        let Some(end) = cookie_value[pos..].iter().position(|&b| b == b';') else {
            out.push(Header {
                name: cookie.name.clone(),
                value: cookie_value[pos..].to_vec(),
            });
            break;
        };
        let end = end + pos;
        out.push(Header {
            name: cookie.name.clone(),
            value: cookie_value[pos..end].to_vec(),
        });
        pos = end + 1;
        if pos != cookie_value.len() && cookie_value[pos] == b' ' {
            pos += 1;
        }
    }
}

pub(super) fn decompose_representation(header_field: &Header, out: &mut Headers) {
    let pieces = header_field.value.split(|&b| b == 0);
    for piece in pieces {
        out.push(Header {
            name: header_field.name.clone(),
            value: piece.to_vec(),
        });
    }
}

/// Go and C++ keep a pointer to the encoder inside the progressive encoder.
/// A Rust value cannot hold that borrow between calls, so the encoder that
/// created it is passed back to every `next`.
pub trait ProgressiveEncoder {
    /// Returns true iff more remains to encode.
    fn has_next(&self) -> bool;

    /// Encodes and returns up to max_encoded_bytes of the current header block.
    fn next(&mut self, encoder: &mut HpackEncoder, max_encoded_bytes: usize) -> Vec<u8>;
}

pub(super) struct Encoderator {
    pub(super) header_it: RepresentationIterator,
    pub(super) has_next: bool,
}

impl Encoderator {
    pub(super) fn new(header_set: &HttpHeaderBlock, encoder: &mut HpackEncoder) -> Encoderator {
        let mut pseudo_headers = Headers::new();
        let mut regular_headers = Headers::new();
        header_set.for_each(|name, value| {
            let header = Header {
                name: name.to_vec(),
                value: value.to_vec(),
            };
            if name == b"cookie" {
                if encoder.crumble_cookies {
                    cookie_to_crumbs(&header, &mut regular_headers);
                } else {
                    regular_headers.push(header);
                }
            } else if !name.is_empty() && name[0] == b':' {
                pseudo_headers.push(header);
            } else {
                regular_headers.push(header);
            }
        });
        let p = Encoderator {
            header_it: RepresentationIterator::new(pseudo_headers, regular_headers),
            has_next: true,
        };
        encoder.maybe_emit_table_size();
        p
    }

    pub(super) fn new_from_representations(
        representations: &[Header],
        encoder: &mut HpackEncoder,
    ) -> Encoderator {
        let mut pseudo_headers = Headers::new();
        let mut regular_headers = Headers::new();
        for header in representations {
            if header.name == b"cookie" {
                if encoder.crumble_cookies {
                    cookie_to_crumbs(header, &mut regular_headers);
                } else {
                    decompose_representation(header, &mut regular_headers);
                }
            } else if !header.name.is_empty() && header.name[0] == b':' {
                pseudo_headers.push(header.clone());
            } else {
                regular_headers.push(header.clone());
            }
        }
        let p = Encoderator {
            header_it: RepresentationIterator::new(pseudo_headers, regular_headers),
            has_next: true,
        };
        encoder.maybe_emit_table_size();
        p
    }
}

impl ProgressiveEncoder for Encoderator {
    fn has_next(&self) -> bool {
        self.has_next
    }

    fn next(&mut self, encoder: &mut HpackEncoder, max_encoded_bytes: usize) -> Vec<u8> {
        // Sample the table policy once per fragment, before invoking listeners.
        let enable_dynamic_table = encoder.enable_dynamic_table;
        while self.header_it.has_next() && encoder.output_stream.size() <= max_encoded_bytes {
            let header = self.header_it.next();
            (encoder.listener)(&header.name, &header.value);
            if enable_dynamic_table {
                let index = encoder
                    .header_table
                    .get_by_name_and_value(&header.name, &header.value);
                if index != HPACK_ENTRY_NOT_FOUND {
                    encoder.emit_index(index);
                } else if (encoder.should_index)(&header.name, &header.value) {
                    encoder.emit_indexed_literal(&header);
                } else {
                    encoder.emit_non_indexed_literal(&header);
                }
            } else {
                encoder.emit_non_indexed_literal(&header);
            }
        }
        self.has_next = encoder.output_stream.size() > max_encoded_bytes;
        encoder.output_stream.bounded_take_string(max_encoded_bytes)
    }
}
