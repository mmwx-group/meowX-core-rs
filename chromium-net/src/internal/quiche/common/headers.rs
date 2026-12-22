// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of the field-line adapters for quiche/common/http/http_header_block.h
// in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// HttpHeaderBlock::value_type and HpackEncoder::Representation are both
/// pairs of string views. HpackEncoder::Representations keeps their order.
/// Names and values are raw bytes: field values from the network need not be UTF-8.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Header {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl Header {
    pub fn new(name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Header {
        Header { name: name.as_ref().to_vec(), value: value.as_ref().to_vec() }
    }
}

pub type Headers = Vec<Header>;
