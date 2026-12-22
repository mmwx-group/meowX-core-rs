// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/structured_headers.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::quiche::common;

pub use crate::internal::quiche::common::{Item, List, Parameter, ParameterizedMember, Parameters};

pub fn new_item_member(id: impl Into<Item>, ps: Parameters) -> ParameterizedMember {
    common::new_item_member(id, ps)
}

pub fn serialize_item(value: &Item) -> Option<Vec<u8>> {
    common::serialize_item(value)
}

pub fn serialize_list(value: &[ParameterizedMember]) -> Option<Vec<u8>> {
    common::serialize_list(value)
}
