// Copyright 2025 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of crypto/evp.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::boringssl::crypto::{bytestring as bs, evp};

pub(super) fn public_key_from_bytes(input: &[u8]) -> Option<evp::PKey> {
    let mut cbs = bs::CBS::new(input);
    let key = evp::parse_public_key(&mut cbs);
    if cbs.len() != 0 {
        return None;
    }
    key
}
