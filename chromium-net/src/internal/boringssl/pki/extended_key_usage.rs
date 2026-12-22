// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/extended_key_usage.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{self, Input};

pub fn parse_eku_extension(value: &Input, oids: &mut Vec<Input>) -> bool {
    let mut p = der::Parser::new(value);
    let mut seq = der::Parser::default();
    if !p.read_sequence(&mut seq) || !seq.has_more() {
        return false;
    }
    while seq.has_more() {
        let mut oid = Input::default();
        if !seq.read_tag(bs::Tag::OBJECT, &mut oid) {
            return false;
        }
        oids.push(oid);
    }
    !p.has_more()
}
