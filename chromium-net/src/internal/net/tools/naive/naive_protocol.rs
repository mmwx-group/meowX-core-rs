// Copyright 2020 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/naive_protocol.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492 internal/net/tools/naive/naive_protocol.go).

pub(super) type Direction = usize;

pub(super) const CLIENT_SIDE: Direction = 0;
pub(super) const SERVER_SIDE: Direction = 1;
pub(super) const NUM_DIRECTIONS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingType {
    None,
    Variant1,
}

pub(super) const PADDING_HEADER: &str = "padding";
pub(super) const PADDING_TYPE_REQUEST_HEADER: &str = "padding-type-request";
pub(super) const PADDING_TYPE_REPLY_HEADER: &str = "padding-type-reply";

pub(super) fn parse_padding_type(str: &[u8]) -> Option<PaddingType> {
    if str == b"0" {
        Some(PaddingType::None)
    } else if str == b"1" {
        Some(PaddingType::Variant1)
    } else {
        None
    }
}

impl PaddingType {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            PaddingType::None => "0",
            PaddingType::Variant1 => "1",
        }
    }
}
