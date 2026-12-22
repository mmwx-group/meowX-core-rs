// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/decode_status.h in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeStatus {
    DecodeDone,
    DecodeInProgress,
    DecodeError,
}
