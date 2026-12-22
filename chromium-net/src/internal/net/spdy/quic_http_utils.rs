// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_http_utils.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

impl Priority {
    pub fn quic_priority(self) -> u8 {
        (Priority::Highest as i32 - self as i32) as u8
    }
}
