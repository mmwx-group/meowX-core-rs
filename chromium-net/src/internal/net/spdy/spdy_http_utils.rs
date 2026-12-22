// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_http_utils.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

impl Priority {
    pub fn spdy_priority(self) -> u8 {
        (MAXIMUM_PRIORITY as i32 - self as i32 + V3_HIGHEST_PRIORITY as i32) as u8
    }
}
