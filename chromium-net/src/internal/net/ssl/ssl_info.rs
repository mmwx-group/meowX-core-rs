// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/ssl/ssl_info.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// The outbound only consumes connection_status from SSLInfo.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Info {
    pub connection_status: i32,
}
