// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_connection_info.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// Preserve the numeric values of the connection types assigned while
/// parsing a CONNECT response. Other protocol versions don't use this parser.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ConnectionInfo {
    #[default]
    ConnectionUnknown = 0,
    ConnectionHTTP11 = 1,
    ConnectionHTTP09 = 8,
    ConnectionHTTP10 = 9,
}
