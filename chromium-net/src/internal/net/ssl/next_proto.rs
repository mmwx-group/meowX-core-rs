// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/next_proto.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// NextProtoFromString. The empty string denotes kProtoUnknown.
pub(super) fn next_proto_from_string(proto: &str) -> &'static str {
    if proto == "http/1.1" {
        return "http/1.1";
    }
    if proto == "h2" {
        return "h2";
    }
    if proto == "quic" || proto == "hq" {
        return "quic";
    }
    ""
}
