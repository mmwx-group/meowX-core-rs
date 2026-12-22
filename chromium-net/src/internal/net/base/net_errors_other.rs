// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/base/net_errors_other.go (no upstream C++ file).

use super::*;

// Chromium has no native error table for this platform.
pub(super) fn map_errno(_err: &std::io::Error) -> Option<NetError> {
    None
}
