// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/base/net_errors_native.go (no upstream C++ file).
// Optional errno names used by map_system_error_posix.

// The POSIX table is only compiled on Unix (it takes its constants from the
// libc crate), so this file is empty on Windows.
#[cfg(unix)]
use super::*;

#[cfg(unix)]
pub(super) const OPTIONAL_ERRNO: OptionalPosixErrors = OptionalPosixErrors {
    would_block: libc::EWOULDBLOCK,
    host_down: libc::EHOSTDOWN,
    text_busy: libc::ETXTBSY,
    users: libc::EUSERS,
};
