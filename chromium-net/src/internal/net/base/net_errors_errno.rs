// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/base/net_errors_errno.go (no upstream C++ file).
// Select the native errno table for errors from the host transport.

use super::*;

// Go on Windows also sees synthetic POSIX codes (>= 1<<29) from its portable
// syscall package and sends those to the POSIX table. std::io::Error only
// carries the code the OS returned, so each platform uses its own table.
pub(super) fn map_errno(err: &std::io::Error) -> Option<NetError> {
    let errno = err.raw_os_error()?;
    #[cfg(windows)]
    {
        Some(map_system_error_win(errno))
    }
    #[cfg(not(windows))]
    {
        Some(map_system_error_posix(errno))
    }
}

// Not every platform defines these POSIX names. Missing entries are zero,
// handled before any of these optional cases.
#[cfg(unix)]
pub(super) struct OptionalPosixErrors {
    pub(super) would_block: i32,
    pub(super) host_down: i32,
    pub(super) text_busy: i32,
    pub(super) users: i32,
}
