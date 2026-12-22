// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/base/net_errors_system.go (no upstream C++ file).
// System errors carried by the host's streams and the host dialer.

use super::*;

/// MapSystemError unwraps errors returned by the host before applying
/// Chromium's OS-specific errno table. EAGAIN also reports a timeout on some
/// systems, so the more precise OS error has to take precedence.
///
/// Go's `nil` case has no counterpart: a Rust caller only has an `io::Error`
/// after a failure. Go's `io.EOF` is `Ok(0)` in Rust and never reaches here.
pub fn map_system_error(err: &std::io::Error) -> NetError {
    if let Some(code) = net_error_from_io_error(err) {
        return code;
    }
    // Go maps context.Canceled and net.ErrClosed to ERR_ABORTED here.
    // std::io::ErrorKind has no kind for a cancelled operation or a locally
    // closed socket, so the host reports those as
    // net_error_to_io_error(ERR_ABORTED), which the branch above returns.
    match err.kind() {
        std::io::ErrorKind::UnexpectedEof => return ERR_CONNECTION_CLOSED,
        // Go: io.ErrClosedPipe.
        std::io::ErrorKind::BrokenPipe => return ERR_CONNECTION_RESET,
        _ => {}
    }
    if let Some(mapped) = map_errno(err) {
        return mapped;
    }
    if err.kind() == std::io::ErrorKind::TimedOut {
        return ERR_TIMED_OUT;
    }
    ERR_FAILED
}
