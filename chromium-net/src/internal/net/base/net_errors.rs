// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/net_errors.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Chromium network addresses, proxy parameters and errors.

use super::*;

/// A Chromium network error code: `OK` (0) or one of the negative `ERR_*`
/// values. I/O results use the same `i32` for byte counts (`>= 0`).
pub type NetError = i32;

pub const OK: NetError = 0;

/// Go: `NetError.Error()`. C++: `ErrorToString`.
pub fn error_to_string(err: NetError) -> String {
    let mut s = String::from("net::");
    s.push_str(&error_to_short_string(err));
    s
}

pub(super) fn error_to_short_string(err: NetError) -> String {
    if err == OK {
        return String::from("OK");
    }
    let error_string = net_error_label(err);
    let mut s = String::from("ERR_");
    s.push_str(error_string);
    s
}

/// Go: `NetError.Timeout()`.
pub fn is_timeout(err: NetError) -> bool {
    err == ERR_TIMED_OUT || err == ERR_CONNECTION_TIMED_OUT
}

/// Go: `NetError.Temporary()`.
pub fn is_temporary(err: NetError) -> bool {
    is_timeout(err)
}

pub fn is_certificate_error(e: NetError) -> bool {
    const ERR_CERT_BEGIN: NetError = ERR_CERT_COMMON_NAME_INVALID;
    e <= ERR_CERT_BEGIN && e > ERR_CERT_END || e == ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN
}

/// A `NetError` carried inside a `std::io::Error`. Go's `NetError` implements
/// `error`, so the host can return one wherever an I/O error is expected and
/// `MapSystemError` finds it again with `errors.As`. The Rust host wraps the
/// code with `net_error_to_io_error` and `map_system_error` unwraps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetErrorCode(pub NetError);

impl std::fmt::Display for NetErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&error_to_string(self.0))
    }
}

impl std::error::Error for NetErrorCode {}

pub fn net_error_to_io_error(err: NetError) -> std::io::Error {
    std::io::Error::other(NetErrorCode(err))
}

/// Returns the `NetError` stored by `net_error_to_io_error`. Like Go's
/// `errors.As`, this also looks through errors that wrap it as their source.
pub fn net_error_from_io_error(err: &std::io::Error) -> Option<NetError> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = match err.get_ref() {
        Some(inner) => Some(inner),
        None => None,
    };
    while let Some(e) = current {
        if let Some(code) = e.downcast_ref::<NetErrorCode>() {
            return Some(code.0);
        }
        if let Some(io_error) = e.downcast_ref::<std::io::Error>() {
            // io::Error::source() skips its own payload, so descend explicitly.
            return net_error_from_io_error(io_error);
        }
        current = e.source();
    }
    None
}
