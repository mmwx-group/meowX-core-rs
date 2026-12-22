// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/net_errors_posix.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

// The cases with more than one errno use guards: several of these names are
// the same number on some systems (EAGAIN and EWOULDBLOCK on Linux), which a
// plain pattern would report as unreachable.
pub(super) fn map_system_error_posix(os_error: i32) -> NetError {
    match os_error {
        // An unavailable errno is represented by zero.
        0 => OK,
        e if e == libc::EAGAIN || e == OPTIONAL_ERRNO.would_block => ERR_IO_PENDING,
        libc::EACCES => ERR_ACCESS_DENIED,
        libc::ENETDOWN => ERR_INTERNET_DISCONNECTED,
        libc::ETIMEDOUT => ERR_TIMED_OUT,
        e if e == libc::ECONNRESET || e == libc::ENETRESET || e == libc::EPIPE => {
            ERR_CONNECTION_RESET
        }
        libc::ECONNABORTED => ERR_CONNECTION_ABORTED,
        libc::ECONNREFUSED => ERR_CONNECTION_REFUSED,
        e if e == libc::EHOSTUNREACH
            || e == OPTIONAL_ERRNO.host_down
            || e == libc::ENETUNREACH
            || e == libc::EAFNOSUPPORT =>
        {
            ERR_ADDRESS_UNREACHABLE
        }
        libc::EADDRNOTAVAIL => ERR_ADDRESS_INVALID,
        libc::EMSGSIZE => ERR_MSG_TOO_BIG,
        libc::ENOTCONN => ERR_SOCKET_NOT_CONNECTED,
        libc::EISCONN => ERR_SOCKET_IS_CONNECTED,
        libc::EINVAL => ERR_INVALID_ARGUMENT,
        libc::EADDRINUSE => ERR_ADDRESS_IN_USE,
        libc::E2BIG => ERR_INVALID_ARGUMENT,
        libc::EBADF => ERR_INVALID_HANDLE,
        libc::EBUSY => ERR_INSUFFICIENT_RESOURCES,
        libc::ECANCELED => ERR_ABORTED,
        libc::EDEADLK => ERR_INSUFFICIENT_RESOURCES,
        libc::EDQUOT => ERR_FILE_NO_SPACE,
        libc::EEXIST => ERR_FILE_EXISTS,
        libc::EFAULT => ERR_INVALID_ARGUMENT,
        libc::EFBIG => ERR_FILE_TOO_BIG,
        libc::EISDIR => ERR_ACCESS_DENIED,
        libc::ENAMETOOLONG => ERR_FILE_PATH_TOO_LONG,
        libc::ENFILE => ERR_INSUFFICIENT_RESOURCES,
        libc::ENOBUFS => ERR_NO_BUFFER_SPACE,
        libc::ENODEV => ERR_INVALID_ARGUMENT,
        libc::ENOENT => ERR_FILE_NOT_FOUND,
        libc::ENOLCK => ERR_INSUFFICIENT_RESOURCES,
        libc::ENOMEM => ERR_OUT_OF_MEMORY,
        libc::ENOSPC => ERR_FILE_NO_SPACE,
        libc::ENOSYS => ERR_NOT_IMPLEMENTED,
        libc::ENOTDIR => ERR_FILE_NOT_FOUND,
        libc::ENOTSUP => ERR_NOT_IMPLEMENTED,
        libc::EPERM => ERR_ACCESS_DENIED,
        libc::EROFS => ERR_ACCESS_DENIED,
        e if e == OPTIONAL_ERRNO.text_busy => ERR_ACCESS_DENIED,
        e if e == OPTIONAL_ERRNO.users => ERR_INSUFFICIENT_RESOURCES,
        libc::EMFILE => ERR_INSUFFICIENT_RESOURCES,
        libc::ENOPROTOOPT => ERR_NOT_IMPLEMENTED,
        _ => ERR_FAILED,
    }
}
