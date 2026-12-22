// Rust translation of naiveproxy-go e610e492 internal/net/base/net_errors_errno_test.go.

use super::*;
use std::io;

// Go: fmt.Errorf("cached: %w", ERR_CERT_DATE_INVALID).
#[derive(Debug)]
struct Cached(NetErrorCode);

impl std::fmt::Display for Cached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cached: {}", self.0)
    }
}

impl std::error::Error for Cached {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

#[test]
fn test_map_system_error() {
    // Go's nil row has no io::Error. context.Canceled and net.ErrClosed have
    // no io::ErrorKind; the host passes ERR_ABORTED through NetErrorCode.
    for (err, want) in [
        (io::Error::from_raw_os_error(0), OK),
        (net_error_to_io_error(ERR_ABORTED), ERR_ABORTED),
        (io::Error::from(io::ErrorKind::TimedOut), ERR_TIMED_OUT),
        (
            io::Error::from(io::ErrorKind::UnexpectedEof),
            ERR_CONNECTION_CLOSED,
        ),
        (
            io::Error::from(io::ErrorKind::BrokenPipe),
            ERR_CONNECTION_RESET,
        ),
        (
            io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"),
            ERR_TIMED_OUT,
        ),
        (
            io::Error::other(Cached(NetErrorCode(ERR_CERT_DATE_INVALID))),
            ERR_CERT_DATE_INVALID,
        ),
        (io::Error::other("host error"), ERR_FAILED),
    ] {
        let got = map_system_error(&err);
        assert_eq!(got, want, "map_system_error({err:?})={got}, want {want}");
    }
}

#[test]
fn test_map_socket_errno() {
    for (posix, win, want) in [
        (libc::EAGAIN, 10035, ERR_IO_PENDING),
        (libc::EAGAIN, 997, ERR_IO_PENDING),
        (libc::EACCES, 10013, ERR_ACCESS_DENIED),
        (libc::ENETDOWN, 10050, ERR_INTERNET_DISCONNECTED),
        (libc::ETIMEDOUT, 10060, ERR_TIMED_OUT),
        (libc::ECONNRESET, 10054, ERR_CONNECTION_RESET),
        (libc::ENETRESET, 10052, ERR_CONNECTION_RESET),
        (libc::EPIPE, 109, ERR_CONNECTION_RESET),
        (libc::ECONNABORTED, 10053, ERR_CONNECTION_ABORTED),
        (libc::ECONNREFUSED, 10061, ERR_CONNECTION_REFUSED),
        (libc::EISCONN, 10056, ERR_SOCKET_IS_CONNECTED),
        (libc::EHOSTUNREACH, 10065, ERR_ADDRESS_UNREACHABLE),
        (libc::ENETUNREACH, 10051, ERR_ADDRESS_UNREACHABLE),
        (libc::EAFNOSUPPORT, 10047, ERR_ADDRESS_UNREACHABLE),
        (libc::EADDRNOTAVAIL, 10049, ERR_ADDRESS_INVALID),
        (libc::EMSGSIZE, 10040, ERR_MSG_TOO_BIG),
        (libc::ENOTCONN, 10057, ERR_SOCKET_NOT_CONNECTED),
        (libc::EINVAL, 10022, ERR_INVALID_ARGUMENT),
        (libc::EADDRINUSE, 10048, ERR_ADDRESS_IN_USE),
        (libc::ENOBUFS, 10055, ERR_NO_BUFFER_SPACE),
        (libc::ENOMEM, 8, ERR_OUT_OF_MEMORY),
        (libc::EBADF, 6, ERR_INVALID_HANDLE),
        (libc::ENOSPC, 112, ERR_FILE_NO_SPACE),
        (libc::ENOENT, 2, ERR_FILE_NOT_FOUND),
        (libc::ENOPROTOOPT, 120, ERR_NOT_IMPLEMENTED),
    ] {
        let got = map_system_error_posix(posix);
        assert_eq!(got, want, "POSIX {posix}={got} want {want}");
        let got = map_system_error_win(win);
        assert_eq!(got, want, "Windows {win}={got} want {want}");
        // This file is only built on Unix, where the host reports POSIX codes.
        let op = io::Error::from_raw_os_error(posix);
        let got = map_system_error(&op);
        assert_eq!(got, want, "map_system_error({op:?})={got} want {want}");
    }
}

#[test]
fn test_map_optional_posix_errno() {
    for (errno, want) in [
        (OPTIONAL_ERRNO.would_block, ERR_IO_PENDING),
        (OPTIONAL_ERRNO.host_down, ERR_ADDRESS_UNREACHABLE),
        (OPTIONAL_ERRNO.text_busy, ERR_ACCESS_DENIED),
        (OPTIONAL_ERRNO.users, ERR_INSUFFICIENT_RESOURCES),
    ] {
        if errno == 0 {
            continue;
        }
        let got = map_system_error_posix(errno);
        assert_eq!(got, want, "POSIX {errno}={got} want {want}");
    }
}
