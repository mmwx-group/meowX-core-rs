// Rust translation of naiveproxy-go internal/net/ssl/openssl_ssl_util_test.go (e610e492).
//
// TestObsoleteSSLStatusForCipherSuite is not here: the function is private to
// ssl_cipher_suite_names.rs. Its result is covered through
// is_tls_cipher_suite_allowed_by_http2 in ssl_client_session_cache_test.rs.

use super::*;
use crate::internal::boringssl::ssl::{self as bssl, AlertError, Error, Reason};
use crate::internal::net::base::*;

fn alert(alert: u8, remote: bool, err: impl Into<Error>) -> Error {
    Error::Alert(AlertError { alert, remote, err: Box::new(err.into()) })
}

/// Go: `fmt.Errorf("wrapped: %w", err)`.
fn wrapped(err: impl Into<Error>) -> Error {
    let err = err.into();
    let msg = format!("wrapped: {err}");
    Error::Wrapped { errs: vec![err], msg }
}

fn check(err: impl Into<Error>, want: NetError) {
    let err = err.into();
    assert_eq!(map_native_handshake_error(&err), want, "map_native_handshake_error({err:?})");
    if err.as_alert().is_some() || err.as_reason().is_some() {
        assert_eq!(map_payload_error(&err), want, "map_payload_error({err:?})");
    }
}

// The host errors in Go's list (net.ErrClosedPipe, syscall.Errno, net.OpError)
// have been mapped by HostStream before they get here. See net/base.
#[test]
fn test_map_handshake_error() {
    check(bssl::ErrWantRead, ERR_IO_PENDING);
    check(bssl::ErrWantWrite, ERR_IO_PENDING);
    check(bssl::ErrWantCertificateVerify, ERR_IO_PENDING);
    check(bssl::ErrEarlyDataRejected, ERR_EARLY_DATA_REJECTED);
    check(bssl::ErrWantX509Lookup, ERR_SSL_CLIENT_AUTH_CERT_NEEDED);
    check(Error::Closed, ERR_ABORTED);
    check(Error::Timeout, ERR_TIMED_OUT);
    check(Error::Net(ERR_CLIENT_AUTH_CERT_NEEDED), ERR_SSL_CLIENT_AUTH_CERT_NEEDED);
    check(Error::Net(ERR_CONNECTION_RESET), ERR_CONNECTION_RESET);
    check(bssl::SSL_R_KEY_USAGE_BIT_INCORRECT, ERR_SSL_KEY_USAGE_INCOMPATIBLE);
    check(wrapped(bssl::SSL_R_KEY_USAGE_BIT_INCORRECT), ERR_SSL_KEY_USAGE_INCOMPATIBLE);
    check(bssl::SSL_R_CANNOT_PARSE_LEAF_CERT, ERR_SSL_PROTOCOL_ERROR);
    check(bssl::SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO, ERR_SSL_PROTOCOL_ERROR);
    check(Error::new("host error"), ERR_FAILED);
    check(Error::Eof, ERR_CONNECTION_CLOSED);
    check(Error::UnexpectedEof, ERR_CONNECTION_CLOSED);
    for (code, cause, want) in [
        (46, Error::Net(ERR_CERT_DATE_INVALID), ERR_CERT_DATE_INVALID),
        (46, Error::Net(ERR_SSL_SERVER_CERT_BAD_FORMAT), ERR_SSL_SERVER_CERT_BAD_FORMAT),
        (46, Error::Timeout, ERR_TIMED_OUT),
        (46, Error::Closed, ERR_ABORTED),
        (47, bssl::SSL_R_KEY_USAGE_BIT_INCORRECT.into(), ERR_SSL_KEY_USAGE_INCOMPATIBLE),
        (47, bssl::SSL_R_CANNOT_PARSE_LEAF_CERT.into(), ERR_SSL_PROTOCOL_ERROR),
        (47, bssl::SSL_R_TLS13_DOWNGRADE.into(), ERR_TLS13_DOWNGRADE_DETECTED),
        (47, bssl::SSL_R_SERVER_CERT_CHANGED.into(), ERR_SSL_SERVER_CERT_CHANGED),
        (70, bssl::SSL_R_WRONG_VERSION_ON_EARLY_DATA.into(), ERR_WRONG_VERSION_ON_EARLY_DATA),
        (70, bssl::SSL_R_UNSUPPORTED_PROTOCOL.into(), ERR_SSL_VERSION_OR_CIPHER_MISMATCH),
        (70, Error::new("wrong SSL version"), ERR_SSL_PROTOCOL_ERROR),
        (20, Error::new("bad record MAC"), ERR_SSL_PROTOCOL_ERROR),
        (51, Error::new("bad signature"), ERR_SSL_PROTOCOL_ERROR),
    ] {
        check(alert(code, false, wrapped(cause)), want);
    }
    // handshake_failure changes meaning depending on when it was received.
    let on_client_hello = bssl::SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO;
    let joined = vec![bssl::SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE.into(), on_client_hello.into()];
    check(Error::Wrapped { errs: joined, msg: String::new() }, ERR_SSL_VERSION_OR_CIPHER_MISMATCH);
    check(alert(40, true, on_client_hello), ERR_SSL_VERSION_OR_CIPHER_MISMATCH);
    check(alert(40, false, on_client_hello), ERR_SSL_PROTOCOL_ERROR);
    check(alert(47, true, on_client_hello), ERR_SSL_PROTOCOL_ERROR);
    for (alerts, want) in [
        (&[70, 71][..], ERR_SSL_VERSION_OR_CIPHER_MISMATCH),
        (&[42, 43, 44, 45, 46, 48, 116], ERR_BAD_SSL_CLIENT_AUTH_CERT),
        (&[30], ERR_SSL_DECOMPRESSION_FAILURE_ALERT),
        (&[20], ERR_SSL_BAD_RECORD_MAC_ALERT),
        (&[51], ERR_SSL_DECRYPT_ERROR_ALERT),
        (&[112], ERR_SSL_UNRECOGNIZED_NAME_ALERT),
        (&[10, 40, 47, 49, 50, 80, 120], ERR_SSL_PROTOCOL_ERROR),
    ] {
        for &code in alerts {
            check(alert(code, true, Error::new("")), want);
            check(Reason(bssl::SSL_AD_REASON_OFFSET as i32 + code as i32), want);
        }
    }
}

#[test]
fn test_local_ssl_reason_mappings() {
    for (reason, want) in [
        (bssl::SSL_R_NO_CIPHER_MATCH, ERR_SSL_VERSION_OR_CIPHER_MISMATCH),
        (bssl::SSL_R_NO_SHARED_CIPHER, ERR_SSL_VERSION_OR_CIPHER_MISMATCH),
        (bssl::SSL_R_READ_TIMEOUT_EXPIRED, ERR_TIMED_OUT),
        (bssl::SSL_R_UNKNOWN_CERTIFICATE_TYPE, ERR_NOT_IMPLEMENTED),
        (bssl::SSL_R_UNKNOWN_CIPHER_TYPE, ERR_NOT_IMPLEMENTED),
        (bssl::SSL_R_UNKNOWN_KEY_EXCHANGE_TYPE, ERR_NOT_IMPLEMENTED),
        (bssl::SSL_R_UNKNOWN_SSL_VERSION, ERR_NOT_IMPLEMENTED),
        (bssl::SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS, ERR_SSL_CLIENT_AUTH_NO_COMMON_ALGORITHMS),
        (bssl::SSL_R_ECH_REJECTED, ERR_ECH_NOT_NEGOTIATED),
        (bssl::SSL_R_UNUSABLE_ECH_CONFIG_LIST, ERR_SSL_PROTOCOL_ERROR),
    ] {
        check(reason, want);
        check(alert(bssl::SSL_AD_HANDSHAKE_FAILURE, false, reason), want);
    }
}

#[test]
fn test_no_common_signature_algorithms_mapped_by_socket() {
    let reason = bssl::SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS;
    let err = Error::from(reason);
    assert_eq!(map_open_ssl_error_with_details(&err).0, ERR_SSL_PROTOCOL_ERROR);
    assert_eq!(map_last_open_ssl_error(&err), ERR_SSL_CLIENT_AUTH_NO_COMMON_ALGORITHMS);
    // A remote handshake failure must retain its own alert reason.
    let remote = alert(bssl::SSL_AD_HANDSHAKE_FAILURE, true, reason);
    assert_eq!(map_last_open_ssl_error(&remote), ERR_SSL_PROTOCOL_ERROR);
}

#[test]
fn test_access_denied_mapped_by_socket() {
    let err = alert(bssl::SSL_AD_ACCESS_DENIED, true, Error::new(""));
    assert_eq!(map_open_ssl_error_with_details(&err).0, ERR_BAD_SSL_CLIENT_AUTH_CERT);
    assert_eq!(map_last_open_ssl_error(&err), ERR_SSL_PROTOCOL_ERROR);
}
