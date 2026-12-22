// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/ssl/openssl_ssl_util.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::ssl::{self as bssl, Error, Reason};
use crate::internal::net::base::*;

pub(super) fn map_open_ssl_error_ssl(reason: Reason, err: &Error) -> NetError {
    match reason {
        bssl::SSL_R_READ_TIMEOUT_EXPIRED => ERR_TIMED_OUT,
        bssl::SSL_R_UNKNOWN_CERTIFICATE_TYPE
        | bssl::SSL_R_UNKNOWN_CIPHER_TYPE
        | bssl::SSL_R_UNKNOWN_KEY_EXCHANGE_TYPE
        | bssl::SSL_R_UNKNOWN_SSL_VERSION => ERR_NOT_IMPLEMENTED,
        bssl::SSL_R_NO_CIPHER_MATCH
        | bssl::SSL_R_NO_SHARED_CIPHER
        | bssl::SSL_R_TLSV1_ALERT_INSUFFICIENT_SECURITY
        | bssl::SSL_R_TLSV1_ALERT_PROTOCOL_VERSION
        | bssl::SSL_R_UNSUPPORTED_PROTOCOL => ERR_SSL_VERSION_OR_CIPHER_MISMATCH,
        bssl::SSL_R_SSLV3_ALERT_BAD_CERTIFICATE
        | bssl::SSL_R_SSLV3_ALERT_UNSUPPORTED_CERTIFICATE
        | bssl::SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED
        | bssl::SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED
        | bssl::SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN
        | bssl::SSL_R_TLSV1_ALERT_ACCESS_DENIED
        | bssl::SSL_R_TLSV1_ALERT_CERTIFICATE_REQUIRED
        | bssl::SSL_R_TLSV1_ALERT_UNKNOWN_CA => ERR_BAD_SSL_CLIENT_AUTH_CERT,
        bssl::SSL_R_SSLV3_ALERT_DECOMPRESSION_FAILURE => ERR_SSL_DECOMPRESSION_FAILURE_ALERT,
        bssl::SSL_R_SSLV3_ALERT_BAD_RECORD_MAC => ERR_SSL_BAD_RECORD_MAC_ALERT,
        bssl::SSL_R_TLSV1_ALERT_DECRYPT_ERROR => ERR_SSL_DECRYPT_ERROR_ALERT,
        bssl::SSL_R_TLSV1_ALERT_UNRECOGNIZED_NAME => ERR_SSL_UNRECOGNIZED_NAME_ALERT,
        bssl::SSL_R_SERVER_CERT_CHANGED => ERR_SSL_SERVER_CERT_CHANGED,
        bssl::SSL_R_WRONG_VERSION_ON_EARLY_DATA => ERR_WRONG_VERSION_ON_EARLY_DATA,
        bssl::SSL_R_TLS13_DOWNGRADE => ERR_TLS13_DOWNGRADE_DETECTED,
        bssl::SSL_R_ECH_REJECTED => ERR_ECH_NOT_NEGOTIATED,
        bssl::SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE => {
            // The handshake adds the ClientHello diagnostic after the alert.
            if err.is(bssl::SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO) {
                return ERR_SSL_VERSION_OR_CIPHER_MISMATCH;
            }
            ERR_SSL_PROTOCOL_ERROR
        }
        bssl::SSL_R_KEY_USAGE_BIT_INCORRECT => ERR_SSL_KEY_USAGE_INCOMPATIBLE,
        _ => ERR_SSL_PROTOCOL_ERROR,
    }
}

/// Go hands the errors that come from the host to MapSystemError. HostStream
/// has already done that here, except for the ones BoringSSL makes itself.
fn map_transport_error(err: &Error) -> NetError {
    if err.is(Error::Eof) || err.is(Error::UnexpectedEof) {
        return ERR_CONNECTION_CLOSED;
    }
    if err.is(Error::Timeout) {
        return ERR_TIMED_OUT;
    }
    ERR_FAILED
}

/// The second result is the SSL reason in OpenSSLErrorInfo, or `None` if the
/// error is a retry, a net error, or a host transport failure.
pub(super) fn map_open_ssl_error_with_details(err: &Error) -> (NetError, Option<Reason>) {
    if err.is(Error::Closed) {
        return (ERR_ABORTED, None);
    }
    if bssl::wants_io(err) {
        return (ERR_IO_PENDING, None);
    }
    if err.is(bssl::ErrEarlyDataRejected) {
        return (ERR_EARLY_DATA_REJECTED, None);
    }
    if let Some(code) = err.as_net_error() {
        // Includes the net error saved by the certificate verifier.
        return (code, None);
    }
    let reason = if let Some(alert) = err.as_alert() {
        if err.is(Error::Timeout) {
            return (ERR_TIMED_OUT, None);
        }
        // Sending an alert does not add a peer alert to the error queue.
        if alert.remote {
            Some(Reason(bssl::SSL_AD_REASON_OFFSET as i32 + alert.alert as i32))
        } else {
            alert.err.as_reason()
        }
    } else {
        let Some(reason) = err.as_reason() else {
            return (map_transport_error(err), None);
        };
        Some(reason)
    };
    let code = reason.map_or(ERR_SSL_PROTOCOL_ERROR, |reason| map_open_ssl_error_ssl(reason, err));
    (code, reason)
}

pub(super) fn get_net_ssl_version(ssl: &bssl::Conn) -> Version {
    match ssl.version() {
        bssl::TLS10 => CONNECTION_VERSION_TLS1,
        bssl::TLS11 => CONNECTION_VERSION_TLS11,
        bssl::TLS12 => CONNECTION_VERSION_TLS12,
        bssl::TLS13 => CONNECTION_VERSION_TLS13,
        _ => panic!("GetNetSSLVersion: unknown TLS version"),
    }
}
