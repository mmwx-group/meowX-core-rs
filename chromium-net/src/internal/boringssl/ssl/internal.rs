// Copyright The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of include/openssl/{ssl,ssl3,tls1}.h and ssl/internal.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::fmt;

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClientHelloType {
    ClientHelloUnencrypted,
    ClientHelloInner,
    ClientHelloOuter,
}

pub(super) const ECH_CLIENT_OUTER: u8 = 0;
pub(super) const ECH_CLIENT_INNER: u8 = 1;
pub(super) const ECH_CONFIRMATION_SIGNAL_LEN: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum EchStatus {
    #[default]
    EchNone,
    EchAccepted,
    EchRejected,
}

pub const TLS10: u16 = 0x0301;
pub const TLS11: u16 = 0x0302;
pub const TLS12: u16 = 0x0303;
pub const TLS13: u16 = 0x0304;

pub(super) const MAX_SESSION_ID_LENGTH: usize = 32;

pub(super) const RECORD_HEADER_LENGTH: usize = 5;
pub(super) const MAX_PLAIN_LENGTH: usize = 16384;
pub(super) const MAX_ENCRYPTED_LENGTH: usize = MAX_PLAIN_LENGTH + 256 + 64;
pub const MAX_CERT_LIST: usize = 100 * 1024;

pub(super) const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
pub(super) const RECORD_ALERT: u8 = 21;
pub(super) const RECORD_HANDSHAKE: u8 = 22;
pub(super) const RECORD_APPLICATION_DATA: u8 = 23;

pub(super) const ALERT_WARNING: u8 = 1;
pub(super) const ALERT_FATAL: u8 = 2;

pub(super) const MT_HELLO_REQUEST: u8 = 0;
pub(super) const MT_CLIENT_HELLO: u8 = 1;
pub(super) const MT_SERVER_HELLO: u8 = 2;
pub(super) const MT_NEW_SESSION_TICKET: u8 = 4;
pub(super) const MT_END_OF_EARLY_DATA: u8 = 5;
pub(super) const MT_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(super) const MT_CERTIFICATE: u8 = 11;
pub(super) const MT_SERVER_KEY_EXCHANGE: u8 = 12;
pub(super) const MT_CERTIFICATE_REQUEST: u8 = 13;
pub(super) const MT_SERVER_HELLO_DONE: u8 = 14;
pub(super) const MT_CERTIFICATE_VERIFY: u8 = 15;
pub(super) const MT_CLIENT_KEY_EXCHANGE: u8 = 16;
pub(super) const MT_FINISHED: u8 = 20;
pub(super) const MT_CERTIFICATE_STATUS: u8 = 22;
pub(super) const MT_KEY_UPDATE: u8 = 24;
pub(super) const MT_COMPRESSED_CERTIFICATE: u8 = 25;
pub(super) const MT_MESSAGE_HASH: u8 = 254;

pub(super) const EXT_SERVER_NAME: u16 = 0;
pub(super) const EXT_STATUS_REQUEST: u16 = 5;
pub(super) const EXT_SUPPORTED_GROUPS: u16 = 10;
pub(super) const EXT_EC_POINT_FORMATS: u16 = 11;
pub(super) const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub(super) const EXT_SRTP: u16 = 14;
pub(super) const EXT_ALPN: u16 = 16;
pub(super) const EXT_SCT: u16 = 18;
pub(super) const EXT_CLIENT_CERT_TYPE: u16 = 19;
pub(super) const EXT_SERVER_CERT_TYPE: u16 = 20;
pub(super) const EXT_PADDING: u16 = 21;
pub(super) const EXT_EXTENDED_MASTER_SECRET: u16 = 23;
pub(super) const EXT_CERT_COMPRESSION: u16 = 27;
pub(super) const EXT_DELEGATED_CREDENTIAL: u16 = 34;
pub(super) const EXT_SESSION_TICKET: u16 = 35;
pub(super) const EXT_PRE_SHARED_KEY: u16 = 41;
pub(super) const EXT_EARLY_DATA: u16 = 42;
pub(super) const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub(super) const EXT_COOKIE: u16 = 44;
pub(super) const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
pub(super) const EXT_CERTIFICATE_AUTHORITIES: u16 = 47;
pub(super) const EXT_KEY_SHARE: u16 = 51;
pub(super) const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 57;
pub(super) const EXT_TLS_FLAGS: u16 = 62;
pub(super) const EXT_SERVER_PADDING: u16 = 4832;
pub(super) const EXT_NEXT_PROTO_NEG: u16 = 13172;
pub(super) const EXT_ALPS_OLD: u16 = 17513;
pub(super) const EXT_ALPS: u16 = 17613;
pub(super) const EXT_CHANNEL_ID: u16 = 30032;
pub(super) const EXT_PAKE: u16 = 0x8a3b;
pub(super) const EXT_TRUST_ANCHORS: u16 = 0xca34;
pub(super) const EXT_ECH: u16 = 0xfe0d;
pub(super) const EXT_ECH_OUTER_EXTENSIONS: u16 = 0xfd00;
pub(super) const EXT_RENEGOTIATE: u16 = 0xff01;
pub(super) const EXT_QUIC_TRANSPORT_PARAMETERS_LEGACY: u16 = 0xffa5;

pub const CERT_COMPRESSION_BROTLI: u16 = 2;

/// ssl_early_data_reason_t values used by a client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum EarlyDataReason {
    #[default]
    EarlyDataUnknown = 0,
    EarlyDataDisabled = 1,
    EarlyDataAccepted = 2,
    EarlyDataProtocolVersion = 3,
    EarlyDataPeerDeclined = 4,
    EarlyDataNoSessionOffered = 5,
    EarlyDataSessionNotResumed = 6,
    EarlyDataUnsupportedForSession = 7,
    EarlyDataHelloRetryRequest = 8,
    EarlyDataALPNMismatch = 9,
    EarlyDataALPSMismatch = 14,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum EncryptionLevel {
    #[default]
    EncryptionInitial = 0,
    EncryptionEarlyData = 1,
    EncryptionHandshake = 2,
    EncryptionApplication = 3,
}

/// QUICMethod carries the SSL_QUIC_METHOD callbacks. Callees copy any borrowed
/// buffers that need to live beyond the callback, and must not re-enter the
/// connection that is calling them.
pub trait QUICMethod {
    fn set_read_secret(&self, level: EncryptionLevel, suite: u16, secret: &[u8]) -> Result<(), Error>;
    fn set_write_secret(&self, level: EncryptionLevel, suite: u16, secret: &[u8]) -> Result<(), Error>;
    fn add_handshake_data(&self, level: EncryptionLevel, data: &[u8]) -> Result<(), Error>;
    fn flush_flight(&self) -> Result<(), Error>;
    fn send_alert(&self, level: EncryptionLevel, alert: u8) -> Result<(), Error>;
}

/// AlertError records a terminating alert and the underlying diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertError {
    pub alert: u8,
    pub remote: bool,
    pub err: Box<Error>,
}

impl fmt::Display for AlertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.remote {
            return write!(f, "TLS: remote alert {}", self.alert);
        }
        write!(f, "TLS: {} (alert {})", self.err, self.alert)
    }
}

/// Reason is an SSL_R code from BoringSSL's error queue. Some local errors
/// (including TLS 1.2 key-usage failures) do not emit a wire alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Reason(pub i32);

pub(super) fn fail(alert: u8, reason: impl Into<Error>) -> Error {
    Error::Alert(AlertError { alert, remote: false, err: Box::new(reason.into()) })
}

pub(super) fn internal_error(reason: &str) -> Error {
    fail(SSL_AD_INTERNAL_ERROR, Error::new(reason))
}

pub(super) fn decode_error(reason: &str) -> Error {
    fail(SSL_AD_DECODE_ERROR, Error::new(reason))
}

pub(super) fn illegal_parameter(reason: &str) -> Error {
    fail(SSL_AD_ILLEGAL_PARAMETER, Error::new(reason))
}
