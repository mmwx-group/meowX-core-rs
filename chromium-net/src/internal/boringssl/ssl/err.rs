// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of include/openssl/err.h and crypto/err/err.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::fmt;

use super::*;
use crate::internal::boringssl::crypto::{aead, hpke};

pub(super) fn err_pack(lib: u32, reason: u32) -> u32 {
    (lib & 0xff) << 24 | reason & 0xfff
}

pub(super) fn err_get_lib(packed: u32) -> u32 {
    packed >> 24 & 0xff
}

pub(super) fn err_get_reason(packed: u32) -> Reason {
    Reason((packed & 0xfff) as i32)
}

/// err_string_cmp ignores the low 15 bits, which hold the string offset.
pub(super) fn err_string_cmp(a: u32, b: u32) -> i32 {
    let a_key = a >> 15;
    let b_key = b >> 15;
    if a_key < b_key {
        return -1;
    }
    if a_key > b_key {
        return 1;
    }
    0
}

pub(super) fn err_string_lookup(lib: u32, key: u32, values: &[u32], data: &'static str) -> &'static str {
    if lib >= 1 << 6 || key >= 1 << 11 {
        return "";
    }
    let search_key = lib << 26 | key << 15;
    let (mut low, mut high) = (0, values.len());
    while low < high {
        let mid = low + (high - low) / 2;
        match err_string_cmp(search_key, values[mid]) {
            -1 => high = mid,
            1 => low = mid + 1,
            _ => {
                let s = &data[(values[mid] & 0x7fff) as usize..];
                return &s[..s.find('\0').unwrap_or(s.len())];
            }
        }
    }
    ""
}

/// ERR_reason_symbol_name calls err_reason_error_string with symbol set.
/// This client only links the library-specific reasons for SSL.
pub(super) fn err_reason_symbol_name(packed: u32) -> &'static str {
    let lib = err_get_lib(packed);
    let reason = err_get_reason(packed);
    if lib == ERR_LIB_SYS {
        return "";
    }
    if (reason.0 as usize) < LIBRARY_REASON_SYMBOLS.len() {
        return LIBRARY_REASON_SYMBOLS[reason.0 as usize];
    }
    if reason.0 < 100 {
        return match reason {
            ERR_R_MALLOC_FAILURE => "MALLOC_FAILURE",
            ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED => "SHOULD_NOT_HAVE_BEEN_CALLED",
            ERR_R_PASSED_NULL_PARAMETER => "PASSED_NULL_PARAMETER",
            ERR_R_INTERNAL_ERROR => "INTERNAL_ERROR",
            ERR_R_OVERFLOW => "OVERFLOW",
            _ => "",
        };
    }
    err_string_lookup(lib, reason.0 as u32, &SSL_REASON_VALUES, SSL_REASON_STRING_DATA)
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Check before ERR_PACK so invalid values cannot alias a real reason.
        if self.0 < 0 || self.0 >= 1 << 12 {
            return Ok(());
        }
        f.write_str(err_reason_symbol_name(err_pack(ERR_LIB_SSL, self.0 as u32)))
    }
}

/// The errors this package returns. naiveproxy-go uses Go's open `error` interface with
/// `==`, `errors.Is` and `errors.As`; here the set is closed:
///
/// - Go `err == X` is `err == X` ([`PartialEq`] against [`Reason`] / [`SslError`] / [`Error`]).
/// - Go `errors.Is(err, X)` is [`Error::is`], which also looks through `Alert`, `Wrapped`.
/// - Go `errors.As(err, &x)` is [`Error::as_alert`] / [`Error::as_reason`] / [`Error::as_net_error`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// An SSL_R / ERR_R code from BoringSSL's error queue.
    Reason(Reason),
    /// An SSL_get_error result that suspends the connection.
    Ssl(SslError),
    /// A terminating alert.
    Alert(AlertError),
    /// Go's `fmt.Errorf("...%w...")` and `errors.Join`: `msg` is the full text.
    Wrapped { errs: Vec<Error>, msg: String },
    /// Go's `errors.New`: text only.
    Other(String),
    /// A Chromium net error (`net/base` `NetError`) from the transport or the certificate
    /// verifier.
    Net(i32),
    /// Go's `io.EOF`.
    Eof,
    /// Go's `io.ErrUnexpectedEOF`.
    UnexpectedEof,
    /// Go's `io.ErrShortWrite`.
    ShortWrite,
    /// Go's `io.ErrNoProgress`.
    NoProgress,
    /// Go's `net.ErrClosed`: the host shut the connection down.
    Closed,
    /// Go's `net.Error` with `Timeout()` set.
    Timeout,
}

impl Error {
    pub fn new(msg: impl Into<String>) -> Error {
        Error::Other(msg.into())
    }

    /// Visits this error and everything it wraps, in the pre-order `errors.Is` uses.
    fn find<'a, T>(&'a self, pred: &dyn Fn(&'a Error) -> Option<T>) -> Option<T> {
        if let Some(found) = pred(self) {
            return Some(found);
        }
        match self {
            Error::Alert(alert) => alert.err.find(pred),
            Error::Wrapped { errs, .. } => errs.iter().find_map(|err| err.find(pred)),
            _ => None,
        }
    }

    /// Go's `errors.Is`.
    pub fn is(&self, target: impl Into<Error>) -> bool {
        let target = target.into();
        self.find(&|err| (*err == target).then_some(())).is_some()
    }

    /// Go's `errors.As` with an `*AlertError` target.
    pub fn as_alert(&self) -> Option<&AlertError> {
        self.find(&|err| match err {
            Error::Alert(alert) => Some(alert),
            _ => None,
        })
    }

    /// Go's `errors.As` with a `Reason` target.
    pub fn as_reason(&self) -> Option<Reason> {
        self.find(&|err| match err {
            Error::Reason(reason) => Some(*reason),
            _ => None,
        })
    }

    /// Go's `errors.As` with a `NetError` target.
    pub fn as_net_error(&self) -> Option<i32> {
        self.find(&|err| match err {
            Error::Net(code) => Some(*code),
            _ => None,
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Reason(reason) => reason.fmt(f),
            Error::Ssl(code) => code.fmt(f),
            Error::Alert(alert) => alert.fmt(f),
            Error::Wrapped { msg, .. } => f.write_str(msg),
            Error::Other(msg) => f.write_str(msg),
            Error::Net(code) => write!(f, "net error {code}"),
            Error::Eof => f.write_str("EOF"),
            Error::UnexpectedEof => f.write_str("unexpected EOF"),
            Error::ShortWrite => f.write_str("short write"),
            Error::NoProgress => f.write_str("multiple Read calls return no data or error"),
            Error::Closed => f.write_str("use of closed network connection"),
            Error::Timeout => f.write_str("i/o timeout"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Reason> for Error {
    fn from(reason: Reason) -> Error {
        Error::Reason(reason)
    }
}

impl From<SslError> for Error {
    fn from(code: SslError) -> Error {
        Error::Ssl(code)
    }
}

impl From<AlertError> for Error {
    fn from(alert: AlertError) -> Error {
        Error::Alert(alert)
    }
}

impl From<&Error> for Error {
    fn from(err: &Error) -> Error {
        err.clone()
    }
}

impl From<aead::Error> for Error {
    fn from(err: aead::Error) -> Error {
        Error::Other(err.to_string())
    }
}

impl From<hpke::Error> for Error {
    fn from(err: hpke::Error) -> Error {
        Error::Other(err.to_string())
    }
}

/// Go's `errors.Join(err, reason)`: `reason` was queued after `err`. A nil `err` is `None`.
pub(super) fn errors_join(err: impl Into<Option<Error>>, reason: impl Into<Error>) -> Error {
    let mut errs = Vec::from_iter(err.into());
    errs.push(reason.into());
    let msg = errs.iter().map(Error::to_string).collect::<Vec<_>>().join("\n");
    Error::Wrapped { errs, msg }
}

impl PartialEq<Reason> for Error {
    fn eq(&self, other: &Reason) -> bool {
        matches!(self, Error::Reason(reason) if reason == other)
    }
}

impl PartialEq<SslError> for Error {
    fn eq(&self, other: &SslError) -> bool {
        matches!(self, Error::Ssl(code) if code == other)
    }
}
