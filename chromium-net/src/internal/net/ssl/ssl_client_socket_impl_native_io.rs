// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust socket adapters for net/socket/ssl_client_socket_impl.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492 internal/net/ssl/ssl_client_socket_impl_io.go).
//
// Rust-only file name: ssl_client_socket_impl_io.rs is the binding for a TLS
// implementation of the host.
//
// ObserveIdleTransport is not overridden. It leaves a transport with
// IsConnectedAndIdle alone, which every HostStream has.

use super::*;
use crate::internal::base::{OnceClosure, TimeDelta};
use crate::internal::boringssl::ssl::{self as bssl, ErrWantCertificateVerify, ErrWantX509Lookup, Error};
use crate::internal::net::base::*;

impl SslClientSocketImpl {
    pub(super) fn peer_ip(&self) -> String {
        match self.remote_addr() {
            // Like Go's IP.String, an IPv4-mapped address prints as IPv4.
            Some(addr) => addr.ip().to_canonical().to_string(),
            None => String::new(),
        }
    }

    pub(super) fn cancel_connect_callback(&self) {
        let callback = self.connect_callback.borrow_mut().take();
        self.alert_pending.set(false);
        self.alert_timer.take().cancel_task();
        drop(callback);
    }

    /// Saves the outcome of DoHandshakeLoop and maps it to a net error.
    ///
    /// Close drops a write that HostStream has not finished, so the transport
    /// may still own a locally generated fatal alert. Give it one second to
    /// drain without delaying a peer alert or timeout.
    pub(super) fn finish_handshake(&self, rv: Result<(), Error>) -> i32 {
        let Err(err) = rv else {
            return OK;
        };
        let rv = map_native_handshake_error(&err);
        if rv == ERR_IO_PENDING {
            return rv;
        }
        let local_alert = matches!(&err, Error::Alert(alert) if !alert.remote);
        *self.connect_err.borrow_mut() = Some(err);
        if local_alert && self.bio.writing.get() && !self.bio.conn.as_ref().is_some_and(|conn| conn.is_async_write_socket()) {
            self.alert_pending.set(true);
            let c = self.weak_self.clone();
            *self.alert_timer.borrow_mut() = self.context.runner.post_cancelable_delayed_task(
                Box::new(move || {
                    if let Some(c) = c.upgrade() {
                        c.do_connect_callback(c.connect_result());
                    }
                }),
                TimeDelta::from_seconds(1),
            );
            return ERR_IO_PENDING;
        }
        rv
    }

    /// The net error of a failed handshake that `finish_handshake` has held back.
    pub(super) fn connect_result(&self) -> i32 {
        self.connect_err.borrow().as_ref().map_or(OK, map_native_handshake_error)
    }

    /// The BoringSSL description of a failed handshake, for diagnostics.
    pub fn handshake_error(&self) -> Option<String> {
        self.connect_err.borrow().as_ref().map(|err| err.to_string())
    }

    pub(super) fn post_handshake_peek(&self) {
        if !self.closed.get() {
            self.do_peek();
        }
    }

    /// CloseWriteAsync drains close_notify after all accepted application data.
    pub(super) fn start_close_write(&self, callback: CompletionOnceCallback) -> i32 {
        if self.closed.get() {
            return ERR_ABORTED;
        }
        if self.user_write_callback.borrow().is_some() {
            return ERR_UNEXPECTED;
        }
        let rv = self.flush_close_write();
        if rv == ERR_IO_PENDING {
            self.close_write.set(true);
            *self.user_write_callback.borrow_mut() = Some(callback);
        }
        rv
    }

    pub(super) fn flush_close_write(&self) -> i32 {
        if let Err(err) = self.with_tls(|tls| tls.close_write()) {
            return map_payload_error(&err);
        }
        if let Some(write_err) = self.bio.write_err.get() {
            return write_err;
        }
        if self.bio.write_used.get() != 0 {
            return ERR_IO_PENDING;
        }
        OK
    }

    /// A retry must release its old connection before starting another attempt.
    pub fn disconnect_for_retry(&self, done: OnceClosure) -> i32 {
        if self.detach() {
            return close_host(Some(&self.context.runner), (), Some(done));
        }
        OK
    }

    /// Returns false if the socket was already closed.
    pub(super) fn detach(&self) -> bool {
        if self.closed.get() {
            return false;
        }
        self.disconnect();
        if let Some(conn) = &self.bio.conn {
            conn.close();
        }
        true
    }
}

/// MapHandshakeError maps the initial HTTPS proxy handshake for SSLConnectJob.
pub(super) fn map_native_handshake_error(err: &Error) -> NetError {
    if err.is(ErrWantX509Lookup) {
        return ERR_SSL_CLIENT_AUTH_CERT_NEEDED;
    }
    if *err == ErrWantCertificateVerify {
        return ERR_IO_PENDING;
    }
    map_last_open_ssl_error(err)
}

/// Go keeps the host's transport errors intact and joins a TLS failure with
/// its net error. HostStream has already mapped the former, so the net error
/// is all that is left of either.
pub(super) fn map_payload_error(err: &Error) -> i32 {
    if bssl::wants_io(err) {
        return ERR_IO_PENDING;
    }
    map_last_open_ssl_error(err)
}
