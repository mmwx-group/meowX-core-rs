// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_lib.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::ops::{Deref, DerefMut};
use std::rc::Rc;

use super::*;

/// QUICConn supplies BoringSSL's QUIC handshake and recordless TLS entry
/// points. The QUIC connection sequence serializes these calls.
pub struct QUICConn {
    pub(super) connection: Connection,
    pub(super) started: bool,
}

impl Deref for QUICConn {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.connection
    }
}

impl DerefMut for QUICConn {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.connection
    }
}

/// NewQUICClient binds the shared QUIC method to this SSL's callbacks. The new SSL_CONFIG is
/// available from `Connection::config_mut` for the caller's setters before the handshake.
pub fn new_quic_client(ctx: Rc<Context>, callbacks: Rc<dyn QUICMethod>) -> Result<QUICConn, Error> {
    let c = new_ssl_internal(ctx, Some(callbacks))?;
    Ok(QUICConn { connection: c.0, started: false })
}

impl Config {
    pub fn set_quic_transport_params(&mut self, params: &[u8]) -> bool {
        self.quic_transport_params = params.to_vec();
        true
    }
}

/// QUICMaxHandshakeFlightLen returns SSL_quic_max_handshake_flight_len for a
/// client configured with the proxy's certificate list limit.
pub fn quic_max_handshake_flight_len(level: EncryptionLevel) -> usize {
    quic_max_handshake_flight_len_internal(level, MAX_CERT_LIST)
}

pub(super) fn quic_max_handshake_flight_len_internal(level: EncryptionLevel, max_cert_list: usize) -> usize {
    const DEFAULT_LIMIT: usize = 16384;
    match level {
        EncryptionInitial => DEFAULT_LIMIT,
        EncryptionEarlyData => 0,
        EncryptionHandshake => DEFAULT_LIMIT.max(2 * max_cert_list),
        EncryptionApplication => DEFAULT_LIMIT,
    }
}

impl QUICConn {
    /// Init is the Go lifetime boundary. It checks the callbacks. It does not run
    /// SSL_do_handshake or emit a ClientHello.
    pub fn init(&mut self) -> Result<(), Error> {
        if self.started {
            return Err(Error::new("TLS: QUIC handshake already started"));
        }
        if let Some(err) = &self.read_err {
            return Err(err.clone());
        }
        if self.quic.is_none() {
            return Err(Error::new("TLS: missing QUIC callbacks"));
        }
        if self.write_shutdown != SHUTDOWN_NONE {
            return Err(Error::Closed);
        }
        self.started = true;
        Ok(())
    }

    /// ProvideQUICData appends bytes at the current read level without driving
    /// the handshake. The QUIC transport owns errors from this call.
    pub fn provide_quic_data(&mut self, level: EncryptionLevel, data: &[u8]) -> Result<(), Error> {
        if let Some(err) = &self.read_err {
            return Err(err.clone());
        }
        if !self.started {
            return Err(Error::new("TLS: QUIC handshake not started"));
        }
        if self.write_shutdown != SHUTDOWN_NONE {
            return Err(Error::Closed);
        }
        if !self.is_quic() {
            return Err(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED.into());
        }
        if level != self.read_level {
            return Err(SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED.into());
        }
        let new_len = self.hs_buf.len().wrapping_add(data.len());
        if new_len < data.len() || new_len > quic_max_handshake_flight_len(level) {
            return Err(SSL_R_EXCESSIVE_MESSAGE_SIZE.into());
        }
        if !self.append_handshake_data(data) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        Ok(())
    }

    /// ProcessQUICPostHandshake processes complete post-handshake messages
    /// already buffered by ProvideQUICData.
    pub fn process_quic_post_handshake(&mut self) -> Result<(), Error> {
        if !self.is_quic() || self.in_init() {
            return Err(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED.into());
        }
        self.check_read_error()?;
        if self.write_shutdown != SHUTDOWN_NONE {
            return Err(Error::Closed);
        }
        loop {
            let Some(msg) = self.get_message() else {
                return Ok(());
            };
            if let Err(err) = self.do_post_handshake(&msg) {
                self.set_read_error(&err);
                return Err(err);
            }
            self.next_message(None);
        }
    }

    /// DoHandshake wraps connection.doHandshake with the connection's terminal error.
    /// Pending input, verification and an early-data
    /// rejection must remain retryable. The QUIC handshaker decides when to resume
    /// or call ResetEarlyDataReject.
    pub fn do_handshake(&mut self) -> Result<(), Error> {
        if let Some(err) = &self.read_err {
            return Err(err.clone());
        }
        if self.write_shutdown != SHUTDOWN_NONE {
            return Err(Error::Closed);
        }
        if !self.in_init() {
            return Ok(());
        }
        if !self.started {
            return Err(Error::new("TLS: QUIC handshake not started"));
        }
        match self.connection.do_handshake() {
            Ok(()) => Ok(()),
            Err(err)
                if err == ErrWantRead
                    || err == ErrWantX509Lookup
                    || err == ErrWantCertificateVerify
                    || err == ErrEarlyDataRejected
                    || err == SSL_R_CONNECTION_TYPE_NOT_SET =>
            {
                Err(err)
            }
            Err(err) => {
                self.set_read_error(&err);
                Err(err)
            }
        }
    }

    pub fn peer_transport_parameters(&self) -> &[u8] {
        &self.peer_params
    }

    pub fn read_level(&self) -> EncryptionLevel {
        self.read_level
    }

    pub fn write_level(&self) -> EncryptionLevel {
        self.write_level
    }

    pub fn close(&mut self) {
        self.write_shutdown = SHUTDOWN_ERROR;
        self.hs = None;
        self.hs_buf = Vec::new();
        self.config = None;
        self.ctx = None;
        self.new_session = None;
    }
}
