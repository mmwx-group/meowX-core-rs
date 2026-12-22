// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust transport adapters for ssl/ssl_lib.cc and ssl/s3_pkt.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::ops::Range;

use super::*;

/// Transport is the shared read/write BIO: Go's `io.ReadWriter`.
///
/// It returns `ErrWantRead` or `ErrWantWrite` instead of blocking. `read` returns
/// `Error::Eof` at the end of the stream. A call either transfers bytes or fails: a Go
/// transport may return a prefix together with an error, here the error is left for the
/// next call.
pub trait Transport {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error>;
    fn write(&mut self, buf: &[u8]) -> Result<usize, Error>;
    /// Rust only: `read` of up to `max` bytes to the end of `out`. A transport that can append
    /// saves clearing the space first.
    fn read_append(&mut self, out: &mut Vec<u8>, max: usize) -> Result<usize, Error> {
        let len = out.len();
        out.resize(len + max, 0);
        let result = self.read(&mut out[len..]);
        out.truncate(len + result.as_ref().map_or(0, |n| *n));
        result
    }
    /// Rust only: `write(&storage[range])` which saves the copy by keeping the storage and
    /// leaving another one, with stale contents, in its place. `None` if the transport has
    /// to copy; then nothing has happened.
    fn write_storage(&mut self, _storage: &mut Vec<u8>, _range: Range<usize>) -> Option<usize> {
        None
    }
}

impl Conn {
    /// SetBIO attaches the shared read/write BIO before starting the handshake.
    /// The socket owns its transport, deadlines and cancellation. Its BIO must
    /// return ErrWantRead or ErrWantWrite instead of blocking.
    pub fn set_bio(&mut self, transport: Box<dyn Transport>) {
        self.transport = Some(transport);
    }

    /// Handshake runs SSL_do_handshake on the read sequence. It can also be
    /// entered from SSL_write before the first handshake has finished.
    pub fn handshake(&mut self) -> Result<(), Error> {
        // SSL_do_handshake is a no-op once the initial handshake is complete.
        if self.handshake_complete() {
            return Ok(());
        }
        let Some(hs) = &self.hs else {
            return Ok(());
        };
        if self.write_shutdown != SHUTDOWN_NONE && hs.wait != HsError {
            self.check_read_error()?;
            return Err(Error::Closed);
        }
        self.do_handshake()
    }

    /// Peek is SSLClientSocketImpl::DoPeek's one-byte SSL_peek. The record
    /// remains available to the next SSL_read.
    pub fn peek(&mut self) -> Result<(), Error> {
        let mut buf = [0; 1];
        let result = self.peek_internal(&mut buf);
        if let Err(err) = &result {
            self.handle_read_error(err);
        }
        result.map(|_| ())
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        if buf.is_empty() {
            return Ok(0);
        }
        let result = self.read_internal(buf);
        if let Err(err) = &result {
            self.handle_read_error(err);
        }
        result
    }

    /// Abort drops the non-blocking BIO's pending record state on Disconnect.
    /// It reports the plaintext prefix already accepted by the BIO. This is
    /// called on the socket sequence, outside any concurrent TLS operation.
    pub fn abort(&mut self) -> usize {
        self.set_read_error(Error::Closed);
        self.pending_app_data = 0..0;
        self.read_buffer.clear();
        // Drop the callbacks and config while keeping session metadata available.
        self.config = None;
        self.ctx = None;
        self.new_session = None;
        self.send_alert_bytes = [0; 2];
        self.write_shutdown = SHUTDOWN_ERROR;
        self.discard_pending_write()
    }

    pub fn close_write(&mut self) -> Result<(), Error> {
        // Retrying a pending close_notify must reuse its sealed record.
        if self.pending_write.len() != 0 && self.write_shutdown != SHUTDOWN_CLOSE_NOTIFY {
            return Err(ERR_BAD_WRITE_RETRY.into());
        }
        self.shutdown()
    }
}

impl Connection {
    pub(super) fn handle_read_error(&mut self, err: &Error) {
        // A failed BIO_read can report a write error while a socket read is
        // still pending. Keep the partial record for that read. Record and
        // post-handshake failures are saved at their respective call sites.
        if self.read_shutdown == SHUTDOWN_NONE {
            if *err != Error::UnexpectedEof || self.read_buffer.is_empty() {
                return;
            }
            // The transport reached EOF inside a record.
            self.set_read_error(err);
        }
        self.read_buffer.clear();
    }

    /// Translates SSL_write's retry contract to Go's `net.Conn`. A BIO retry retains
    /// the caller's buffer. A timeout returns the completed prefix to the
    /// caller and must detach any borrowed suffix before returning.
    ///
    /// `p` is the buffer passed to the failed write.
    pub(super) fn handle_write_error(&mut self, mut err: Error, p: &[u8]) -> (usize, Error) {
        if wants_io(&err)
            || err == SSL_R_BIO_NOT_SET
            || err == ErrWantCertificateVerify
            || err == ERR_BAD_WRITE_RETRY
            || err == SSL_R_BAD_LENGTH
        {
            return (0, err);
        }
        if (err == SSL_R_PROTOCOL_IS_SHUTDOWN || err == Error::Closed) && self.write_shutdown != SHUTDOWN_NONE {
            // Only CloseWrite and Abort are host shutdowns.
            if self.send_alert_bytes[0] != ALERT_FATAL {
                err = Error::Closed;
            }
            if self.pending_write.is_borrowed() {
                return (self.discard_pending_write(), err);
            }
            return (0, err);
        }
        let total = self.unreported_bytes_written;
        self.unreported_bytes_written = 0;
        if !err.is(Error::Timeout) {
            self.write_err = Some(err.clone());
            self.pending_write = PendingWrite::None;
            self.write_buffer.clear();
        } else if self.pending_write.is_borrowed() {
            let pending = &p[total..total + self.pending_write.len()];
            self.pending_write = PendingWrite::Owned(pending.to_vec());
        }
        (total, err)
    }

    /// The caller chooses the alert at the ssl_send_alert call site. Never
    /// infer an alert from a verifier or QUIC callback's own error chain.
    ///
    /// Go's `return hsError, c.sendFatal(..)` is `return Err(c.send_fatal(..))`.
    pub(super) fn send_fatal(&mut self, desc: u8, reason: impl Into<Error>) -> Error {
        self.send_alert(ALERT_FATAL, desc);
        fail(desc, reason)
    }

    pub(super) fn discard_pending_write(&mut self) -> usize {
        let n = self.unreported_bytes_written;
        self.unreported_bytes_written = 0;
        self.pending_write = PendingWrite::None;
        self.write_buffer.clear();
        n
    }

    /// CipherSuite exposes the current protocol ID to the QUIC binding.
    pub fn cipher_suite(&self) -> u16 {
        self.get_current_cipher().map_or(0, CipherSuite::protocol_id)
    }
}
