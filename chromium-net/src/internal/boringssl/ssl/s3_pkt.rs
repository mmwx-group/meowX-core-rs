// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/s3_pkt.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::mem;
use std::ops::Range;

use super::*;

pub(super) const ERR_BAD_WRITE_RETRY: Reason = SSL_R_BAD_WRITE_RETRY;

impl Connection {
    /// HTTPS does not use TLS early data or SSL_MODE_ENABLE_PARTIAL_WRITE.
    /// QUIC application data is carried in STREAM frames outside SSL_write.
    pub(super) fn write_app_data(&mut self, in_: &[u8]) -> Result<usize, Error> {
        if self.write_shutdown != SHUTDOWN_NONE {
            return Err(SSL_R_PROTOCOL_IS_SHUTDOWN.into());
        }
        let mut total_bytes_written = self.unreported_bytes_written;
        if in_.len() < total_bytes_written {
            return Err(SSL_R_BAD_LENGTH.into());
        }
        let mut in_ = &in_[total_bytes_written..];
        loop {
            let to_write = in_.len().min(MAX_PLAIN_LENGTH);
            let bytes_written = match self.do_tls_write(RECORD_APPLICATION_DATA, &in_[..to_write]) {
                Ok(n) => n,
                Err(err) => {
                    self.unreported_bytes_written = total_bytes_written;
                    return Err(err);
                }
            };
            total_bytes_written += bytes_written;
            in_ = &in_[bytes_written..];
            if in_.is_empty() {
                self.unreported_bytes_written = 0;
                return Ok(total_bytes_written);
            }
        }
    }

    /// Keep the sealed record across retries. A non-blocking SSL_write owns its
    /// input until its callback completes, just as in do_tls_write. On a Go
    /// timeout the caller regains ownership and may move the buffer.
    pub(super) fn do_tls_write(&mut self, typ: u8, in_: &[u8]) -> Result<usize, Error> {
        if self.pending_write.len() != 0
            && (!self.pending_write.matches(in_) || self.pending_write_type != typ)
        {
            return Err(ERR_BAD_WRITE_RETRY.into());
        }

        self.write_buffer_flush()?;
        if self.pending_write.len() > 0 {
            return Ok(mem::take(&mut self.pending_write).len());
        }
        self.prepare_write(typ, in_)?;
        if self.write_buffer.is_empty() {
            return Ok(0);
        }
        if let Err(err) = self.write_buffer_flush() {
            if !in_.is_empty() {
                self.pending_write = if typ == RECORD_APPLICATION_DATA {
                    PendingWrite::borrowed(in_)
                } else {
                    PendingWrite::Owned(in_.to_vec())
                };
                self.pending_write_type = typ;
            }
            return Err(err);
        }
        Ok(in_.len())
    }

    pub(super) fn prepare_write(&mut self, typ: u8, in_: &[u8]) -> Result<(), Error> {
        if in_.len() > MAX_PLAIN_LENGTH || !self.write_buffer.is_empty() {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        self.flush_pending_hs_data()?;
        let pending_flight = &self.pending_flight[self.pending_flight_offset as usize..];
        let mut max_out = pending_flight.len();
        if !in_.is_empty() {
            let max_ciphertext_len = in_.len().wrapping_add(self.max_seal_overhead());
            if max_ciphertext_len < in_.len() || max_out.wrapping_add(max_ciphertext_len) < max_out {
                return Err(ERR_R_OVERFLOW.into());
            }
            max_out += max_ciphertext_len;
        }
        if max_out == 0 {
            return Ok(());
        }
        self.write_buffer.ensure_sealed_cap(max_out)?;
        if !pending_flight.is_empty() {
            let n = pending_flight.len();
            self.write_buffer.remaining()[..n].copy_from_slice(pending_flight);
            self.pending_flight = Vec::new();
            self.pending_flight_offset = 0;
            self.write_buffer.did_write(n);
        }
        if !in_.is_empty() {
            let mut buf = mem::take(&mut self.write_buffer);
            let result = self.seal_record(buf.remaining(), typ, in_);
            if let Ok(n) = result {
                buf.did_write(n);
            }
            self.write_buffer = buf;
            result?;
        }

        self.key_update_pending = false;
        Ok(())
    }

    /// Returns the range of `in_` that holds the decrypted data, the bytes consumed (or
    /// needed), the status and the error.
    pub(super) fn open_app_data(
        &mut self,
        out_alert: &mut u8,
        in_: &mut [u8],
    ) -> (Range<usize>, usize, OpenRecordResult, Result<(), Error>) {
        let (typ, body, consumed, ret, err) = self.open_record(out_alert, in_);
        if ret != OpenRecordSuccess {
            return (0..0, consumed, ret, err);
        }
        if typ == RECORD_HANDSHAKE {
            if !self.append_handshake_data(&in_[body]) {
                *out_alert = SSL_AD_INTERNAL_ERROR;
                let err = Error::new("could not append TLS handshake data");
                return (0..0, consumed, OpenRecordError, Err(fail(*out_alert, err)));
            }
            return (0..0, consumed, OpenRecordDiscard, Ok(()));
        }
        if typ != RECORD_APPLICATION_DATA {
            *out_alert = SSL_AD_UNEXPECTED_MESSAGE;
            return (0..0, consumed, OpenRecordError, Err(fail(*out_alert, SSL_R_UNEXPECTED_RECORD)));
        }
        if body.is_empty() {
            return (0..0, consumed, OpenRecordDiscard, Ok(()));
        }
        (body, consumed, OpenRecordSuccess, Ok(()))
    }

    /// Returns the bytes consumed (or needed), the status and the error.
    pub(super) fn open_change_cipher_spec(
        &mut self,
        out_alert: &mut u8,
        in_: &mut [u8],
    ) -> (usize, OpenRecordResult, Result<(), Error>) {
        let (typ, body, consumed, ret, err) = self.open_record(out_alert, in_);
        if ret != OpenRecordSuccess {
            return (consumed, ret, err);
        }
        if typ != RECORD_CHANGE_CIPHER_SPEC {
            *out_alert = SSL_AD_UNEXPECTED_MESSAGE;
            return (consumed, OpenRecordError, Err(fail(*out_alert, SSL_R_UNEXPECTED_RECORD)));
        }
        if in_[body] != [1] {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return (consumed, OpenRecordError, Err(fail(*out_alert, SSL_R_BAD_CHANGE_CIPHER_SPEC)));
        }
        (consumed, OpenRecordSuccess, Ok(()))
    }

    /// Sending a fatal alert must preserve the caller's protocol error.
    pub(super) fn send_alert(&mut self, level: u8, desc: u8) {
        let _ = self.send_alert_impl(level, desc);
    }

    pub(super) fn send_alert_impl(&mut self, level: u8, desc: u8) -> Result<(), Error> {
        if self.write_shutdown != SHUTDOWN_NONE {
            return Err(SSL_R_PROTOCOL_IS_SHUTDOWN.into());
        }
        self.write_shutdown = if level == ALERT_WARNING && desc == SSL_AD_CLOSE_NOTIFY {
            SHUTDOWN_CLOSE_NOTIFY
        } else {
            SHUTDOWN_ERROR
        };
        self.alert_dispatch = true;
        self.send_alert_bytes = [level, desc];
        if self.write_buffer.is_empty() {
            return self.dispatch_alert();
        }
        Err(ERR_BAD_WRITE_RETRY.into())
    }

    pub(super) fn dispatch_alert(&mut self) -> Result<(), Error> {
        let alert = self.send_alert_bytes;
        if self.is_quic() {
            self.quic()
                .send_alert(self.write_level, alert[1])
                .map_err(|err| errors_join(err, SSL_R_QUIC_INTERNAL_ERROR))?;
        } else {
            if let Some(err) = &self.write_err {
                return Err(err.clone());
            }
            self.do_tls_write(RECORD_ALERT, &alert)?;
        }
        self.alert_dispatch = false;
        Ok(())
    }
}
