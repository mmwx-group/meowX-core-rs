// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/s3_both.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::mem;

use super::*;
use crate::internal::boringssl::crypto::buf;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

/// A complete handshake message.
///
/// In Go `body` and `raw` point into `hsBuf`. The message owns a copy here, so that it can be
/// used while the connection is modified.
pub(super) struct Message {
    pub(super) typ: u8,
    pub(super) raw: Vec<u8>,
}

impl Message {
    /// Go's `msg.body`: the message without its header.
    pub(super) fn body(&self) -> CBS<'_> {
        CBS::new(&self.raw[4..])
    }
}

pub(super) fn init_message(cbb: &mut CBB, body: &mut CBB, typ: u8) -> bool {
    if !cbb.init(64) || !cbb.add_u8(typ) || !cbb.add_u24_length_prefixed(body) {
        cbb.cleanup();
        return false;
    }
    true
}

impl Connection {
    pub(super) fn add_record_to_flight(&mut self, typ: u8, in_: &[u8]) -> Result<(), Error> {
        let max_out = in_.len().wrapping_add(self.max_seal_overhead());
        let new_cap = self.pending_flight.len().wrapping_add(max_out);
        if max_out < in_.len() || new_cap < max_out {
            return Err(ERR_R_OVERFLOW.into());
        }
        let mut flight = mem::take(&mut self.pending_flight);
        if !buf::reserve(&mut flight, new_cap) {
            self.pending_flight = flight;
            return Err(Error::new("TLS: could not reserve TLS flight"));
        }
        let start = flight.len();
        flight.resize(new_cap, 0);
        let result = self.seal_record(&mut flight[start..], typ, in_);
        flight.truncate(start + result.as_ref().unwrap_or(&0));
        self.pending_flight = flight;
        result.map(|_| ())
    }

    /// `hs` is the handshake if it is taken out of the connection, see `add_message`.
    pub(super) fn finish_and_add_message(
        &mut self,
        hs: Option<&mut Handshake>,
        cbb: &mut CBB,
    ) -> Result<(), Error> {
        let mut msg = Vec::new();
        if !cbb.finish_array(&mut msg) {
            return Err(Error::new("TLS: could not finish TLS message"));
        }
        self.add_message(hs, &msg)
    }

    /// `hs` is the handshake if it is taken out of the connection. Its transcript is updated.
    pub(super) fn add_message(&mut self, hs: Option<&mut Handshake>, msg: &[u8]) -> Result<(), Error> {
        let mut rest = msg;
        if !self.is_quic() && self.write_aead.is_null() {
            while !rest.is_empty() {
                let chunk;
                (chunk, rest) = rest.split_at(rest.len().min(MAX_PLAIN_LENGTH));
                self.add_record_to_flight(RECORD_HANDSHAKE, chunk)?;
            }
        } else {
            while !rest.is_empty() {
                if self.pending_hs_data.len() >= MAX_PLAIN_LENGTH {
                    self.flush_pending_hs_data()?;
                }
                let n = MAX_PLAIN_LENGTH - self.pending_hs_data.len();
                let chunk;
                (chunk, rest) = rest.split_at(rest.len().min(n));
                if !buf::append(&mut self.pending_hs_data, chunk) {
                    return Err(Error::new("TLS: could not append TLS handshake data"));
                }
            }
        }
        if let Some(hs) = hs.or(self.hs.as_deref_mut()) {
            if !hs.transcript.update(msg) {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
        }
        Ok(())
    }

    pub(super) fn flush_pending_hs_data(&mut self) -> Result<(), Error> {
        if self.pending_hs_data.is_empty() {
            return Ok(());
        }
        let data = mem::take(&mut self.pending_hs_data);
        if self.is_quic() {
            return self
                .quic()
                .add_handshake_data(self.write_level, &data)
                .map_err(|err| errors_join(err, SSL_R_QUIC_INTERNAL_ERROR));
        }
        self.add_record_to_flight(RECORD_HANDSHAKE, &data)
    }

    pub(super) fn add_change_cipher_spec(&mut self) -> Result<(), Error> {
        if self.is_quic() {
            return Ok(());
        }
        self.flush_pending_hs_data()?;
        self.add_record_to_flight(RECORD_CHANGE_CIPHER_SPEC, &[1])
    }

    pub(super) fn flush(&mut self) -> Result<(), Error> {
        self.flush_pending_hs_data()?;
        if self.is_quic() {
            if self.write_shutdown != SHUTDOWN_NONE {
                return Err(SSL_R_PROTOCOL_IS_SHUTDOWN.into());
            }
            self.quic().flush_flight().map_err(|err| errors_join(err, SSL_R_QUIC_INTERNAL_ERROR))?;
        }
        if self.pending_flight.is_empty() {
            return Ok(());
        }
        if self.write_shutdown != SHUTDOWN_NONE {
            return Err(SSL_R_PROTOCOL_IS_SHUTDOWN.into());
        }
        if self.pending_flight.len() as u64 > u32::MAX as u64 {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        if !self.write_buffer.is_empty() {
            self.write_buffer_flush()?;
        }
        let Some(transport) = &mut self.transport else {
            return Err(SSL_R_BIO_NOT_SET.into());
        };
        while (self.pending_flight_offset as usize) < self.pending_flight.len() {
            let n = transport.write(&self.pending_flight[self.pending_flight_offset as usize..])?;
            if n == 0 {
                return Err(Error::ShortWrite);
            }
            self.pending_flight_offset += n as u32;
        }
        // SocketBIOAdapter implements BIO_CTRL_FLUSH as a no-op.
        self.pending_flight = Vec::new();
        self.pending_flight_offset = 0;
        Ok(())
    }

    /// The first message in `hs_buf`, with its header. An incomplete message fails with
    /// the number of bytes needed.
    pub(super) fn parse_message(&self) -> Result<&[u8], usize> {
        let mut cbs = CBS::new(&self.hs_buf);
        let mut typ = 0;
        let mut n = 0;
        if !cbs.get_u8(&mut typ) || !cbs.get_u24(&mut n) {
            return Err(4);
        }
        let needed = 4 + n as usize;
        self.hs_buf.get(..needed).ok_or(needed)
    }

    pub(super) fn get_message(&mut self) -> Option<Message> {
        let raw = self.parse_message().ok()?.to_vec();
        self.has_message = true;
        Some(Message { typ: raw[0], raw })
    }

    pub(super) fn can_accept_handshake_data(&self, out_alert: &mut u8) -> Result<(), Error> {
        let Err(needed) = self.parse_message() else {
            *out_alert = SSL_AD_INTERNAL_ERROR;
            return Err(fail(*out_alert, ERR_R_INTERNAL_ERROR));
        };
        if needed > 4 + self.max_handshake_message_len() {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(fail(*out_alert, SSL_R_EXCESSIVE_MESSAGE_SIZE));
        }
        Ok(())
    }

    pub(super) fn has_unprocessed_handshake_data(&self) -> bool {
        let mut msg_len = 0;
        if self.has_message {
            if let Ok(raw) = self.parse_message() {
                msg_len = raw.len();
            }
        }
        self.hs_buf.len() > msg_len
    }

    pub(super) fn append_handshake_data(&mut self, data: &[u8]) -> bool {
        buf::append(&mut self.hs_buf, data)
    }

    /// Returns the bytes consumed (or needed), the status and the error.
    pub(super) fn open_handshake(
        &mut self,
        out_alert: &mut u8,
        in_: &mut [u8],
    ) -> (usize, OpenRecordResult, Result<(), Error>) {
        let (typ, body, consumed, ret, err) = self.open_record(out_alert, in_);
        if ret != OpenRecordSuccess {
            return (consumed, ret, err);
        }
        if typ != RECORD_HANDSHAKE {
            *out_alert = SSL_AD_UNEXPECTED_MESSAGE;
            return (consumed, OpenRecordError, Err(fail(*out_alert, SSL_R_UNEXPECTED_RECORD)));
        }
        if !self.append_handshake_data(&in_[body]) {
            *out_alert = SSL_AD_INTERNAL_ERROR;
            let err = Error::new("could not append TLS handshake data");
            return (consumed, OpenRecordError, Err(fail(*out_alert, err)));
        }
        (consumed, OpenRecordSuccess, Ok(()))
    }

    /// `hs` is the handshake if it is taken out of the connection.
    pub(super) fn next_message(&mut self, hs: Option<&Handshake>) {
        let Ok(raw) = self.parse_message() else {
            panic!("TLS: nextMessage without a complete message");
        };
        let n = raw.len();
        self.hs_buf.drain(..n);
        self.has_message = false;
        let in_init = hs.map_or_else(|| self.in_init(), |hs| !hs.handshake_finalized);
        if !in_init && self.hs_buf.is_empty() {
            self.hs_buf = Vec::new();
        }
    }
}
