// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/tls_record.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::ops::Range;

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;

pub(super) const MAX_EMPTY_RECORDS: u8 = 32;
pub(super) const MAX_WARNING_ALERTS: u8 = 4;

/// ssl_open_record_t from ssl/internal.h. A partial record reports the
/// total size needed. All other results report the bytes consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum OpenRecordResult {
    OpenRecordSuccess,
    OpenRecordDiscard,
    OpenRecordPartial,
    OpenRecordCloseNotify,
    OpenRecordError,
}

impl Connection {
    pub(super) fn record_version(&self) -> u16 {
        if self.version == 0 {
            return TLS10;
        }
        if self.version >= TLS13 {
            return TLS12;
        }
        self.version
    }

    /// Decrypts the record at the start of `in_` in place. Returns its type, the range of
    /// `in_` that holds the plaintext, the bytes consumed (or needed), the status and the
    /// error, which is `io.EOF` for `OpenRecordCloseNotify`.
    ///
    /// This looks at `self.hs`, so it must not be called while a handshake method runs.
    pub(super) fn open_record(
        &mut self,
        out_alert: &mut u8,
        in_: &mut [u8],
    ) -> (u8, Range<usize>, usize, OpenRecordResult, Result<(), Error>) {
        if self.read_shutdown == SHUTDOWN_CLOSE_NOTIFY {
            return (0, 0..0, 0, OpenRecordCloseNotify, Err(Error::Eof));
        }
        if let Err(err) = self.can_accept_handshake_data(out_alert) {
            return (0, 0..0, 0, OpenRecordError, Err(err));
        }

        // Go's `*outAlert = alert; err = fail(*outAlert, reason); return`.
        let error = |out_alert: &mut u8, consumed: usize, alert: u8, reason: Reason| {
            *out_alert = alert;
            (0, 0..0, consumed, OpenRecordError, Err(fail(alert, reason)))
        };

        let mut cbs = CBS::new(in_);
        let mut typ = 0;
        let (mut version, mut ciphertext_len) = (0, 0);
        if !cbs.get_u8(&mut typ) || !cbs.get_u16(&mut version) || !cbs.get_u16(&mut ciphertext_len) {
            return (0, 0..0, RECORD_HEADER_LENGTH, OpenRecordPartial, Ok(()));
        }
        let ciphertext_len = ciphertext_len as usize;

        let version_ok = if self.read_aead.is_null() {
            version >> 8 == 3
        } else {
            version == self.record_version()
        };

        if !version_ok {
            return error(out_alert, 0, SSL_AD_PROTOCOL_VERSION, SSL_R_WRONG_VERSION_NUMBER);
        }
        if ciphertext_len > MAX_ENCRYPTED_LENGTH {
            return error(out_alert, 0, SSL_AD_RECORD_OVERFLOW, SSL_R_ENCRYPTED_LENGTH_TOO_LONG);
        }
        let consumed = RECORD_HEADER_LENGTH + ciphertext_len;
        if in_.len() < consumed {
            return (0, 0..0, consumed, OpenRecordPartial, Ok(()));
        }
        let (header, body) = in_[..consumed].split_at_mut(RECORD_HEADER_LENGTH);

        if self.version >= TLS13
            && self.hs.as_ref().is_some_and(|hs| !hs.handshake_finalized && !hs.is_early_version)
            && typ == RECORD_CHANGE_CIPHER_SPEC
            && *body == [1]
        {
            self.empty_record_count += 1;
            if self.empty_record_count > MAX_EMPTY_RECORDS {
                return error(out_alert, consumed, SSL_AD_UNEXPECTED_MESSAGE, SSL_R_TOO_MANY_EMPTY_FRAGMENTS);
            }
            return (0, 0..0, consumed, OpenRecordDiscard, Ok(()));
        }
        if self.read_seq == u64::MAX {
            return error(out_alert, consumed, SSL_AD_INTERNAL_ERROR, ERR_R_OVERFLOW);
        }
        let Ok(mut out) = self.read_aead.open(typ, version, self.read_seq, header, body) else {
            let reason = SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC;
            return error(out_alert, consumed, SSL_AD_BAD_RECORD_MAC, reason);
        };
        self.read_seq += 1;
        let has_padding = !self.read_aead.is_null() && self.version >= TLS13;
        let limit = if has_padding { MAX_PLAIN_LENGTH + 1 } else { MAX_PLAIN_LENGTH };
        if out.len() > limit {
            return error(out_alert, consumed, SSL_AD_RECORD_OVERFLOW, SSL_R_DATA_LENGTH_TOO_LONG);
        }
        if has_padding {
            if typ != RECORD_APPLICATION_DATA {
                return error(out_alert, consumed, SSL_AD_DECODE_ERROR, SSL_R_INVALID_OUTER_RECORD_TYPE);
            }
            loop {
                if out.is_empty() {
                    let reason = SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC;
                    return error(out_alert, consumed, SSL_AD_DECRYPT_ERROR, reason);
                }
                out.end -= 1;
                typ = body[out.end];
                if typ != 0 {
                    break;
                }
            }
        }
        if out.is_empty() {
            self.empty_record_count += 1;
            if self.empty_record_count > MAX_EMPTY_RECORDS {
                return error(out_alert, consumed, SSL_AD_UNEXPECTED_MESSAGE, SSL_R_TOO_MANY_EMPTY_FRAGMENTS);
            }
        }
        if typ == RECORD_ALERT {
            let (ret, err) = self.process_alert(out_alert, &body[out]);
            return (0, 0..0, consumed, ret, err);
        }
        if typ != RECORD_HANDSHAKE && self.has_unprocessed_handshake_data() {
            return error(out_alert, consumed, SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_RECORD);
        }
        if !out.is_empty() {
            self.empty_record_count = 0;
            self.warning_alert_count = 0;
        }
        let out = RECORD_HEADER_LENGTH + out.start..RECORD_HEADER_LENGTH + out.end;
        (typ, out, consumed, OpenRecordSuccess, Ok(()))
    }

    pub(super) fn do_seal_record(&mut self, out: &mut [u8], typ: u8, in_: &[u8]) -> Result<(), Error> {
        let inner_type = [typ];
        let mut extra: &[u8] = &[];
        if !self.write_aead.is_null() && self.version >= TLS13 {
            extra = &inner_type;
        }
        let ciphertext_len = self.write_aead.ciphertext_len(in_.len(), extra.len())?;
        if out.len() != RECORD_HEADER_LENGTH + ciphertext_len {
            return Err(internal_error("incorrect TLS record length"));
        }
        let (header, out) = out.split_at_mut(RECORD_HEADER_LENGTH);
        if !extra.is_empty() {
            header[0] = RECORD_APPLICATION_DATA;
        } else {
            header[0] = typ;
        }
        let version = self.record_version();
        header[1..3].copy_from_slice(&version.to_be_bytes());
        header[3..].copy_from_slice(&(ciphertext_len as u16).to_be_bytes());
        if self.write_seq == u64::MAX {
            return Err(ERR_R_OVERFLOW.into());
        }
        self.write_aead.seal_scatter(out, header[0], version, self.write_seq, header, in_, extra)?;
        self.write_seq += 1;
        Ok(())
    }

    /// Record splitting is only possible before TLS 1.1. The client's TLS
    /// versions always write a single header and explicit nonce.
    pub(super) fn seal_scatter_prefix_len(&self) -> usize {
        RECORD_HEADER_LENGTH + self.write_aead.explicit_nonce_len()
    }

    pub(super) fn seal_scatter_suffix_len(&self, in_len: usize) -> Option<usize> {
        let mut extra_in_len = 0;
        if !self.write_aead.is_null() && self.version >= TLS13 {
            extra_in_len = 1;
        }
        self.write_aead.suffix_len(in_len, extra_in_len)
    }

    /// seal_record receives disjoint storage from the write buffer or pending
    /// flight. As in tls_seal_record, the caller bounds the output before sealing.
    pub(super) fn seal_record(&mut self, out: &mut [u8], typ: u8, in_: &[u8]) -> Result<usize, Error> {
        if in_.len() > MAX_PLAIN_LENGTH {
            return Err(SSL_R_RECORD_TOO_LARGE.into());
        }
        let prefix_len = self.seal_scatter_prefix_len();
        let Some(suffix_len) = self.seal_scatter_suffix_len(in_.len()) else {
            return Err(ERR_R_OVERFLOW.into());
        };
        let n = prefix_len.wrapping_add(in_.len()).wrapping_add(suffix_len);
        if in_.len().wrapping_add(prefix_len) < in_.len() || n < in_.len().wrapping_add(prefix_len) {
            return Err(SSL_R_RECORD_TOO_LARGE.into());
        }
        if out.len() < n {
            return Err(SSL_R_BUFFER_TOO_SMALL.into());
        }
        self.do_seal_record(&mut out[..n], typ, in_)?;
        Ok(n)
    }

    pub(super) fn process_alert(
        &mut self,
        out_alert: &mut u8,
        in_: &[u8],
    ) -> (OpenRecordResult, Result<(), Error>) {
        let &[alert_level, alert_descr] = in_ else {
            *out_alert = SSL_AD_DECODE_ERROR;
            return (OpenRecordError, Err(fail(*out_alert, SSL_R_BAD_ALERT)));
        };
        if alert_level == ALERT_WARNING {
            if alert_descr == SSL_AD_CLOSE_NOTIFY {
                self.read_shutdown = SHUTDOWN_CLOSE_NOTIFY;
                return (OpenRecordCloseNotify, Err(Error::Eof));
            }
            if self.hs.as_ref().is_none_or(|hs| !hs.is_early_version)
                && self.version >= TLS13
                && alert_descr != SSL_AD_USER_CANCELLED
            {
                *out_alert = SSL_AD_DECODE_ERROR;
                return (OpenRecordError, Err(fail(*out_alert, SSL_R_BAD_ALERT)));
            }
            self.warning_alert_count += 1;
            if self.warning_alert_count > MAX_WARNING_ALERTS {
                *out_alert = SSL_AD_UNEXPECTED_MESSAGE;
                return (OpenRecordError, Err(fail(*out_alert, SSL_R_TOO_MANY_WARNING_ALERTS)));
            }
            return (OpenRecordDiscard, Ok(()));
        }
        if alert_level == ALERT_FATAL {
            *out_alert = 0;
            let err = Reason(SSL_AD_REASON_OFFSET as i32 + alert_descr as i32);
            let err = AlertError { alert: alert_descr, remote: true, err: Box::new(err.into()) };
            return (OpenRecordError, Err(err.into()));
        }
        *out_alert = SSL_AD_ILLEGAL_PARAMETER;
        (OpenRecordError, Err(fail(*out_alert, SSL_R_UNKNOWN_ALERT_TYPE)))
    }

    /// SSL_max_seal_overhead. TLS 1.2 and later never split CBC records.
    pub(super) fn max_seal_overhead(&self) -> usize {
        let mut ret = RECORD_HEADER_LENGTH;
        ret += self.write_aead.max_overhead();
        if !self.write_aead.is_null() && self.version >= TLS13 {
            ret += 1;
        }
        ret
    }
}
