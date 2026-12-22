// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/handshake.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::mem;

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::internal::rand_bytes;

pub(super) fn new_handshake(c: &Connection) -> Result<Handshake, Error> {
    let mut h = Handshake { wait: HsOK, ..Default::default() };
    rand_bytes(&mut h.grease_seed);
    h.transcript.init();
    if c.config.is_none() {
        return Err(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED.into());
    }
    Ok(h)
}

/// Go's `fmt.Errorf("%w: ...", reason, ...)`.
fn wrap_reason(reason: Reason, detail: String) -> Error {
    Error::Wrapped { msg: format!("{reason}: {detail}"), errs: vec![reason.into()] }
}

impl Connection {
    pub(super) fn check_message_type(&mut self, msg: &Message, want: u8) -> Result<(), Error> {
        if msg.typ != want {
            let detail = format!("got type {}, wanted type {want}", msg.typ);
            let err = wrap_reason(SSL_R_UNEXPECTED_MESSAGE, detail);
            return Err(self.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, err));
        }
        Ok(())
    }

    /// This looks at `self.hs`. Only the record layer calls it, never a handshake method.
    pub(super) fn max_handshake_message_len(&self) -> usize {
        const MAX_MESSAGE_LEN: usize = 16384;
        if self.in_init() {
            return MAX_MESSAGE_LEN.max(MAX_CERT_LIST);
        }
        if self.version < TLS13 {
            return 0;
        }
        MAX_MESSAGE_LEN.max(MAX_CERT_LIST)
    }
}

#[derive(Default)]
pub(super) struct Extension<'a> {
    pub(super) typ: u16,
    pub(super) allowed: bool,
    pub(super) present: bool,
    pub(super) data: CBS<'a>,
    /// Start of data relative to the extension block.
    pub(super) offset: usize,
}

pub(super) fn want_extension<'a>(typ: u16) -> Extension<'a> {
    Extension { typ, allowed: true, ..Default::default() }
}

pub(super) fn unexpected_extension(typ: u16) -> Error {
    fail(SSL_AD_UNSUPPORTED_EXTENSION, wrap_reason(SSL_R_UNEXPECTED_EXTENSION, format!("extension {typ}")))
}

pub(super) fn parse_extensions<'a>(
    in_: CBS<'a>,
    out_alert: &mut u8,
    ignore_unknown: bool,
    extensions: &mut [&mut Extension<'a>],
) -> Result<(), Error> {
    let mut in_ = in_;
    let total = in_.len();
    for ext in extensions.iter_mut() {
        ext.present = false;
        ext.data = CBS::default();
    }
    while in_.len() > 0 {
        let mut typ = 0;
        let mut data = CBS::default();
        if !in_.get_u16(&mut typ) || !in_.get_u16_length_prefixed(&mut data) {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(fail(*out_alert, SSL_R_PARSE_TLSEXT));
        }
        let Some(found) = extensions.iter_mut().find(|ext| typ == ext.typ && ext.allowed) else {
            if ignore_unknown {
                continue;
            }
            *out_alert = SSL_AD_UNSUPPORTED_EXTENSION;
            return Err(unexpected_extension(typ));
        };
        if found.present {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(fail(*out_alert, SSL_R_DUPLICATE_EXTENSION));
        }
        found.present = true;
        found.data = data;
        found.offset = total - in_.len() - data.len();
    }
    Ok(())
}

impl Handshake {
    pub(super) fn hash_message(&mut self, msg: &Message) -> bool {
        self.transcript.update(&msg.raw)
    }

    pub(super) fn get_finished(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadMessage);
        };
        c.check_message_type(&msg, MT_FINISHED)?;

        let session = self.session(c).expect("TLS: missing session");
        let Some(finished) = self.transcript.get_finished_mac(&session.secret, true) else {
            return Err(ERR_R_INTERNAL_ERROR.into());
        };
        if !self.hash_message(&msg) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        if !msg.body().mem_equal(&finished) {
            return Err(c.send_fatal(SSL_AD_DECRYPT_ERROR, SSL_R_DIGEST_CHECK_FAILED));
        }

        c.previous_server_finished = finished;

        if c.has_unprocessed_handshake_data() {
            return Err(c.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_EXCESS_HANDSHAKE_DATA));
        }

        c.next_message(Some(self));
        Ok(HsOK)
    }

    pub(super) fn send_finished(&mut self, c: &mut Connection) -> Result<(), Error> {
        let session = self.session(c).expect("TLS: missing session");
        let Some(finished) = self.transcript.get_finished_mac(&session.secret, false) else {
            return Err(ERR_R_INTERNAL_ERROR.into());
        };
        c.previous_client_finished = finished;

        let (mut cbb, mut body) = (CBB::default(), CBB::default());
        if !init_message(&mut cbb, &mut body, MT_FINISHED) || !body.add_bytes(&c.previous_client_finished) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        c.finish_and_add_message(Some(self), &mut cbb)
    }

    pub(super) fn send_tls12_certificate(&mut self, c: &mut Connection) -> Result<(), Error> {
        let (mut cbb, mut body, mut certs) = (CBB::default(), CBB::default(), CBB::default());
        if !init_message(&mut cbb, &mut body, MT_CERTIFICATE) || !body.add_u24_length_prefixed(&mut certs) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        // No client credential has been installed.
        c.finish_and_add_message(Some(self), &mut cbb)
    }

    pub(super) fn session<'a>(&'a self, c: &'a Connection) -> Option<&'a Session> {
        self.new_session.as_ref().or(c.session.as_deref())
    }
}

impl Connection {
    /// Runs the handshake until it finishes, fails or has to wait. The result is Go's
    /// `earlyReturn`.
    ///
    /// The handshake is only taken out of the connection while `handshake_func` runs, as the
    /// record layer looks at `self.hs`.
    pub(super) fn run_handshake(&mut self) -> Result<bool, Error> {
        loop {
            let h = self.hs.as_mut().expect("TLS: missing handshake");
            let wait = h.wait;
            match wait {
                HsError => {
                    let err = h.handshake_err.clone();
                    return Err(err.unwrap_or(ERR_R_INTERNAL_ERROR.into()));
                }
                HsFlush => self.flush()?,
                HsReadServerHello | HsReadMessage | HsReadChangeCipherSpec => {
                    if self.is_quic() {
                        self.hs.as_mut().expect("TLS: missing handshake").wait = HsOK;
                        return Err(ErrWantRead.into());
                    }
                    let mut read_buffer = mem::take(&mut self.read_buffer);
                    let (consumed, ret, alert, mut result) = if wait == HsReadChangeCipherSpec {
                        self.ssl_open_change_cipher_spec(read_buffer.data_mut())
                    } else {
                        self.ssl_open_handshake(read_buffer.data_mut())
                    };
                    self.read_buffer = read_buffer;
                    if ret == OpenRecordError && wait == HsReadServerHello {
                        if let Err(Error::Alert(alert)) = &mut result {
                            if alert.remote && alert.alert == SSL_AD_HANDSHAKE_FAILURE {
                                let reason = SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO;
                                *alert.err = errors_join((*alert.err).clone(), reason);
                            }
                        }
                    }
                    match self.handle_open_record(ret, consumed, alert, result) {
                        Ok(false) => {}
                        Ok(true) => continue,
                        Err(Error::Eof) => {
                            // SSL_get_error distinguishes SSL_ERROR_ZERO_RETURN from a BIO EOF.
                            if self.read_shutdown == SHUTDOWN_CLOSE_NOTIFY {
                                return Err(Error::Alert(AlertError {
                                    remote: true,
                                    alert: SSL_AD_CLOSE_NOTIFY,
                                    err: Box::new(Error::UnexpectedEof),
                                }));
                            }
                            return Err(Error::UnexpectedEof);
                        }
                        Err(err) => return Err(err),
                    }
                    self.read_buffer.discard_consumed();
                }
                HsX509Lookup => {
                    h.wait = HsOK;
                    return Err(ErrWantX509Lookup.into());
                }
                HsCertificateVerify => {
                    h.wait = HsOK;
                    return Err(ErrWantCertificateVerify.into());
                }
                HsEarlyDataRejected => return Err(ErrEarlyDataRejected.into()),
                HsEarlyReturn => {
                    h.wait = HsOK;
                    return Ok(true);
                }
                HsOK => {}
            }
            let handshake_func = self.handshake_func.expect("TLS: missing handshake function");
            let mut h = self.hs.take().expect("TLS: missing handshake");
            let result = handshake_func(&mut h, self);
            match &result {
                Ok(wait) => h.wait = *wait,
                Err(err) => {
                    h.wait = HsError;
                    h.handshake_err = Some(err.clone());
                }
            }
            self.hs = Some(h);
            if result? == HsOK {
                return Ok(false);
            }
        }
    }
}
