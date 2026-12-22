// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;

pub(super) fn check_duplicate_extensions(in_: CBS<'_>) -> bool {
    let mut in_ = in_;
    let mut types = Vec::new();
    while in_.len() > 0 {
        let mut typ = 0;
        let mut data = CBS::default();
        if !in_.get_u16(&mut typ) || !in_.get_u16_length_prefixed(&mut data) {
            return false;
        }
        types.push(typ);
    }
    types.sort_unstable();
    types.windows(2).all(|pair| pair[0] != pair[1])
}

pub(super) fn parse_flags_extension(
    in_: CBS<'_>,
    out_alert: &mut u8,
    allow_unknown: bool,
) -> Result<u32, Error> {
    let (mut in_, mut flags) = (in_, CBS::default());
    if !in_.get_u8_length_prefixed(&mut flags) || in_.len() != 0 || flags.len() == 0 {
        *out_alert = SSL_AD_DECODE_ERROR;
        return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
    }
    if flags.data()[flags.len() - 1] == 0 {
        *out_alert = SSL_AD_ILLEGAL_PARAMETER;
        return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
    }
    if !allow_unknown && flags.len() > 4 {
        *out_alert = SSL_AD_ILLEGAL_PARAMETER;
        return Err(fail(*out_alert, SSL_R_UNEXPECTED_EXTENSION));
    }
    let mut padded = [0; 4];
    let n = flags.len().min(padded.len());
    padded[..n].copy_from_slice(&flags.data()[..n]);
    Ok(u32::from_le_bytes(padded))
}

pub(super) fn parse_flags_extension_request(in_: CBS<'_>, out_alert: &mut u8) -> Result<u32, Error> {
    parse_flags_extension(in_, out_alert, true)
}

pub(super) fn is_valid_trust_anchor_list(ids: CBS<'_>) -> bool {
    let (mut ids, mut id) = (ids, CBS::default());
    while ids.len() > 0 {
        if !ids.get_u8_length_prefixed(&mut id) || id.len() == 0 {
            return false;
        }
    }
    true
}

pub(super) fn forbid_parse_server_hello(
    _: &mut Handshake,
    _: &mut Connection,
    out_alert: &mut u8,
    contents: Option<&mut CBS<'_>>,
) -> Result<(), Error> {
    if contents.is_some() {
        *out_alert = SSL_AD_UNSUPPORTED_EXTENSION;
        return Err(fail(*out_alert, SSL_R_UNEXPECTED_EXTENSION));
    }
    Ok(())
}

impl Handshake {
    pub(super) fn parse_renegotiation_info(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        if c.version >= TLS13 {
            if contents.is_some() {
                *out_alert = SSL_AD_ILLEGAL_PARAMETER;
                return Err(illegal_parameter("renegotiation_info in TLS 1.3"));
            }
            return Ok(());
        }
        if c.handshake_complete() && contents.is_some() != c.secure_renegotiation {
            *out_alert = SSL_AD_HANDSHAKE_FAILURE;
            return Err(fail(*out_alert, SSL_R_RENEGOTIATION_MISMATCH));
        }
        let Some(contents) = contents else {
            if !c.legacy_server_connect {
                *out_alert = SSL_AD_HANDSHAKE_FAILURE;
                return Err(fail(*out_alert, SSL_R_UNSAFE_LEGACY_RENEGOTIATION_DISABLED));
            }
            return Ok(());
        };
        let (mut binding, mut client, mut server) = (CBS::default(), CBS::default(), CBS::default());
        if !contents.get_u8_length_prefixed(&mut binding) || contents.len() != 0 {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(fail(*out_alert, SSL_R_RENEGOTIATION_ENCODING_ERR));
        }
        if !binding.get_bytes(&mut client, c.previous_client_finished.len())
            || !binding.get_bytes(&mut server, c.previous_server_finished.len())
            || binding.len() != 0
        {
            *out_alert = SSL_AD_HANDSHAKE_FAILURE;
            return Err(fail(*out_alert, SSL_R_RENEGOTIATION_MISMATCH));
        }
        let ok =
            client.mem_equal(&c.previous_client_finished) && server.mem_equal(&c.previous_server_finished);
        if !ok {
            *out_alert = SSL_AD_HANDSHAKE_FAILURE;
            return Err(fail(*out_alert, SSL_R_RENEGOTIATION_MISMATCH));
        }
        c.secure_renegotiation = true;
        Ok(())
    }

    pub(super) fn scan_server_hello_extensions(
        &mut self,
        c: &mut Connection,
        in_: CBS<'_>,
        out_alert: &mut u8,
    ) -> Result<(), Error> {
        let mut in_ = in_;
        if !check_duplicate_extensions(in_) {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(decode_error("malformed or duplicate extension"));
        }
        let mut alert;
        let mut received = 0u32;
        while in_.len() != 0 {
            let mut typ = 0;
            let mut ext = CBS::default();
            if !in_.get_u16(&mut typ) || !in_.get_u16_length_prefixed(&mut ext) {
                *out_alert = SSL_AD_DECODE_ERROR;
                return Err(decode_error("invalid extension list"));
            }
            let Some(i) = extension_find(typ) else {
                *out_alert = SSL_AD_UNSUPPORTED_EXTENSION;
                return Err(unexpected_extension(typ));
            };
            let extension = &EXTENSIONS[i];
            let parse_server_hello =
                extension.parse_server_hello.filter(|_| self.extensions_sent & (1 << i) != 0);
            let Some(parse_server_hello) = parse_server_hello else {
                *out_alert = SSL_AD_UNSUPPORTED_EXTENSION;
                return Err(unexpected_extension(typ));
            };
            received |= 1 << i;
            alert = SSL_AD_DECODE_ERROR;
            if let Err(err) = parse_server_hello(self, c, &mut alert, Some(&mut ext)) {
                *out_alert = alert;
                let msg = format!("error parsing extension {typ}: {err}: {SSL_R_ERROR_PARSING_EXTENSION}");
                return Err(Error::Wrapped { errs: vec![err, SSL_R_ERROR_PARSING_EXTENSION.into()], msg });
            }
        }
        for (i, extension) in EXTENSIONS.iter().enumerate() {
            if received & (1 << i) != 0 {
                continue;
            }
            if let Some(parse_server_hello) = extension.parse_server_hello {
                alert = SSL_AD_DECODE_ERROR;
                if let Err(err) = parse_server_hello(self, c, &mut alert, None) {
                    *out_alert = alert;
                    let msg =
                        format!("missing extension {}: {err}: {SSL_R_MISSING_EXTENSION}", extension.value);
                    return Err(Error::Wrapped { errs: vec![err, SSL_R_MISSING_EXTENSION.into()], msg });
                }
            }
        }
        Ok(())
    }

    pub(super) fn parse_server_hello_extensions(
        &mut self,
        c: &mut Connection,
        in_: CBS<'_>,
    ) -> Result<(), Error> {
        let mut alert = SSL_AD_DECODE_ERROR;
        if let Err(err) = self.scan_server_hello_extensions(c, in_, &mut alert) {
            c.send_alert(ALERT_FATAL, alert);
            return Err(err);
        }
        self.check_server_hello_extensions(c)
    }

    pub(super) fn check_server_hello_extensions(&mut self, c: &mut Connection) -> Result<(), Error> {
        if self.new_session.as_ref().is_some_and(|session| session.has_application_settings) {
            if c.alpn.is_empty() {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_NEGOTIATED_ALPS_WITHOUT_ALPN));
            }
            let settings = self.get_local_application_settings(c, &c.alpn).map(<[u8]>::to_vec);
            let Some(settings) = settings else {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_INVALID_ALPN_PROTOCOL));
            };
            self.new_session_mut().local_application_settings = settings;
        }
        Ok(())
    }

    pub(super) fn record_handshake_hashes_for_channel_id(&mut self, c: &Connection) -> bool {
        if c.session.is_some() {
            return false;
        }
        let hash = self.transcript.get_hash();
        let ok = hash.is_some();
        self.new_session_mut().original_handshake_hash = hash.unwrap_or_default();
        ok
    }
}

pub(super) fn is_sct_list_valid(contents: CBS<'_>) -> bool {
    let mut contents = contents;
    let (mut list, mut sct) = (CBS::default(), CBS::default());
    if !contents.get_u16_length_prefixed(&mut list) || contents.len() != 0 || list.len() == 0 {
        return false;
    }
    while list.len() > 0 {
        if !list.get_u16_length_prefixed(&mut sct) || sct.len() == 0 {
            return false;
        }
    }
    true
}
