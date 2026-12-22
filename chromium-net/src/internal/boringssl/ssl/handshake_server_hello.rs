// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/handshake_client.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;

pub(super) fn parse_server_version(
    out_alert: &mut u8,
    server_hello: &ParsedServerHello<'_>,
) -> Result<u16, Error> {
    if server_hello.legacy_version != TLS12 {
        return Ok(server_hello.legacy_version);
    }

    let mut supported_versions = want_extension(EXT_SUPPORTED_VERSIONS);
    parse_extensions(server_hello.extensions, out_alert, true, &mut [&mut supported_versions])?;
    if !supported_versions.present {
        return Ok(server_hello.legacy_version);
    }

    let mut version = 0;
    if !supported_versions.data.get_u16(&mut version) || supported_versions.data.len() != 0 {
        *out_alert = SSL_AD_DECODE_ERROR;
        return Err(decode_error("invalid supported_versions"));
    }
    Ok(version)
}

/// Borrows from the message, not from the connection.
#[derive(Clone, Copy, Default)]
pub(super) struct ParsedServerHello<'a> {
    pub(super) raw: &'a [u8],
    pub(super) legacy_version: u16,
    pub(super) random: CBS<'a>,
    pub(super) session_id: CBS<'a>,
    pub(super) cipher_suite: u16,
    pub(super) compression_method: u8,
    pub(super) extensions: CBS<'a>,
}

pub(super) fn parse_server_hello<'a>(
    out_alert: &mut u8,
    msg: &'a Message,
) -> Result<ParsedServerHello<'a>, Error> {
    let mut out = ParsedServerHello::default();
    if msg.typ != MT_SERVER_HELLO {
        *out_alert = SSL_AD_UNEXPECTED_MESSAGE;
        return Err(fail(*out_alert, SSL_R_UNEXPECTED_MESSAGE));
    }
    out.raw = &msg.raw;
    let mut body = msg.body();
    if !body.get_u16(&mut out.legacy_version)
        || !body.get_bytes(&mut out.random, 32)
        || !body.get_u8_length_prefixed(&mut out.session_id)
        || out.session_id.len() > MAX_SESSION_ID_LENGTH
        || !body.get_u16(&mut out.cipher_suite)
        || !body.get_u8(&mut out.compression_method)
    {
        *out_alert = SSL_AD_DECODE_ERROR;
        return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
    }

    if (body.len() != 0 && !body.get_u16_length_prefixed(&mut out.extensions)) || body.len() != 0 {
        *out_alert = SSL_AD_DECODE_ERROR;
        return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
    }

    Ok(out)
}

impl Handshake {
    pub(super) fn do_read_server_hello(&mut self, c: &mut Connection) -> Result<HsWait, Error> {
        let Some(msg) = c.get_message() else {
            return Ok(HsReadServerHello);
        };

        let mut alert = SSL_AD_DECODE_ERROR;
        let parsed = parse_server_hello(&mut alert, &msg)
            .and_then(|server_hello| Ok((server_hello, parse_server_version(&mut alert, &server_hello)?)));
        let (server_hello, server_version) = match parsed {
            Ok(parsed) => parsed,
            Err(err) => {
                c.send_alert(ALERT_FATAL, alert);
                return Err(err);
            }
        };

        if !self.supports_version(server_version) {
            return Err(c.send_fatal(SSL_AD_PROTOCOL_VERSION, SSL_R_UNSUPPORTED_PROTOCOL));
        }

        if !c.handshake_complete() {
            c.version = server_version;
            self.is_early_version = false;
        } else if server_version != c.version {
            return Err(c.send_fatal(SSL_AD_PROTOCOL_VERSION, SSL_R_WRONG_SSL_VERSION));
        }

        if self.early_data_offered
            && c.version != self.early_session.as_ref().expect("TLS: missing early session").version
        {
            c.can_early_write = false;
            return Err(c.send_fatal(SSL_AD_PROTOCOL_VERSION, SSL_R_WRONG_VERSION_ON_EARLY_DATA));
        }

        if c.version >= TLS13 {
            self.state = StateTLS13;
            return Ok(HsOK);
        }

        self.key_shares = Vec::new();
        self.pre_shared_keys = Vec::new();
        self.done_writing_client_hello();

        if self.selected_ech_config.is_some() {
            c.ech_status = EchRejected;
        }
        c.server_random.copy_from_slice(server_hello.random.data());

        if !c.handshake_complete() && self.max_version >= TLS13 {
            let suffix = &c.server_random[c.server_random.len() - TLS13_DOWNGRADE_RANDOM.len()..];
            if suffix == TLS12_DOWNGRADE_RANDOM
                || suffix == TLS13_DOWNGRADE_RANDOM
                || suffix == JDK11_DOWNGRADE_RANDOM
            {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_TLS13_DOWNGRADE));
            }
        }

        let cipher = get_cipher_by_value(server_hello.cipher_suite);
        let (mask_a, mask_k) = self.get_client_disabled();
        let Some(cipher) = cipher.filter(|cipher| {
            !(cipher.mkey & mask_k != 0
                || cipher.auth & mask_a != 0
                || cipher.min_version() > c.version
                || cipher.max_version() < c.version
                || !c.handshake_config().cipher_list.contains(server_hello.cipher_suite))
        }) else {
            return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_WRONG_CIPHER_RETURNED));
        };
        self.new_cipher = Some(cipher);

        if !self.session_id.is_empty() && server_hello.session_id.mem_equal(&self.session_id) {
            let Some(session) = c.session.clone().filter(|_| c.ech_status != EchRejected) else {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_SERVER_ECHOED_INVALID_SESSION_ID));
            };
            if session.version != c.version {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_OLD_SESSION_VERSION_NOT_RETURNED));
            }
            if session.suite != self.new_cipher {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_OLD_SESSION_CIPHER_NOT_RETURNED));
            }
            // The client and its cached sessions both use an empty session ID context.
            c.session_reused = true;
        } else {
            c.set_session_internal(None);
            self.get_new_session(c);
            let new_session = self.new_session_mut();
            new_session.session_id = server_hello.session_id.data().to_vec();
            new_session.suite = Some(cipher);
        }

        if !self.transcript.init_hash(cipher) || !self.hash_message(&msg) {
            return Err(c.send_fatal(SSL_AD_INTERNAL_ERROR, ERR_R_INTERNAL_ERROR));
        }
        if c.session.is_some() || !cipher.uses_certificate_auth() {
            self.transcript.free_buffer();
        }

        if server_hello.compression_method != 0 {
            return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_UNSUPPORTED_COMPRESSION_ALGORITHM));
        }

        if let Err(err) = self.parse_server_hello_extensions(c, server_hello.extensions) {
            return Err(errors_join(err, SSL_R_PARSE_TLSEXT));
        }

        if let Some(session) = &c.session {
            if self.extended_master_secret != session.extended_master_secret {
                if session.extended_master_secret {
                    let reason = SSL_R_RESUMED_EMS_SESSION_WITHOUT_EMS_EXTENSION;
                    return Err(c.send_fatal(SSL_AD_HANDSHAKE_FAILURE, reason));
                }
                let reason = SSL_R_RESUMED_NON_EMS_SESSION_WITH_EMS_EXTENSION;
                return Err(c.send_fatal(SSL_AD_HANDSHAKE_FAILURE, reason));
            }
        }

        c.next_message(Some(self));

        if c.session.is_some() {
            if c.ctx().reverify_on_resume && cipher.uses_certificate_auth() {
                self.state = StateReverifyServerCertificate;
            } else {
                self.state = StateReadSessionTicket;
            }
            return Ok(HsOK);
        }
        self.state = StateReadServerCertificate;
        Ok(HsOK)
    }
}
