// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

impl Handshake {
    pub(super) fn ext_psk_key_exchange_modes_add_client_hello(
        &mut self,
        _: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        if self.max_version < TLS13 {
            return true;
        }
        let out = out_compressible.unwrap_or(out);
        let (mut contents, mut modes) = (CBB::default(), CBB::default());
        out.add_u16(EXT_PSK_KEY_EXCHANGE_MODES)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_u8_length_prefixed(&mut modes)
            && modes.add_u8(1) // SSL_PSK_DHE_KE
            && out.flush()
    }

    pub(super) fn ext_early_data_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        if c.used_hello_retry_request || !self.early_data_offered {
            return true;
        }
        let out = out_compressible.unwrap_or(out);
        out.add_u16(EXT_EARLY_DATA) && out.add_u16(0) && out.flush()
    }

    pub(super) fn ext_early_data_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            if self.early_data_offered && !c.used_hello_retry_request {
                if c.session_reused {
                    c.early_data_reason = EarlyDataPeerDeclined;
                } else {
                    c.early_data_reason = EarlyDataSessionNotResumed;
                }
            }
            return Ok(());
        };
        if contents.len() != 0 {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(decode_error("invalid early_data response"));
        }
        if !c.session_reused {
            *out_alert = SSL_AD_UNSUPPORTED_EXTENSION;
            return Err(unexpected_extension(EXT_EARLY_DATA));
        }
        c.early_data_reason = EarlyDataAccepted;
        c.early_data_accepted = true;
        Ok(())
    }

    pub(super) fn ext_key_share_add_client_hello(
        &mut self,
        _: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        if self.max_version < TLS13 {
            return true;
        }
        let out = out_compressible.unwrap_or(out);
        let (mut contents, mut key_shares) = (CBB::default(), CBB::default());
        out.add_u16(EXT_KEY_SHARE)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_u16_length_prefixed(&mut key_shares)
            && key_shares.add_bytes(&self.key_share_bytes)
            && out.flush()
    }

    pub(super) fn ext_supported_versions_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        typ: ClientHelloType,
    ) -> bool {
        if self.max_version <= TLS12 {
            return true;
        }
        let mut out = out;
        if self.min_version >= TLS13 {
            out = out_compressible.unwrap_or(out);
        }
        let (mut contents, mut versions) = (CBB::default(), CBB::default());
        if !out.add_u16(EXT_SUPPORTED_VERSIONS)
            || !out.add_u16_length_prefixed(&mut contents)
            || !contents.add_u8_length_prefixed(&mut versions)
        {
            return false;
        }
        if c.ctx().grease_enabled && !versions.add_u16(self.grease_value(GREASE_VERSION)) {
            return false;
        }
        let mut extra_min_version = 0;
        if typ == ClientHelloInner {
            extra_min_version = TLS13;
        }
        self.add_supported_versions(&mut versions, extra_min_version) && out.flush()
    }

    pub(super) fn ext_cookie_add_client_hello(
        &mut self,
        _: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        if self.cookie.is_empty() {
            return true;
        }
        let out = out_compressible.unwrap_or(out);
        let (mut contents, mut cookie) = (CBB::default(), CBB::default());
        out.add_u16(EXT_COOKIE)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_u16_length_prefixed(&mut cookie)
            && cookie.add_bytes(&self.cookie)
            && out.flush()
    }

    pub(super) fn ext_quic_transport_params_add_client_hello_impl(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        legacy: bool,
    ) -> bool {
        let quic_transport_params = &c.handshake_config().quic_transport_params;
        if quic_transport_params.is_empty() && !c.is_quic() {
            return true;
        }
        if quic_transport_params.is_empty() || !c.is_quic() {
            self.handshake_err = Some(SSL_R_QUIC_TRANSPORT_PARAMETERS_MISCONFIGURED.into());
            return false;
        }
        // The proxy uses the final RFC 9001 codepoint.
        if legacy {
            return true;
        }
        let mut contents = CBB::default();
        out.add_u16(EXT_QUIC_TRANSPORT_PARAMETERS)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_bytes(quic_transport_params)
            && out.flush()
    }

    pub(super) fn ext_quic_transport_params_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        self.ext_quic_transport_params_add_client_hello_impl(c, out_compressible.unwrap_or(out), false)
    }

    pub(super) fn ext_quic_transport_params_add_client_hello_legacy(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        self.ext_quic_transport_params_add_client_hello_impl(c, out_compressible.unwrap_or(out), true)
    }

    pub(super) fn ext_quic_transport_params_parse_server_hello_impl(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
        legacy: bool,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            if legacy {
                return Ok(());
            }
            if !c.is_quic() {
                return Ok(());
            }
            // scan_server_hello_extensions queues SSL_R_MISSING_EXTENSION.
            *out_alert = SSL_AD_MISSING_EXTENSION;
            return Err(fail(*out_alert, Error::new("missing QUIC transport parameters")));
        };
        c.peer_params = contents.data().to_vec();
        Ok(())
    }

    pub(super) fn ext_quic_transport_params_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        self.ext_quic_transport_params_parse_server_hello_impl(c, out_alert, contents, false)
    }

    pub(super) fn ext_quic_transport_params_parse_server_hello_legacy(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        self.ext_quic_transport_params_parse_server_hello_impl(c, out_alert, contents, true)
    }
}
