// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

impl Handshake {
    pub(super) fn ext_alpn_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        let proto_list_bytes = &c.handshake_config().alpn_client_proto_list;
        if proto_list_bytes.is_empty() && c.is_quic() {
            self.handshake_err = Some(SSL_R_NO_APPLICATION_PROTOCOL.into());
            return false;
        }
        if proto_list_bytes.is_empty() || c.handshake_complete() {
            return true;
        }
        let out = out_compressible.unwrap_or(out);
        let (mut contents, mut proto_list) = (CBB::default(), CBB::default());
        out.add_u16(EXT_ALPN)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_u16_length_prefixed(&mut proto_list)
            && proto_list.add_bytes(proto_list_bytes)
            && out.flush()
    }

    pub(super) fn ext_alpn_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            if c.is_quic() {
                *out_alert = SSL_AD_NO_APPLICATION_PROTOCOL;
                return Err(fail(*out_alert, SSL_R_NO_APPLICATION_PROTOCOL));
            }
            return Ok(());
        };
        let (mut list, mut protocol) = (CBS::default(), CBS::default());
        if !contents.get_u16_length_prefixed(&mut list)
            || contents.len() != 0
            || !list.get_u8_length_prefixed(&mut protocol)
            || protocol.len() == 0
            || list.len() != 0
        {
            return Err(decode_error("invalid ALPN response"));
        }
        if !self.is_alpn_protocol_allowed(c, protocol.data()) {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(fail(*out_alert, SSL_R_INVALID_ALPN_PROTOCOL));
        }
        c.alpn = String::from_utf8_lossy(protocol.data()).into_owned();
        Ok(())
    }

    pub(super) fn is_alpn_protocol_allowed(&self, c: &Connection, protocol: &[u8]) -> bool {
        let list = &c.handshake_config().alpn_client_proto_list;
        if list.is_empty() {
            return false;
        }
        alpn_list_contains_protocol(list, protocol)
    }

    pub(super) fn get_local_application_settings<'a>(
        &self,
        c: &'a Connection,
        protocol: &str,
    ) -> Option<&'a [u8]> {
        let config = c.handshake_config().alps_configs.iter().find(|config| protocol == config.protocol)?;
        Some(&config.settings)
    }

    pub(super) fn ext_alps_add_client_hello_impl(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        use_new_codepoint: bool,
    ) -> bool {
        let config = c.handshake_config();
        if self.max_version < TLS13
            || config.alpn_client_proto_list.is_empty()
            || config.alps_configs.is_empty()
            || c.handshake_complete()
        {
            return true;
        }
        if use_new_codepoint != config.use_new_alps_codepoint {
            return true;
        }
        let mut typ = EXT_ALPS_OLD;
        if config.use_new_alps_codepoint {
            typ = EXT_ALPS;
        }
        let (mut contents, mut list, mut proto) = (CBB::default(), CBB::default(), CBB::default());
        if !out.add_u16(typ)
            || !out.add_u16_length_prefixed(&mut contents)
            || !contents.add_u16_length_prefixed(&mut list)
        {
            return false;
        }
        for config in &config.alps_configs {
            if !list.add_u8_length_prefixed(&mut proto) || !proto.add_bytes(config.protocol.as_bytes()) {
                return false;
            }
        }
        out.flush()
    }

    pub(super) fn ext_alps_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        self.ext_alps_add_client_hello_impl(c, out_compressible.unwrap_or(out), true)
    }

    pub(super) fn ext_alps_add_client_hello_old(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        self.ext_alps_add_client_hello_impl(c, out_compressible.unwrap_or(out), false)
    }

    pub(super) fn ext_alps_parse_server_hello_impl(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
        typ: u16,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            return Ok(());
        };
        if c.version < TLS13 {
            *out_alert = SSL_AD_UNSUPPORTED_EXTENSION;
            return Err(unexpected_extension(typ));
        }
        let new_session = self.new_session_mut();
        new_session.peer_application_settings = contents.data().to_vec();
        new_session.has_application_settings = true;
        Ok(())
    }

    pub(super) fn ext_alps_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        self.ext_alps_parse_server_hello_impl(c, out_alert, contents, EXT_ALPS)
    }

    pub(super) fn ext_alps_parse_server_hello_old(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        self.ext_alps_parse_server_hello_impl(c, out_alert, contents, EXT_ALPS_OLD)
    }
}

pub(super) fn is_valid_alpn_list(in_: &[u8]) -> bool {
    let mut list = CBS::new(in_);
    if list.len() == 0 {
        return false;
    }
    while list.len() > 0 {
        let mut name = CBS::default();
        if !list.get_u8_length_prefixed(&mut name) || name.len() == 0 {
            return false;
        }
    }
    true
}

pub(super) fn alpn_list_contains_protocol(list: &[u8], protocol: &[u8]) -> bool {
    let mut in_ = CBS::new(list);
    let mut candidate = CBS::default();
    while in_.len() > 0 {
        if !in_.get_u8_length_prefixed(&mut candidate) {
            return false;
        }
        if candidate.data() == protocol {
            return true;
        }
    }
    false
}
