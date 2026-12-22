// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

impl Handshake {
    pub(super) fn ext_sni_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        _: Option<&mut CBB>,
        typ: ClientHelloType,
    ) -> bool {
        let mut hostname = &c.hostname;
        if typ == ClientHelloOuter {
            hostname = &self.selected_ech_config.as_ref().expect("TLS: missing ECHConfig").public_name;
        } else if c.hostname.is_empty() {
            return true;
        }
        let (mut contents, mut server_name_list) = (CBB::default(), CBB::default());
        let mut name = CBB::default();
        out.add_u16(EXT_SERVER_NAME)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_u16_length_prefixed(&mut server_name_list)
            && server_name_list.add_u8(0)
            && server_name_list.add_u16_length_prefixed(&mut name)
            && name.add_bytes(hostname.as_bytes())
            && out.flush()
    }

    pub(super) fn ext_sni_parse_server_hello(
        &mut self,
        _: &mut Connection,
        _: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        if contents.is_none_or(|contents| contents.len() == 0) {
            return Ok(());
        }
        Err(decode_error("invalid SNI response"))
    }

    pub(super) fn ext_ech_add_client_hello(
        &mut self,
        _: &Connection,
        out: &mut CBB,
        _: Option<&mut CBB>,
        typ: ClientHelloType,
    ) -> bool {
        if typ == ClientHelloInner {
            return out.add_u16(EXT_ECH) && out.add_u16(1) && out.add_u8(ECH_CLIENT_INNER);
        }
        if self.ech_client_outer.is_empty() {
            return true;
        }
        let mut ech_body = CBB::default();
        out.add_u16(EXT_ECH)
            && out.add_u16_length_prefixed(&mut ech_body)
            && ech_body.add_u8(ECH_CLIENT_OUTER)
            && ech_body.add_bytes(&self.ech_client_outer)
            && out.flush()
    }

    pub(super) fn ext_ech_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            return Ok(());
        };
        if c.version < TLS13 || c.ech_status == EchAccepted {
            *out_alert = SSL_AD_UNSUPPORTED_EXTENSION;
            return Err(unexpected_extension(EXT_ECH));
        }
        match is_valid_ech_config_list(*contents) {
            Ok(true) => {}
            Ok(false) => {
                *out_alert = SSL_AD_DECODE_ERROR;
                return Err(decode_error("invalid ECH retry configs"));
            }
            Err(err) => {
                *out_alert = SSL_AD_DECODE_ERROR;
                return Err(fail(*out_alert, err));
            }
        }
        if c.ech_status == EchRejected {
            self.ech_retry_configs = contents.data().to_vec();
        }
        Ok(())
    }

    pub(super) fn ext_ri_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        _: Option<&mut CBB>,
        typ: ClientHelloType,
    ) -> bool {
        if self.min_version >= TLS13 || typ == ClientHelloInner {
            return true;
        }
        let (mut contents, mut prev_finished) = (CBB::default(), CBB::default());
        out.add_u16(EXT_RENEGOTIATE)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_u8_length_prefixed(&mut prev_finished)
            && prev_finished.add_bytes(&c.previous_client_finished)
            && out.flush()
    }

    pub(super) fn ext_ems_add_client_hello(
        &mut self,
        _: &Connection,
        out: &mut CBB,
        _: Option<&mut CBB>,
        typ: ClientHelloType,
    ) -> bool {
        if self.min_version >= TLS13 || typ == ClientHelloInner {
            return true;
        }
        out.add_u16(EXT_EXTENDED_MASTER_SECRET) && out.add_u16(0)
    }

    pub(super) fn ext_ems_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        if let Some(contents) = contents {
            if c.version >= TLS13 || contents.len() != 0 {
                return Err(decode_error("invalid extended master secret extension"));
            }
            self.extended_master_secret = true;
        }
        let established = c.established.as_ref();
        if established.is_some_and(|session| self.extended_master_secret != session.extended_master_secret) {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(fail(*out_alert, SSL_R_RENEGOTIATION_EMS_MISMATCH));
        }
        Ok(())
    }

    pub(super) fn ext_ticket_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        _: Option<&mut CBB>,
        typ: ClientHelloType,
    ) -> bool {
        if self.min_version >= TLS13 || typ == ClientHelloInner {
            return true;
        }
        let mut ticket: &[u8] = &[];
        if let Some(session) = &c.session {
            if !c.handshake_complete() && session.session_type() == SessionTicket {
                ticket = &session.ticket;
            }
        }
        let mut ticket_cbb = CBB::default();
        out.add_u16(EXT_SESSION_TICKET)
            && out.add_u16_length_prefixed(&mut ticket_cbb)
            && ticket_cbb.add_bytes(ticket)
            && out.flush()
    }

    pub(super) fn ext_ticket_parse_server_hello(
        &mut self,
        c: &mut Connection,
        _: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            return Ok(());
        };
        if c.version >= TLS13 {
            return Err(decode_error("invalid session ticket extension"));
        }
        if contents.len() != 0 {
            return Err(decode_error("invalid session ticket extension"));
        }
        self.ticket_expected = true;
        Ok(())
    }

    pub(super) fn ext_supported_groups_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        let out = out_compressible.unwrap_or(out);
        let (mut contents, mut groups) = (CBB::default(), CBB::default());
        if !out.add_u16(EXT_SUPPORTED_GROUPS)
            || !out.add_u16_length_prefixed(&mut contents)
            || !contents.add_u16_length_prefixed(&mut groups)
        {
            return false;
        }
        if c.ctx().grease_enabled && !groups.add_u16(self.grease_value(GREASE_GROUP)) {
            return false;
        }
        for &group in &c.handshake_config().groups {
            if is_post_quantum_group(group) && self.max_version < TLS13 {
                continue;
            }
            if !groups.add_u16(group) {
                return false;
            }
        }
        out.flush()
    }

    pub(super) fn ext_supported_groups_parse_server_hello(
        &mut self,
        _: &mut Connection,
        _: &mut u8,
        _: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        // As in ext_supported_groups_parse_serverhello, ignore the server's hint.
        Ok(())
    }

    pub(super) fn ext_ec_point_add_client_hello(
        &mut self,
        _: &Connection,
        out: &mut CBB,
        _: Option<&mut CBB>,
        typ: ClientHelloType,
    ) -> bool {
        if self.min_version >= TLS13 || typ == ClientHelloInner {
            return true;
        }
        ext_ec_point_add_extension(out)
    }

    pub(super) fn ext_ec_point_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            return Ok(());
        };
        if c.version >= TLS13 {
            return Err(decode_error("invalid EC point format list"));
        }
        let mut formats = CBS::default();
        if !contents.get_u8_length_prefixed(&mut formats) || contents.len() != 0 {
            return Err(decode_error("invalid EC point format list"));
        }
        if !formats.data().contains(&0) {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(illegal_parameter("missing uncompressed point format"));
        }
        Ok(())
    }
}

pub(super) fn ext_ec_point_add_extension(out: &mut CBB) -> bool {
    let (mut contents, mut formats) = (CBB::default(), CBB::default());
    out.add_u16(EXT_EC_POINT_FORMATS)
        && out.add_u16_length_prefixed(&mut contents)
        && contents.add_u8_length_prefixed(&mut formats)
        && formats.add_u8(0)
        && out.flush()
}
