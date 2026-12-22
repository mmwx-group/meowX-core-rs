// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

pub(super) const STATUS_TYPE_OCSP: u8 = 1;

impl Handshake {
    pub(super) fn ext_sig_algs_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        if self.max_version < TLS12 {
            return true;
        }
        let out = out_compressible.unwrap_or(out);
        let (mut contents, mut sig_algs) = (CBB::default(), CBB::default());
        if !out.add_u16(EXT_SIGNATURE_ALGORITHMS)
            || !out.add_u16_length_prefixed(&mut contents)
            || !contents.add_u16_length_prefixed(&mut sig_algs)
        {
            return false;
        }
        if c.ctx().grease_sig_algs && !sig_algs.add_u16(self.grease_value(GREASE_SIGNATURE_ALGORITHM)) {
            return false;
        }
        self.add_verify_sig_algs(c, &mut sig_algs) && out.flush()
    }

    pub(super) fn ext_ocsp_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        if !c.handshake_config().enable_ocsp {
            return true;
        }
        let out = out_compressible.unwrap_or(out);
        let mut contents = CBB::default();
        out.add_u16(EXT_STATUS_REQUEST)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_u8(STATUS_TYPE_OCSP)
            && contents.add_u16(0)
            && contents.add_u16(0)
            && out.flush()
    }

    pub(super) fn ext_ocsp_parse_server_hello(
        &mut self,
        c: &mut Connection,
        _: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            return Ok(());
        };
        if c.version >= TLS13 {
            return Err(decode_error("invalid OCSP response"));
        }
        if contents.len() != 0 || !self.new_cipher().uses_certificate_auth() {
            return Err(decode_error("invalid OCSP response"));
        }
        self.certificate_status_expected = true;
        Ok(())
    }

    pub(super) fn ext_sct_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        if !c.handshake_config().enable_sct {
            return true;
        }
        let out = out_compressible.unwrap_or(out);
        out.add_u16(EXT_SCT) && out.add_u16(0)
    }

    pub(super) fn ext_sct_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            return Ok(());
        };
        if c.version >= TLS13 {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(decode_error("invalid SCT list"));
        }
        if !is_sct_list_valid(*contents) {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(decode_error("invalid SCT list"));
        }
        if !c.session_reused {
            self.new_session_mut().scts = contents.data().to_vec();
        }
        Ok(())
    }

    pub(super) fn ext_server_padding_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        let Some(server_padding_request) = c.handshake_config().server_padding_request else {
            return true;
        };
        let out = out_compressible.unwrap_or(out);
        let mut contents = CBB::default();
        out.add_u16(EXT_SERVER_PADDING)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_u16(server_padding_request)
            && out.flush()
    }

    pub(super) fn ext_server_padding_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            return Ok(());
        };
        let server_padding_request =
            c.handshake_config().server_padding_request.filter(|_| c.version >= TLS13);
        let Some(server_padding_request) = server_padding_request else {
            *out_alert = SSL_AD_UNSUPPORTED_EXTENSION;
            return Err(unexpected_extension(EXT_SERVER_PADDING));
        };
        if server_padding_request as usize != contents.len() {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
        }
        c.server_sent_requested_padding = true;
        Ok(())
    }

    pub(super) fn ext_trust_anchors_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        let Some(requested_trust_anchors) = &c.handshake_config().requested_trust_anchors else {
            return true;
        };
        let out = out_compressible.unwrap_or(out);
        let (mut contents, mut list) = (CBB::default(), CBB::default());
        out.add_u16(EXT_TRUST_ANCHORS)
            && out.add_u16_length_prefixed(&mut contents)
            && contents.add_u16_length_prefixed(&mut list)
            && list.add_bytes(requested_trust_anchors)
            && out.flush()
    }

    pub(super) fn ext_trust_anchors_parse_server_hello(
        &mut self,
        c: &mut Connection,
        out_alert: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        let Some(contents) = contents else {
            return Ok(());
        };
        if c.version < TLS13 {
            *out_alert = SSL_AD_UNSUPPORTED_EXTENSION;
            return Err(unexpected_extension(EXT_TRUST_ANCHORS));
        }
        let mut child = CBS::default();
        if !contents.get_u16_length_prefixed(&mut child)
            || child.len() == 0
            || !is_valid_trust_anchor_list(child)
            || contents.len() != 0
        {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
        }
        self.peer_available_trust_anchors = child.data().to_vec();
        Ok(())
    }

    pub(super) fn cert_compression_add_client_hello(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_compressible: Option<&mut CBB>,
        _: ClientHelloType,
    ) -> bool {
        let out = out_compressible.unwrap_or(out);
        let mut first = true;
        let (mut contents, mut algs) = (CBB::default(), CBB::default());
        for alg in &c.ctx().cert_compression {
            if alg.decompress.is_none() {
                continue;
            }
            if first
                && (!out.add_u16(EXT_CERT_COMPRESSION)
                    || !out.add_u16_length_prefixed(&mut contents)
                    || !contents.add_u8_length_prefixed(&mut algs))
            {
                return false;
            }
            first = false;
            if !algs.add_u16(alg.id) {
                return false;
            }
        }
        first || out.flush()
    }

    pub(super) fn cert_compression_parse_server_hello(
        &mut self,
        _: &mut Connection,
        _: &mut u8,
        contents: Option<&mut CBS<'_>>,
    ) -> Result<(), Error> {
        if contents.is_none() {
            return Ok(());
        }
        Err(decode_error("invalid cert_compression response"))
    }
}
