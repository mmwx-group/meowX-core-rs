// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::internal::rand_bytes;

/// The last two parameters are the output for extensions shared with ClientHelloOuter and
/// the type. Outside ClientHelloInner Go passes the same CBB as both outputs. That is `None`
/// here: an extension that is shared starts with
/// `let out = out_compressible.unwrap_or(out);`.
pub(super) type AddClientHello =
    fn(&mut Handshake, &Connection, &mut CBB, Option<&mut CBB>, ClientHelloType) -> bool;

/// The contents are `None` if the server did not send the extension.
pub(super) type ParseServerHello =
    fn(&mut Handshake, &mut Connection, &mut u8, Option<&mut CBS<'_>>) -> Result<(), Error>;

pub(super) struct TlsExtension {
    pub(super) value: u16,
    pub(super) add_client_hello: Option<AddClientHello>,
    pub(super) parse_server_hello: Option<ParseServerHello>,
}

const fn extension(
    value: u16,
    add_client_hello: Option<AddClientHello>,
    parse_server_hello: Option<ParseServerHello>,
) -> TlsExtension {
    TlsExtension { value, add_client_hello, parse_server_hello }
}

/// kExtensions. The outbound has no NPN, Channel ID, DTLS-SRTP, PAKE, raw
/// public key or client CA configuration. Their slots still
/// participate in the permutation and the last-extension padding decision.
#[rustfmt::skip]
pub(super) static EXTENSIONS: [TlsExtension; 31] = [
    extension(EXT_SERVER_NAME, Some(Handshake::ext_sni_add_client_hello), Some(Handshake::ext_sni_parse_server_hello)),
    extension(EXT_ECH, Some(Handshake::ext_ech_add_client_hello), Some(Handshake::ext_ech_parse_server_hello)),
    extension(EXT_EXTENDED_MASTER_SECRET, Some(Handshake::ext_ems_add_client_hello), Some(Handshake::ext_ems_parse_server_hello)),
    extension(EXT_RENEGOTIATE, Some(Handshake::ext_ri_add_client_hello), Some(Handshake::parse_renegotiation_info)),
    extension(EXT_SUPPORTED_GROUPS, Some(Handshake::ext_supported_groups_add_client_hello), Some(Handshake::ext_supported_groups_parse_server_hello)),
    extension(EXT_EC_POINT_FORMATS, Some(Handshake::ext_ec_point_add_client_hello), Some(Handshake::ext_ec_point_parse_server_hello)),
    extension(EXT_SESSION_TICKET, Some(Handshake::ext_ticket_add_client_hello), Some(Handshake::ext_ticket_parse_server_hello)),
    extension(EXT_ALPN, Some(Handshake::ext_alpn_add_client_hello), Some(Handshake::ext_alpn_parse_server_hello)),
    extension(EXT_STATUS_REQUEST, Some(Handshake::ext_ocsp_add_client_hello), Some(Handshake::ext_ocsp_parse_server_hello)),
    extension(EXT_SIGNATURE_ALGORITHMS, Some(Handshake::ext_sig_algs_add_client_hello), Some(forbid_parse_server_hello)),
    extension(EXT_NEXT_PROTO_NEG, None, None),
    extension(EXT_SCT, Some(Handshake::ext_sct_add_client_hello), Some(Handshake::ext_sct_parse_server_hello)),
    extension(EXT_CHANNEL_ID, None, None),
    extension(EXT_SRTP, None, None),
    extension(EXT_KEY_SHARE, Some(Handshake::ext_key_share_add_client_hello), Some(forbid_parse_server_hello)),
    extension(EXT_PSK_KEY_EXCHANGE_MODES, Some(Handshake::ext_psk_key_exchange_modes_add_client_hello), Some(forbid_parse_server_hello)),
    extension(EXT_EARLY_DATA, Some(Handshake::ext_early_data_add_client_hello), Some(Handshake::ext_early_data_parse_server_hello)),
    extension(EXT_SUPPORTED_VERSIONS, Some(Handshake::ext_supported_versions_add_client_hello), Some(forbid_parse_server_hello)),
    extension(EXT_COOKIE, Some(Handshake::ext_cookie_add_client_hello), Some(forbid_parse_server_hello)),
    extension(EXT_QUIC_TRANSPORT_PARAMETERS, Some(Handshake::ext_quic_transport_params_add_client_hello), Some(Handshake::ext_quic_transport_params_parse_server_hello)),
    extension(EXT_QUIC_TRANSPORT_PARAMETERS_LEGACY, Some(Handshake::ext_quic_transport_params_add_client_hello_legacy), Some(Handshake::ext_quic_transport_params_parse_server_hello_legacy)),
    extension(EXT_CERT_COMPRESSION, Some(Handshake::cert_compression_add_client_hello), Some(Handshake::cert_compression_parse_server_hello)),
    extension(EXT_DELEGATED_CREDENTIAL, None, Some(forbid_parse_server_hello)),
    extension(EXT_ALPS, Some(Handshake::ext_alps_add_client_hello), Some(Handshake::ext_alps_parse_server_hello)),
    extension(EXT_ALPS_OLD, Some(Handshake::ext_alps_add_client_hello_old), Some(Handshake::ext_alps_parse_server_hello_old)),
    extension(EXT_CERTIFICATE_AUTHORITIES, None, Some(forbid_parse_server_hello)),
    extension(EXT_PAKE, None, Some(forbid_parse_server_hello)),
    extension(EXT_TRUST_ANCHORS, Some(Handshake::ext_trust_anchors_add_client_hello), Some(Handshake::ext_trust_anchors_parse_server_hello)),
    extension(EXT_CLIENT_CERT_TYPE, None, None),
    extension(EXT_SERVER_CERT_TYPE, None, None),
    extension(EXT_SERVER_PADDING, Some(Handshake::ext_server_padding_add_client_hello), Some(Handshake::ext_server_padding_parse_server_hello)),
];

// The sent and received masks use one bit per registry entry.
const _: () = assert!(EXTENSIONS.len() < u32::BITS as usize);

/// Go returns -1 if there is none.
pub(super) fn extension_find(typ: u16) -> Option<usize> {
    EXTENSIONS.iter().position(|extension| extension.value == typ)
}

pub(super) fn add_padding_extension(out: &mut CBB, typ: u16, n: usize) -> bool {
    let mut child = CBB::default();
    if !out.add_u16(typ) || !out.add_u16_length_prefixed(&mut child) || !child.add_zeros(n) {
        return false;
    }
    out.flush()
}

impl Handshake {
    pub(super) fn setup_extension_permutation(&mut self, c: &Connection) -> Result<(), Error> {
        if !c.handshake_config().permute_extensions {
            return Ok(());
        }
        let mut seeds = [0; 4 * (EXTENSIONS.len() - 1)];
        rand_bytes(&mut seeds);
        let mut p: Vec<u8> = (0..EXTENSIONS.len() as u8).collect();
        for i in (1..p.len()).rev() {
            let seed = seeds[(i - 1) * 4..][..4].try_into().expect("wrong length");
            let j = (u32::from_le_bytes(seed) % (i + 1) as u32) as usize;
            p.swap(i, j);
        }
        self.extension_permutation = Some(p);
        Ok(())
    }

    /// The registry index of the extension to write at position `unpermuted`.
    fn permuted_extension(&self, unpermuted: usize) -> usize {
        match &self.extension_permutation {
            Some(permutation) => permutation[unpermuted] as usize,
            None => unpermuted,
        }
    }

    /// `handshake_err` holds what the extension has queued before it failed, if anything.
    fn error_adding_extension(&self, value: u16) -> Error {
        let msg = format!("{SSL_R_ERROR_ADDING_EXTENSION}: extension {value}");
        let err = Error::Wrapped { errs: vec![SSL_R_ERROR_ADDING_EXTENSION.into()], msg };
        errors_join(self.handshake_err.clone(), err)
    }

    /// Constructs the real and encoded forms together. Only a contiguous
    /// block of extensions can be replaced with ech_outer_extensions.
    pub(super) fn add_client_hello_extensions_inner(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_encoded: &mut CBB,
    ) -> Result<(), Error> {
        let (mut compressed, mut outer_extensions) = (CBB::default(), CBB::default());
        let (mut exts, mut exts_encoded) = (CBB::default(), CBB::default());
        if !out.add_u16_length_prefixed(&mut exts)
            || !out_encoded.add_u16_length_prefixed(&mut exts_encoded)
            || !compressed.init(64)
            || !outer_extensions.init(64)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        self.inner_extensions_sent = 0;
        if c.ctx().grease_enabled {
            let grease_ext = self.grease_value(GREASE_EXTENSION1);
            if !add_padding_extension(&mut compressed, grease_ext, 0) || !outer_extensions.add_u16(grease_ext)
            {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
        }
        for unpermuted in 0..EXTENSIONS.len() {
            let i = self.permuted_extension(unpermuted);
            let (before, compressed_before) = (exts.len(), compressed.len());
            let extension = &EXTENSIONS[i];
            if let Some(add_client_hello) = extension.add_client_hello {
                if !add_client_hello(self, c, &mut exts, Some(&mut compressed), ClientHelloInner) {
                    return Err(self.error_adding_extension(extension.value));
                }
            }
            let (written, written_compressed) = (exts.len() - before, compressed.len() - compressed_before);
            if written != 0 || written_compressed != 0 {
                self.inner_extensions_sent |= 1 << i;
            }
            if written_compressed != 0 && !outer_extensions.add_u16(extension.value) {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
        }
        if c.ctx().grease_enabled {
            let grease_ext = self.grease_value(GREASE_EXTENSION2);
            if !add_padding_extension(&mut compressed, grease_ext, 1) || !outer_extensions.add_u16(grease_ext)
            {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
        }
        if !exts_encoded.add_bytes(&exts.data()) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        if compressed.len() != 0 {
            let (mut extension, mut child) = (CBB::default(), CBB::default());
            if !exts.add_bytes(&compressed.data())
                || !exts_encoded.add_u16(EXT_ECH_OUTER_EXTENSIONS)
                || !exts_encoded.add_u16_length_prefixed(&mut extension)
                || !extension.add_u8_length_prefixed(&mut child)
                || !child.add_bytes(&outer_extensions.data())
                || !exts_encoded.flush()
            {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
        }

        // PSK is last in both forms. Compute the binders over the real one.
        let mut psk_len = 0;
        self.add_pre_shared_key(c, out, &mut exts, &mut psk_len, ClientHelloInner)?;
        let out = out.data();
        let psk = &out[out.len() - psk_len..];
        if !exts_encoded.add_bytes(psk) || !out_encoded.flush() {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        Ok(())
    }

    /// `out_encoded` is present for `ClientHelloInner` only.
    pub(super) fn add_client_hello_extensions(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        out_encoded: Option<&mut CBB>,
        typ: ClientHelloType,
    ) -> Result<(), Error> {
        if typ == ClientHelloInner {
            let out_encoded = out_encoded.expect("TLS: missing output for EncodedClientHelloInner");
            return self.add_client_hello_extensions_inner(c, out, out_encoded);
        }
        let mut exts = CBB::default();
        if !out.add_u16_length_prefixed(&mut exts) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        self.extensions_sent = 0;
        if c.ctx().grease_enabled
            && !add_padding_extension(&mut exts, self.grease_value(GREASE_EXTENSION1), 0)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        let mut last_was_empty = false;
        for unpermuted in 0..EXTENSIONS.len() {
            let i = self.permuted_extension(unpermuted);
            let before = exts.len();
            let extension = &EXTENSIONS[i];
            if let Some(add_client_hello) = extension.add_client_hello {
                if !add_client_hello(self, c, &mut exts, None, typ) {
                    return Err(self.error_adding_extension(extension.value));
                }
            }
            let written = exts.len() - before;
            if written != 0 {
                self.extensions_sent |= 1 << i;
            }
            last_was_empty = written == 4;
        }
        if c.ctx().grease_enabled {
            if !add_padding_extension(&mut exts, self.grease_value(GREASE_EXTENSION2), 1) {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
            last_was_empty = false;
        }
        if !self.should_offer_psk(typ) && last_was_empty && !c.is_quic() && !c.used_hello_retry_request {
            if !add_padding_extension(&mut exts, EXT_PADDING, 1) {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
        }
        let mut psk_len = 0;
        self.add_pre_shared_key(c, out, &mut exts, &mut psk_len, typ)
    }
}
