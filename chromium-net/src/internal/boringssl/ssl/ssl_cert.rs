// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_cert.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::boringssl::crypto::bytestring::{Tag, CBS};
use crate::internal::boringssl::crypto::ec;
use crate::internal::boringssl::crypto::evp;

pub(super) const KEY_USAGE_DIGITAL_SIGNATURE: u32 = 0;
pub(super) const KEY_USAGE_ENCIPHERMENT: u32 = 2;

impl Handshake {
    pub(super) fn parse_cert_chain(&mut self, out_alert: &mut u8, cbs: &mut CBS<'_>) -> Result<(), Error> {
        self.new_session_mut().certs = Rc::default();
        self.peer_pub_key = None;

        let mut certificate_list = CBS::default();
        if !cbs.get_u24_length_prefixed(&mut certificate_list) {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
        }
        if certificate_list.len() == 0 {
            return Ok(());
        }

        let mut chain = Vec::new();
        let mut pubkey = None;
        while certificate_list.len() > 0 {
            let mut certificate = CBS::default();
            if !certificate_list.get_u24_length_prefixed(&mut certificate) || certificate.len() == 0 {
                *out_alert = SSL_AD_DECODE_ERROR;
                return Err(fail(*out_alert, SSL_R_CERT_LENGTH_MISMATCH));
            }
            if chain.is_empty() {
                match cert_parse_pubkey(certificate) {
                    Ok(key) => pubkey = Some(key),
                    Err(err) => {
                        *out_alert = SSL_AD_DECODE_ERROR;
                        return Err(fail(*out_alert, err));
                    }
                }
            }
            chain.push(certificate.data().to_vec());
        }

        self.new_session_mut().certs = Rc::new(chain);
        self.peer_pub_key = pubkey;
        Ok(())
    }

    pub(super) fn check_leaf_certificate(&self, c: &Connection) -> Result<(), Error> {
        let pkey = self.peer_pub_key.as_ref().expect("TLS: missing peer public key");
        if self.new_cipher().auth & cipher_auth_mask_for_key(pkey, true) == 0 {
            return Err(SSL_R_WRONG_CERTIFICATE_TYPE.into());
        }

        if pkey.id() == evp::KeyID::EC {
            let group_id = nid_to_group_id(pkey.get_ec_curve_nid());
            if !group_id.is_some_and(|group_id| self.check_group_id(c, group_id))
                || pkey.get_ec_point_conv_form() != ec::POINT_CONVERSION_UNCOMPRESSED
            {
                return Err(SSL_R_BAD_ECC_CERT.into());
            }
        }
        Ok(())
    }
}

pub(super) fn cert_skip_to_spki<'a>(in_: CBS<'a>, tbs: &mut CBS<'a>) -> bool {
    let (mut in_, mut top) = (in_, CBS::default());
    if !in_.get_asn1(&mut top, Tag::SEQUENCE)
        || in_.len() != 0
        || !top.get_asn1(tbs, Tag::SEQUENCE)
        || !tbs.get_optional_asn1(None, None, Tag::CONSTRUCTED | Tag::CONTEXT_SPECIFIC | Tag(0))
        || !tbs.get_asn1(&mut CBS::default(), Tag::INTEGER)
        || !tbs.get_asn1(&mut CBS::default(), Tag::SEQUENCE)
        || !tbs.get_asn1(&mut CBS::default(), Tag::SEQUENCE)
        || !tbs.get_asn1(&mut CBS::default(), Tag::SEQUENCE)
        || !tbs.get_asn1(&mut CBS::default(), Tag::SEQUENCE)
    {
        return false;
    }
    true
}

pub(super) fn cert_parse_pubkey(in_: CBS<'_>) -> Result<evp::PKey, Error> {
    let (mut tbs, mut spki) = (CBS::default(), CBS::default());
    if !cert_skip_to_spki(in_, &mut tbs) || !tbs.get_asn1_element(&mut spki, Tag::SEQUENCE) {
        return Err(SSL_R_CANNOT_PARSE_LEAF_CERT.into());
    }
    // EVP errors are not SSL_R_CANNOT_PARSE_LEAF_CERT.
    parse_peer_subject_public_key_info(spki.data())
        .ok_or_else(|| Error::new("invalid or unsupported peer public key"))
}

pub(super) fn cert_check_key_usage(in_: CBS<'_>, bit: u32) -> Result<(), Error> {
    let (mut tbs_cert, mut outer_extensions) = (CBS::default(), CBS::default());
    let mut has_extensions = false;
    if !cert_skip_to_spki(in_, &mut tbs_cert)
        || !tbs_cert.get_asn1(&mut CBS::default(), Tag::SEQUENCE)
        || !tbs_cert.get_optional_asn1(None, None, Tag::CONTEXT_SPECIFIC | Tag(1))
        || !tbs_cert.get_optional_asn1(None, None, Tag::CONTEXT_SPECIFIC | Tag(2))
        || !tbs_cert.get_optional_asn1(
            Some(&mut outer_extensions),
            Some(&mut has_extensions),
            Tag::CONSTRUCTED | Tag::CONTEXT_SPECIFIC | Tag(3),
        )
    {
        return Err(SSL_R_CANNOT_PARSE_LEAF_CERT.into());
    }

    if !has_extensions {
        return Ok(());
    }

    let mut extensions = CBS::default();
    if !outer_extensions.get_asn1(&mut extensions, Tag::SEQUENCE) {
        return Err(SSL_R_CANNOT_PARSE_LEAF_CERT.into());
    }

    while extensions.len() > 0 {
        let (mut extension, mut oid, mut contents) = (CBS::default(), CBS::default(), CBS::default());
        if !extensions.get_asn1(&mut extension, Tag::SEQUENCE)
            || !extension.get_asn1(&mut oid, Tag::OBJECT)
            || (extension.peek_asn1_tag(Tag::BOOLEAN)
                && !extension.get_asn1(&mut CBS::default(), Tag::BOOLEAN))
            || !extension.get_asn1(&mut contents, Tag::OCTET_STRING)
            || extension.len() != 0
        {
            return Err(SSL_R_CANNOT_PARSE_LEAF_CERT.into());
        }

        const KEY_USAGE_OID: [u8; 3] = [0x55, 0x1d, 0x0f];
        if oid.data() != KEY_USAGE_OID {
            continue;
        }

        let mut bit_string = CBS::default();
        if !contents.get_asn1(&mut bit_string, Tag::BIT_STRING) || contents.len() != 0 {
            return Err(SSL_R_CANNOT_PARSE_LEAF_CERT.into());
        }
        if !bit_string.is_valid_asn1_bit_string() {
            return Err(SSL_R_CANNOT_PARSE_LEAF_CERT.into());
        }
        if !bit_string.asn1_bit_string_has_bit(bit) {
            return Err(SSL_R_KEY_USAGE_BIT_INCORRECT.into());
        }
        return Ok(());
    }
    Ok(())
}

pub(super) fn parse_ca_list(out_alert: &mut u8, in_: &mut CBS<'_>) -> Result<Vec<Vec<u8>>, Error> {
    let mut ret = Vec::new();
    let mut child = CBS::default();
    if !in_.get_u16_length_prefixed(&mut child) {
        *out_alert = SSL_AD_DECODE_ERROR;
        return Err(fail(*out_alert, SSL_R_LENGTH_MISMATCH));
    }
    while child.len() > 0 {
        let mut distinguished_name = CBS::default();
        if !child.get_u16_length_prefixed(&mut distinguished_name) {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(fail(*out_alert, SSL_R_CA_DN_TOO_LONG));
        }
        ret.push(distinguished_name.data().to_vec());
    }
    // TLS_with_buffers_method installs ssl_noop_x509_method. CA names
    // remain opaque buffers and are not parsed by the X.509 verifier.
    Ok(ret)
}

impl Connection {
    /// Get0ServerRequestedCAs borrows the DER-encoded names for the duration
    /// of the handshake. Callers retaining a name must copy its bytes.
    pub fn get0_server_requested_cas(&self) -> &[Vec<u8>] {
        self.hs.as_ref().and_then(|hs| hs.ca_names.as_deref()).unwrap_or_default()
    }
}
