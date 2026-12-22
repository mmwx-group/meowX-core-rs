// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/tls13_both.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::boringssl::crypto::aead::Direction;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::digest;

pub(super) const MAX_KEY_UPDATES: u8 = 32;

#[rustfmt::skip]
pub(super) const HELLO_RETRY_REQUEST: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub(super) const TLS12_DOWNGRADE_RANDOM: &[u8; 8] = b"DOWNGRD\x00";
pub(super) const TLS13_DOWNGRADE_RANDOM: &[u8; 8] = b"DOWNGRD\x01";
pub(super) const JDK11_DOWNGRADE_RANDOM: &[u8; 8] = b"\xed\xbf\xb4\xa8\xc2\x47\x10\xff";

impl Handshake {
    pub(super) fn cert_verify_signature_input(&self, out: &mut Vec<u8>) -> bool {
        const CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\x00";
        let mut cbb = CBB::default();
        if !cbb.init(64 + 33 + 1 + 2 * digest::MAX_MD_SIZE) {
            return false;
        }
        for _ in 0..64 {
            if !cbb.add_u8(0x20) {
                return false;
            }
        }
        if !cbb.add_bytes(CONTEXT) {
            return false;
        }
        let Some(context_hash) = self.transcript.get_hash() else {
            return false;
        };
        cbb.add_bytes(&context_hash) && cbb.finish_array(out)
    }

    pub(super) fn process_certificate(&mut self, c: &mut Connection, msg: &Message) -> Result<(), Error> {
        let config = c.handshake_config().clone();
        let decompressed;
        let mut body = msg.body();
        if msg.typ == MT_COMPRESSED_CERTIFICATE {
            let mut compressed = CBS::default();
            let mut alg_id = 0;
            let mut uncompressed_len = 0;
            if !body.get_u16(&mut alg_id)
                || !body.get_u24(&mut uncompressed_len)
                || !body.get_u24_length_prefixed(&mut compressed)
                || body.len() != 0
            {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
            }

            let uncompressed_len = uncompressed_len as usize;
            if uncompressed_len > MAX_CERT_LIST {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_UNCOMPRESSED_CERT_TOO_LARGE));
            }

            let alg = c.ctx().cert_compression.iter().find(|alg| alg.id == alg_id);
            let Some(decompress) = alg.and_then(|alg| alg.decompress.clone()) else {
                return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_UNKNOWN_CERT_COMPRESSION_ALG));
            };

            let Some(data) = decompress(uncompressed_len, compressed.data()) else {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_CERT_DECOMPRESSION_FAILED));
            };
            if data.len() != uncompressed_len {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_CERT_DECOMPRESSION_FAILED));
            }
            decompressed = data;
            body.init(&decompressed);
        }

        let (mut context, mut certificate_list) = (CBS::default(), CBS::default());
        if !body.get_u8_length_prefixed(&mut context)
            || context.len() != 0
            || !body.get_u24_length_prefixed(&mut certificate_list)
            || body.len() != 0
        {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }

        let mut certs = Vec::new();
        let mut pkey = None;
        while certificate_list.len() > 0 {
            let (mut certificate, mut extensions) = (CBS::default(), CBS::default());
            if !certificate_list.get_u24_length_prefixed(&mut certificate)
                || !certificate_list.get_u16_length_prefixed(&mut extensions)
                || certificate.len() == 0
            {
                return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_CERT_LENGTH_MISMATCH));
            }

            let is_first_entry = pkey.is_none();
            if is_first_entry {
                match cert_parse_pubkey(certificate) {
                    Ok(key) => pkey = Some(key),
                    Err(err) => {
                        // TLS 1.3 appends SSL_R_DECODE_ERROR after the parse error.
                        return Err(c.send_fatal(SSL_AD_DECODE_ERROR, errors_join(err, SSL_R_DECODE_ERROR)));
                    }
                }
                if let Err(err) = cert_check_key_usage(certificate, KEY_USAGE_DIGITAL_SIGNATURE) {
                    return Err(c.send_fatal(SSL_AD_ILLEGAL_PARAMETER, err));
                }
            }

            certs.push(certificate.data().to_vec());

            let mut status_request = want_extension(EXT_STATUS_REQUEST);
            status_request.allowed = config.enable_ocsp;
            let mut sct = want_extension(EXT_SCT);
            sct.allowed = config.enable_sct;
            let mut trust_anchors = want_extension(EXT_TRUST_ANCHORS);
            trust_anchors.allowed = is_first_entry && config.requested_trust_anchors.is_some();

            let mut alert = SSL_AD_DECODE_ERROR;
            let wanted = &mut [&mut status_request, &mut sct, &mut trust_anchors];
            if let Err(err) = parse_extensions(extensions, &mut alert, false, wanted) {
                c.send_alert(ALERT_FATAL, alert);
                return Err(err);
            }

            if status_request.present {
                let mut status_type = 0;
                let mut ocsp_response = CBS::default();
                if !status_request.data.get_u8(&mut status_type)
                    || status_type != STATUS_TYPE_OCSP
                    || !status_request.data.get_u24_length_prefixed(&mut ocsp_response)
                    || ocsp_response.len() == 0
                    || status_request.data.len() != 0
                {
                    return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
                }

                if certs.len() == 1 {
                    self.new_session_mut().ocsp = ocsp_response.data().to_vec();
                }
            }

            if sct.present {
                if !is_sct_list_valid(sct.data) {
                    return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_ERROR_PARSING_EXTENSION));
                }
                if certs.len() == 1 {
                    self.new_session_mut().scts = sct.data.data().to_vec();
                }
            }

            if trust_anchors.present {
                if trust_anchors.data.len() != 0 {
                    return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_ERROR_PARSING_EXTENSION));
                }
                self.peer_matched_trust_anchor = true;
            }
        }

        if pkey.is_some() {
            self.peer_pub_key = pkey;
            self.new_session_mut().certs = Rc::new(certs);
        }
        if !self.new_session().has_peer_cred() {
            return Err(c.send_fatal(SSL_AD_CERTIFICATE_REQUIRED, SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE));
        }
        Ok(())
    }

    pub(super) fn process_certificate_verify(&mut self, c: &mut Connection, msg: &Message) -> Result<(), Error> {
        if self.peer_pub_key.is_none() {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let mut body = msg.body();
        let mut signature = CBS::default();
        let mut signature_algorithm = 0;
        if !body.get_u16(&mut signature_algorithm)
            || !body.get_u16_length_prefixed(&mut signature)
            || body.len() != 0
        {
            return Err(c.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }

        let mut alert = SSL_AD_DECODE_ERROR;
        if let Err(err) = self.check_peer_sig_alg(c, &mut alert, signature_algorithm) {
            c.send_alert(ALERT_FATAL, alert);
            return Err(err);
        }
        self.new_session_mut().peer_signature_algorithm = signature_algorithm;

        let mut input = Vec::new();
        if !self.cert_verify_signature_input(&mut input) {
            return Err(c.send_fatal(SSL_AD_INTERNAL_ERROR, ERR_R_INTERNAL_ERROR));
        }

        let key = self.peer_pub_key.as_ref();
        if !public_key_verify(c.version, signature.data(), signature_algorithm, key, &input) {
            return Err(c.send_fatal(SSL_AD_DECRYPT_ERROR, SSL_R_BAD_SIGNATURE));
        }
        Ok(())
    }

    pub(super) fn tls13_process_finished(&mut self, c: &mut Connection, msg: &Message) -> Result<(), Error> {
        let Some(verify_data) = self.tls13_finished_mac(true) else {
            return Err(ERR_R_INTERNAL_ERROR.into());
        };
        if !msg.body().mem_equal(&verify_data) {
            return Err(c.send_fatal(SSL_AD_DECRYPT_ERROR, SSL_R_DIGEST_CHECK_FAILED));
        }
        Ok(())
    }

    pub(super) fn tls13_add_certificate(&mut self, c: &mut Connection) -> Result<(), Error> {
        let (mut cbb, mut body, mut certificate_list) = (CBB::default(), CBB::default(), CBB::default());
        if !init_message(&mut cbb, &mut body, MT_CERTIFICATE)
            || !body.add_u8(0)
            || !body.add_u24_length_prefixed(&mut certificate_list)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        c.finish_and_add_message(Some(self), &mut cbb)
    }

    pub(super) fn tls13_add_finished(&mut self, c: &mut Connection) -> Result<(), Error> {
        let Some(verify_data) = self.tls13_finished_mac(false) else {
            return Err(c.send_fatal(SSL_AD_INTERNAL_ERROR, SSL_R_DIGEST_CHECK_FAILED));
        };
        let (mut cbb, mut body) = (CBB::default(), CBB::default());
        if !init_message(&mut cbb, &mut body, MT_FINISHED) || !body.add_bytes(&verify_data) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        c.finish_and_add_message(Some(self), &mut cbb)
    }
}

pub(super) const KEY_UPDATE_NOT_REQUESTED: u8 = 0;
pub(super) const KEY_UPDATE_REQUESTED: u8 = 1;

// These run after the handshake, with nothing taken out of the connection.
impl Connection {
    pub(super) fn add_key_update(&mut self, request_type: u8) -> Result<(), Error> {
        if self.key_update_pending {
            return Ok(());
        }
        let (mut cbb, mut body) = (CBB::default(), CBB::default());
        if !init_message(&mut cbb, &mut body, MT_KEY_UPDATE) || !body.add_u8(request_type) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        self.finish_and_add_message(None, &mut cbb)?;
        self.rotate_traffic_key(Direction::Seal)?;
        self.key_update_pending = true;
        Ok(())
    }

    pub(super) fn receive_key_update(&mut self, msg: &Message) -> Result<(), Error> {
        let mut body = msg.body();
        let mut key_update_request = 0;
        if !body.get_u8(&mut key_update_request)
            || body.len() != 0
            || (key_update_request != KEY_UPDATE_NOT_REQUESTED && key_update_request != KEY_UPDATE_REQUESTED)
        {
            return Err(self.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_DECODE_ERROR));
        }
        self.rotate_traffic_key(Direction::Open)?;
        if key_update_request == KEY_UPDATE_REQUESTED {
            // The response and application writes share the write traffic key.
            return self.add_key_update(KEY_UPDATE_NOT_REQUESTED);
        }
        Ok(())
    }

    pub(super) fn tls13_post_handshake(&mut self, msg: &Message) -> Result<(), Error> {
        if msg.typ == MT_NEW_SESSION_TICKET {
            return self.process_new_session_ticket(msg);
        }

        if msg.typ == MT_KEY_UPDATE {
            self.key_update_count += 1;
            if self.is_quic() || self.key_update_count > MAX_KEY_UPDATES {
                return Err(self.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_TOO_MANY_KEY_UPDATES));
            }
            return self.receive_key_update(msg);
        }

        self.key_update_count = 0;
        Err(self.send_fatal(SSL_AD_UNEXPECTED_MESSAGE, SSL_R_UNEXPECTED_MESSAGE))
    }
}
