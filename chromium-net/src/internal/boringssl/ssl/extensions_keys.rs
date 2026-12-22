// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/extensions.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::digest;

pub(super) fn is_post_quantum_group(id: u16) -> bool {
    id == GROUP_X25519_MLKEM768 || id == GROUP_MLKEM1024
}

pub(super) static VERIFY_SIGNATURE_ALGORITHMS: [u16; 9] = [
    SIGN_ECDSA_P256_SHA256,
    SIGN_RSA_PSS_RSAE_SHA256,
    SIGN_RSA_PKCS1_SHA256,
    SIGN_ECDSA_P384_SHA384,
    SIGN_RSA_PSS_RSAE_SHA384,
    SIGN_RSA_PKCS1_SHA384,
    SIGN_RSA_PSS_RSAE_SHA512,
    SIGN_RSA_PKCS1_SHA512,
    SIGN_RSA_PKCS1_SHA1,
];

impl Handshake {
    pub(super) fn check_group_id(&self, c: &Connection, group_id: u16) -> bool {
        if is_post_quantum_group(group_id) && c.version < TLS13 {
            return false;
        }
        if group_id == 0 {
            return false;
        }
        c.handshake_config().groups.contains(&group_id)
    }

    pub(super) fn verify_sig_algs<'a>(&self, c: &'a Connection) -> &'a [u16] {
        let config = c.handshake_config();
        if config.verify_sig_algs.is_empty() {
            return &VERIFY_SIGNATURE_ALGORITHMS;
        }
        &config.verify_sig_algs
    }

    pub(super) fn add_verify_sig_algs(&self, c: &Connection, out: &mut CBB) -> bool {
        self.verify_sig_algs(c).iter().all(|&alg| out.add_u16(alg))
    }

    pub(super) fn check_peer_sig_alg(
        &self,
        c: &Connection,
        out_alert: &mut u8,
        alg: u16,
    ) -> Result<(), Error> {
        let found = self.verify_sig_algs(c).contains(&alg);
        if !found || !pkey_supports_algorithm(c.version, self.peer_pub_key.as_ref(), alg) {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(fail(*out_alert, SSL_R_WRONG_SIGNATURE_TYPE));
        }
        Ok(())
    }

    pub(super) fn setup_pre_shared_keys(&mut self, c: &Connection) {
        if self.max_version < TLS13 {
            return;
        }
        // This client configures resumption sessions, with no imported PSK credentials.
        if let Some(s) = c.session.as_ref().filter(|s| s.session_type() == SessionPSK) {
            self.pre_shared_keys.push(s.clone());
        }
    }

    pub(super) fn should_offer_psk(&self, typ: ClientHelloType) -> bool {
        self.max_version >= TLS13 && !self.pre_shared_keys.is_empty() && typ != ClientHelloOuter
    }

    /// Go writes the binders into `out.Data()`, which `CBB` does not allow here. They are
    /// computed in a copy of it, which then replaces the end of `out`.
    pub(super) fn add_pre_shared_key(
        &mut self,
        c: &Connection,
        out: &mut CBB,
        exts: &mut CBB,
        out_psk_len: &mut usize,
        typ: ClientHelloType,
    ) -> Result<(), Error> {
        if !self.should_offer_psk(typ) {
            *out_psk_len = 0;
            if exts.len() == 0 {
                out.discard_child();
            }
            if !out.flush() {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
            return Ok(());
        }

        let before = exts.len();
        let (mut contents, mut identities, mut identity) = (CBB::default(), CBB::default(), CBB::default());
        let (mut binders, mut binder) = (CBB::default(), CBB::default());
        if !exts.add_u16(EXT_PRE_SHARED_KEY)
            || !exts.add_u16_length_prefixed(&mut contents)
            || !contents.add_u16_length_prefixed(&mut identities)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        for session in &self.pre_shared_keys {
            let now = c.unix_time();
            let ticket_age = now.wrapping_sub(session.created).wrapping_mul(1000) as u32;
            let obfuscated_age = ticket_age.wrapping_add(session.ticket_age_add);
            if !identities.add_u16_length_prefixed(&mut identity)
                || !identity.add_bytes(&session.ticket)
                || !identities.add_u32(obfuscated_age)
            {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
        }
        if !contents.add_u16_length_prefixed(&mut binders) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        for session in &self.pre_shared_keys {
            let binder_len = digest::size(session.digest());
            if !binders.add_u8_length_prefixed(&mut binder) || !binder.add_zeros(binder_len) {
                return Err(Error::new("TLS: reserving PSK binder"));
            }
        }
        if !binders.flush() {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        let binders_len = binders.len();
        if !exts.flush() {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        *out_psk_len = exts.len() - before;
        if !out.flush() {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }

        let mut client_hello = out.data().to_vec();
        let binders_start = client_hello.len() - binders_len;
        let mut tr = &self.transcript;
        if typ == ClientHelloInner {
            tr = &self.inner_transcript;
        }
        let mut offset = binders_start;
        for session in &self.pre_shared_keys {
            offset += 1;
            let value = tr.psk_binder(session, &client_hello, 2 + binders_len)?;
            client_hello[offset..offset + value.len()].copy_from_slice(&value);
            offset += value.len();
        }
        out.discard(binders_len);
        if !out.add_bytes(&client_hello[binders_start..]) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        Ok(())
    }

    pub(super) fn parse_server_pre_shared_key(
        &self,
        out_alert: &mut u8,
        contents: &mut CBS<'_>,
    ) -> Result<Rc<Session>, Error> {
        let mut selected = 0;
        if !contents.get_u16(&mut selected) || contents.len() != 0 {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
        }
        let Some(session) = self.pre_shared_keys.get(selected as usize) else {
            *out_alert = SSL_AD_UNKNOWN_PSK_IDENTITY;
            return Err(fail(*out_alert, SSL_R_PSK_IDENTITY_NOT_FOUND));
        };
        Ok(session.clone())
    }

    /// `override_` is zero to use the config's selection.
    pub(super) fn setup_key_shares(&mut self, c: &Connection, override_: u16) -> Result<(), Error> {
        self.key_shares = Vec::new();
        self.key_share_bytes = Vec::new();
        if self.max_version < TLS13 {
            return Ok(());
        }
        let config = c.handshake_config();
        let groups = &config.groups;
        if groups.is_empty() {
            return Err(SSL_R_NO_GROUPS_SPECIFIED.into());
        }
        let mut selected = None;
        if override_ != 0 {
            selected = Some(vec![override_]);
        }
        if selected.is_none() {
            selected = config.key_shares.clone();
        }
        let selected = selected.unwrap_or_else(|| {
            let mut default_key_shares = vec![groups[0]];
            for &id in &groups[1..] {
                if is_post_quantum_group(default_key_shares[0]) == is_post_quantum_group(id) {
                    continue;
                }
                default_key_shares.push(id);
                break;
            }
            default_key_shares
        });
        let (mut cbb, mut key_exchange) = (CBB::default(), CBB::default());
        if !cbb.init(64) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        if override_ == 0 && c.ctx().grease_enabled {
            if !cbb.add_u16(self.grease_value(GREASE_GROUP)) || !cbb.add_u16(1) || !cbb.add_u8(0) {
                return Err(ERR_R_INTERNAL_ERROR.into());
            }
        }
        for id in selected {
            let mut k = create_key_share(id)
                .filter(|_| cbb.add_u16(id) && cbb.add_u16_length_prefixed(&mut key_exchange))
                .ok_or_else(|| Error::new("TLS: invalid key share selection"))?;
            k.generate(&mut key_exchange)?;
            self.key_shares.push(k);
        }
        if !cbb.finish_array(&mut self.key_share_bytes) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        Ok(())
    }

    pub(super) fn parse_server_key_share(
        &mut self,
        out_alert: &mut u8,
        contents: &mut CBS<'_>,
    ) -> Result<SecretBytes, Error> {
        let mut id = 0;
        let mut ciphertext = CBS::default();
        if !contents.get_u16(&mut id)
            || !contents.get_u16_length_prefixed(&mut ciphertext)
            || contents.len() != 0
        {
            *out_alert = SSL_AD_DECODE_ERROR;
            return Err(fail(*out_alert, SSL_R_DECODE_ERROR));
        }
        let Some(selected) = self.key_shares.iter_mut().find(|k| k.group_id() == id) else {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(fail(*out_alert, SSL_R_WRONG_CURVE));
        };
        let secret = match selected.decap(out_alert, ciphertext.data()) {
            Ok(secret) => secret,
            Err(err) => {
                // The ServerHello wrapper overwrites the lower layer's alert.
                *out_alert = SSL_AD_INTERNAL_ERROR;
                return Err(fail(*out_alert, err));
            }
        };
        self.new_session_mut().group_id = id;
        self.key_shares = Vec::new();
        Ok(secret)
    }

    pub(super) fn parse_peer_sig_algs(&mut self, c: &Connection, in_: CBS<'_>) -> Result<(), Error> {
        if c.version < TLS12 {
            return Ok(());
        }
        if in_.len() == 0 {
            return Err(Error::new("TLS: empty peer signature algorithm list"));
        }
        parse_u16_array(in_, &mut self.peer_sig_algs)
    }
}

pub(super) fn parse_u16_array(in_: CBS<'_>, out: &mut Vec<u16>) -> Result<(), Error> {
    if in_.len() & 1 != 0 {
        return Err(SSL_R_DECODE_ERROR.into());
    }
    *out = in_.data().chunks_exact(2).map(|id| u16::from_be_bytes([id[0], id[1]])).collect();
    Ok(())
}
