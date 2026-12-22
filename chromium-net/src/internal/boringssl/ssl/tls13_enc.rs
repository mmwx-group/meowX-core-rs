// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/tls13_enc.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::aead::Direction;
use crate::internal::boringssl::crypto::digest::{self, Hash, NID};
use crate::internal::boringssl::crypto::fipsmodule::hmac::HmacCtx;
use crate::internal::boringssl::crypto::hkdf;

// `init_key_schedule`, `extract_to_secret` and `derive_secret_with_transcript` are methods
// of the handshake in Go. They take the parts of it that they work on, as the transcript,
// the secret and the output are all fields of the same handshake.

pub(super) fn init_key_schedule(secret: &mut SecretBytes, t: &mut Transcript, suite: &CipherSuite) -> bool {
    if !t.init_hash(suite) {
        return false;
    }
    *secret = vec![0; t.digest_len()].into();
    true
}

pub(super) fn extract_to_secret(secret: &mut SecretBytes, t: &Transcript, in_: &[u8]) {
    *secret = hkdf::extract(t.hash_func(), in_, secret).into();
}

pub(super) fn derive_secret_with_transcript(
    secret: &SecretBytes,
    out: &mut SecretBytes,
    t: &Transcript,
    label: &str,
) -> bool {
    let Some(context_hash) = t.get_hash() else {
        return false;
    };
    let Some(derived) = hkdf::expand_label(t.hash_func(), secret, label, &context_hash, t.digest_len()) else {
        return false;
    };
    *out = derived.into();
    true
}

impl Handshake {
    pub(super) fn tls13_init_key_schedule(&mut self, psk: &[u8]) -> bool {
        let suite = self.new_cipher();
        if !init_key_schedule(&mut self.secret, &mut self.transcript, suite) {
            return false;
        }
        self.transcript.free_buffer();
        extract_to_secret(&mut self.secret, &self.transcript, psk);
        true
    }

    pub(super) fn init_early_key_schedule(&mut self, s: &Session) -> bool {
        let mut t = &mut self.transcript;
        if self.selected_ech_config.is_some() {
            t = &mut self.inner_transcript;
        }
        if !init_key_schedule(&mut self.secret, t, s.suite()) {
            return false;
        }
        extract_to_secret(&mut self.secret, t, &s.secret);
        true
    }

    pub(super) fn advance_key_schedule(&mut self, in_: &[u8]) -> bool {
        let md = self.transcript.digest();
        let mut context = vec![0; digest::size(md)];
        if !digest::digest(&[], &mut context, None, md) {
            return false;
        }
        let hash_func = self.transcript.hash_func();
        let Some(derived) = hkdf::expand_label(hash_func, &self.secret, "derived", &context, self.secret.len())
        else {
            return false;
        };
        self.secret = derived.into();
        extract_to_secret(&mut self.secret, &self.transcript, in_);
        true
    }

    pub(super) fn derive_early_secret(&mut self) -> bool {
        let mut t = &self.transcript;
        if self.selected_ech_config.is_some() {
            t = &self.inner_transcript;
        }
        derive_secret_with_transcript(&self.secret, &mut self.early_traffic_secret, t, "c e traffic")
    }

    pub(super) fn derive_handshake_secrets(&mut self) -> bool {
        let (secret, t) = (&self.secret, &self.transcript);
        derive_secret_with_transcript(secret, &mut self.client_handshake_secret, t, "c hs traffic")
            && derive_secret_with_transcript(secret, &mut self.server_handshake_secret, t, "s hs traffic")
    }

    pub(super) fn derive_application_secrets(&mut self, c: &mut Connection) -> bool {
        let (secret, t) = (&self.secret, &self.transcript);
        derive_secret_with_transcript(secret, &mut self.client_traffic_secret_0, t, "c ap traffic")
            && derive_secret_with_transcript(secret, &mut self.server_traffic_secret_0, t, "s ap traffic")
            && derive_secret_with_transcript(secret, &mut c.exporter_secret, t, "exp master")
    }

    pub(super) fn derive_resumption_secret(&mut self) -> bool {
        let new_session = self.new_session.as_mut().expect("TLS: missing new session");
        derive_secret_with_transcript(&self.secret, &mut new_session.secret, &self.transcript, "res master")
    }

    pub(super) fn tls13_finished_mac(&self, server: bool) -> Option<Vec<u8>> {
        let mut secret = &self.client_handshake_secret;
        if server {
            secret = &self.server_handshake_secret;
        }
        let context_hash = self.transcript.get_hash()?;
        tls13_verify_data(self.transcript.digest(), secret, &context_hash)
    }
}

impl Connection {
    pub(super) fn set_traffic_key(
        &mut self,
        level: EncryptionLevel,
        direction: Direction,
        session: &Session,
        traffic_secret: &[u8],
    ) -> Result<(), Error> {
        let version = session.version;
        let new_hash = session.hash_func();
        let traffic_aead;
        if self.is_quic() {
            traffic_aead = create_placeholder_for_quic(session.suite());
        } else {
            let (algorithm, _, _) = session.suite().get_evp_aead(version);
            let Some(algorithm) = algorithm else {
                return Err(SSL_R_CIPHER_OR_HASH_UNAVAILABLE.into());
            };
            let Some(key) = hkdf::expand_label(new_hash, traffic_secret, "key", &[], algorithm.key_length()) else {
                return Err(ERR_R_INTERNAL_ERROR.into());
            };
            let key = SecretBytes::from(key);
            let Some(iv) = hkdf::expand_label(new_hash, traffic_secret, "iv", &[], algorithm.nonce_length()) else {
                return Err(ERR_R_INTERNAL_ERROR.into());
            };
            let iv = SecretBytes::from(iv);
            traffic_aead = create_aead(direction, version, session.suite(), &key, &[], &iv)?;
        }

        if direction == Direction::Open {
            self.set_read_state(level, traffic_aead, traffic_secret)?;
            self.read_secret = traffic_secret.into();
        } else {
            self.set_write_state(level, traffic_aead, traffic_secret)?;
            self.write_secret = traffic_secret.into();
        }
        Ok(())
    }

    /// rotate_traffic_key runs after the handshake, on the established session.
    pub(super) fn rotate_traffic_key(&mut self, direction: Direction) -> Result<(), Error> {
        let mut secret = &self.write_secret;
        if direction == Direction::Open {
            secret = &self.read_secret;
        }
        let session = self.established.clone().expect("TLS: missing established session");
        let Some(secret) = hkdf::expand_label(session.hash_func(), secret, "traffic upd", &[], secret.len()) else {
            return Err(ERR_R_INTERNAL_ERROR.into());
        };
        let secret = SecretBytes::from(secret);
        self.set_traffic_key(EncryptionApplication, direction, &session, &secret)
    }
}

pub(super) fn tls13_verify_data(md: NID, secret: &[u8], context: &[u8]) -> Option<Vec<u8>> {
    let hash_func = md.hash_func()?;
    let key = SecretBytes::from(hkdf::expand_label(hash_func, secret, "finished", &[], digest::size(md))?);
    let mut mac = HmacCtx::new(hash_func, &key);
    mac.write(context);
    Some(mac.sum(Vec::new()))
}

impl Session {
    pub(super) fn derive_session_psk(&mut self, nonce: &[u8]) -> bool {
        let Some(psk) = hkdf::expand_label(self.hash_func(), &self.secret, "resumption", nonce, self.secret.len())
        else {
            return false;
        };
        self.secret = psk.into();
        true
    }
}

impl Transcript {
    pub(super) fn psk_binder(
        &self,
        session: &Session,
        client_hello: &[u8],
        binders_len: usize,
    ) -> Result<Vec<u8>, Error> {
        let md = session.digest();
        let hash_func = session.hash_func();
        let mut binder_context = vec![0; digest::size(md)];
        if !digest::digest(&[], &mut binder_context, None, md) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        let early_secret = SecretBytes::from(hkdf::extract(hash_func, &session.secret, &[]));
        let binder_key =
            hkdf::expand_label(hash_func, &early_secret, "res binder", &binder_context, digest::size(md));
        let Some(binder_key) = binder_key.map(SecretBytes::from) else {
            return Err(ERR_R_INTERNAL_ERROR.into());
        };
        let n = client_hello.len();
        if n < binders_len || n > 0xffffff {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        let header = [MT_CLIENT_HELLO, (n >> 16) as u8, (n >> 8) as u8, n as u8];
        let truncated = &client_hello[..n - binders_len];
        let mut context = vec![0; digest::size(md)];
        let mut ctx = digest::Context::default();
        if !self.copy_to_hash_context(&mut ctx, md)
            || !ctx.update(&header)
            || !ctx.update(truncated)
            || !ctx.final_ex(&mut context, None)
        {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        tls13_verify_data(md, &binder_key, &context).ok_or(ERR_R_INTERNAL_ERROR.into())
    }
}

pub(super) fn ech_confirmation_signal_hello_offset() -> usize {
    4 + 2 + 32 - ECH_CONFIRMATION_SIGNAL_LEN // Handshake header, version, random
}

/// RFC 9849 sections 7.2 and 7.2.1. Fork the inner transcript and hash
/// ServerHello or HelloRetryRequest with the confirmation bytes zeroed.
pub(super) fn ech_accept_confirmation(
    client_random: &[u8],
    t: &Transcript,
    is_hrr: bool,
    msg: &[u8],
    offset: usize,
) -> Option<Vec<u8>> {
    if offset < 4 || msg.len() < offset || msg.len() - offset < ECH_CONFIRMATION_SIGNAL_LEN {
        return None;
    }
    let mut ctx = digest::Context::default();
    let mut context = [0; digest::MAX_MD_SIZE];
    let mut context_len = 0;
    if !t.copy_to_hash_context(&mut ctx, t.digest())
        || !ctx.update(&msg[..offset])
        || !ctx.update(&TLS13_ZEROES[..ECH_CONFIRMATION_SIGNAL_LEN])
        || !ctx.update(&msg[offset + ECH_CONFIRMATION_SIGNAL_LEN..])
        || !ctx.final_ex(&mut context, Some(&mut context_len))
    {
        return None;
    }
    let md = t.hash_func();
    let secret = SecretBytes::from(hkdf::extract(md, client_random, &TLS13_ZEROES[..t.digest_len()]));
    let mut label = "ech accept confirmation";
    if is_hrr {
        label = "hrr ech accept confirmation";
    }
    hkdf::expand_label(md, &secret, label, &context[..context_len], ECH_CONFIRMATION_SIGNAL_LEN)
}
