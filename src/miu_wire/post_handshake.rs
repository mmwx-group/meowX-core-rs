//! TLS 1.3 post-handshake processing for the two halves of a Miu connection.
use super::{Tls13Cipher, Tls13Suite};
use std::{
    fmt, io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
use tokio_rustls::rustls::{ConnectionTrafficSecrets, ExtractedSecrets, KeyLog};
use zeroize::Zeroizing;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

// Buffered rustls hands off the current record keys and sequence numbers, but
// not the traffic secrets needed for KeyUpdate. Keep only this connection's
// two application secrets in memory until handoff. Never log or export them.
#[derive(Default)]
pub struct MiuTrafficSecrets {
    client: Mutex<Option<Zeroizing<Vec<u8>>>>,
    server: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl fmt::Debug for MiuTrafficSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MiuTrafficSecrets")
    }
}

impl KeyLog for MiuTrafficSecrets {
    fn will_log(&self, label: &str) -> bool {
        matches!(label, "CLIENT_TRAFFIC_SECRET_0" | "SERVER_TRAFFIC_SECRET_0")
    }

    fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
        let slot = match label {
            "CLIENT_TRAFFIC_SECRET_0" => &self.client,
            "SERVER_TRAFFIC_SECRET_0" => &self.server,
            _ => return,
        };
        *slot.lock().unwrap() = Some(Zeroizing::new(secret.to_vec()));
    }
}

impl MiuTrafficSecrets {
    pub fn client_ciphers(
        &self,
        secrets: ExtractedSecrets,
    ) -> io::Result<(Tls13Cipher, Tls13Cipher)> {
        Ok((
            Self::cipher(&self.client, secrets.tx)?,
            Self::cipher(&self.server, secrets.rx)?,
        ))
    }

    fn cipher(
        slot: &Mutex<Option<Zeroizing<Vec<u8>>>>,
        (seq, traffic): (u64, ConnectionTrafficSecrets),
    ) -> io::Result<Tls13Cipher> {
        let secret = slot
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| invalid("missing TLS 1.3 traffic secret"))?;
        let (suite, key, iv) = match traffic {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                (Tls13Suite::Aes128GcmSha256, key, iv)
            }
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                (Tls13Suite::Aes256GcmSha384, key, iv)
            }
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                (Tls13Suite::ChaCha20Poly1305Sha256, key, iv)
            }
            _ => return Err(invalid("unsupported Miu TLS 1.3 cipher suite")),
        };
        // The handoff must still be on the generation received by the callback.
        let expected =
            Zeroizing::new(suite.expand_label(&secret, b"key", &[], suite.aead_alg().key_len()));
        if secret.len() != suite.hash_len() || expected.as_slice() != key.as_ref() {
            return Err(invalid("unexpected TLS traffic key generation"));
        }
        let iv = iv
            .as_ref()
            .try_into()
            .map_err(|_| invalid("bad TLS 1.3 IV"))?;
        let mut cipher = Tls13Cipher::from_raw(suite.aead_alg(), key.as_ref(), iv, seq)?;
        cipher.upd = Some((suite, secret));
        Ok(cipher)
    }
}

// Only buffer the four-byte handshake header. Miu does not consume tickets,
// so even a fragmented ticket can be skipped without allocating its body.
#[derive(Default)]
pub(super) struct PostHandshake {
    header: [u8; 4],
    used: usize,
    ticket_left: usize,
    reply: Option<Arc<AtomicBool>>,
}

impl Tls13Cipher {
    pub fn link_key_updates(tx: &mut Self, rx: &mut Self) {
        let reply = Arc::new(AtomicBool::new(false));
        tx.post.reply = Some(reply.clone());
        rx.post.reply = Some(reply);
    }

    pub fn check_handshake_boundary(&self) -> io::Result<()> {
        if self.post.used != 0 || self.post.ticket_left != 0 {
            return Err(invalid("interrupted TLS post-handshake message"));
        }
        Ok(())
    }

    pub fn handle_post_handshake(&mut self, mut data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Err(invalid("empty TLS handshake record"));
        }
        while !data.is_empty() {
            let state = &mut self.post;
            if state.ticket_left > 0 {
                let n = state.ticket_left.min(data.len());
                state.ticket_left -= n;
                data = &data[n..];
                continue;
            }
            let n = (4 - state.used).min(data.len());
            state.header[state.used..state.used + n].copy_from_slice(&data[..n]);
            state.used += n;
            data = &data[n..];
            if state.used != 4 {
                break;
            }
            let [kind, a, b, c] = state.header;
            let len = u32::from_be_bytes([0, a, b, c]) as usize;
            match kind {
                4 => {
                    state.used = 0;
                    state.ticket_left = len;
                }
                24 => {
                    if len != 1 {
                        return Err(invalid("invalid TLS KeyUpdate length"));
                    }
                    if data.is_empty() {
                        break;
                    }
                    // RFC 8446 §§4.6.3, 5.1: the key change ends this record.
                    if data.len() != 1 || data[0] > 1 {
                        return Err(invalid("invalid TLS KeyUpdate"));
                    }
                    state.used = 0;
                    self.update_traffic_secret()?;
                    if data[0] == 1 {
                        let pending = self
                            .post
                            .reply
                            .as_ref()
                            .ok_or_else(|| invalid("missing TLS KeyUpdate writer"))?;
                        pending.store(true, Ordering::Release);
                    }
                    return Ok(());
                }
                _ => return Err(invalid("unexpected TLS post-handshake message")),
            }
        }
        Ok(())
    }

    pub(super) fn answer_key_update(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        if let Some(reply) = &self.post.reply {
            if reply.load(Ordering::Acquire) && reply.swap(false, Ordering::AcqRel) {
                // Seal the response under the old keys, then start at sequence 0.
                self.seal_record(0x16, &[24, 0, 0, 1, 0], out)?;
                self.update_traffic_secret()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_or_interleaved_key_updates_are_rejected() {
        let cipher = || Tls13Cipher::from_secret(Tls13Suite::Aes128GcmSha256, vec![1; 32]);
        for bad in [
            &[][..],
            &[24, 0, 0, 0],
            &[24, 0, 0, 2, 0, 0],
            &[24, 0, 0, 1, 2],
            &[24, 0, 0, 1, 0, 4],
        ] {
            assert!(cipher().handle_post_handshake(bad).is_err());
        }
        for fragment in [&[24, 0, 0, 1][..], &[4, 0, 1, 0, 24]] {
            let mut rx = cipher();
            rx.handle_post_handshake(fragment).unwrap();
            assert!(rx.check_handshake_boundary().is_err());
            let mut wire = Vec::new();
            cipher().seal_into(0x17, b"data", &mut wire).unwrap();
            let (header, body) = wire.split_at_mut(5);
            assert!(rx.open_in_place(header.try_into().unwrap(), body).is_err());
        }
    }
}
