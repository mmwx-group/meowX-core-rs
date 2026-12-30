use crate::{config::invalid, record::Cipher, transport::BoxStream};
use argon2::{Algorithm, Argon2, Params, Version};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io,
    net::SocketAddrV4,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::oneshot,
};

fn direction(psk: &str, salt: &[u8]) -> io::Result<Cipher> {
    let mut derived = [0; 32];
    let params =
        Params::new(8, 3, 1, Some(32)).map_err(|_| invalid("invalid Snell KDF parameters"))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(psk.as_bytes(), salt, &mut derived)
        .map_err(|_| invalid("Snell key derivation failed"))?;
    Cipher::new(&aead::AES_128_GCM, &derived[..16])
}
#[path = "snell_profile.rs"]
mod profile;
pub(crate) use profile::Profile;

struct Records {
    cipher: Option<Cipher>,
    profile: Option<Arc<Profile>>,
    seq: u32,
}
impl Records {
    fn new(psk: &str, salt: &[u8], profile: Option<Arc<Profile>>, raw: bool) -> io::Result<Self> {
        Ok(Self {
            cipher: if raw {
                None
            } else {
                Some(direction(psk, salt)?)
            },
            profile,
            seq: 0,
        })
    }
    fn encode(&mut self, plain: &[u8], legacy_padding: usize, out: &mut Vec<u8>) -> io::Result<()> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(invalid("Snell record sequence exhausted"))?;
        let prefix_len = self.profile.as_deref().map_or(0, |p| p.prefix(seq));
        let pad = self
            .profile
            .as_deref()
            .map_or(legacy_padding, |p| p.padding(seq, plain.len(), prefix_len));
        let mut header = [4, 0, 0, 0, 0, 0, 0];
        header[3..5].copy_from_slice(&(pad as u16).to_be_bytes());
        header[5..].copy_from_slice(&(plain.len() as u16).to_be_bytes());
        let Some(cipher) = &mut self.cipher else {
            out.extend_from_slice(&header);
            out.extend_from_slice(plain);
            return Ok(());
        };
        if let Some(profile) = &self.profile {
            let start = out.len();
            let body_len = if plain.is_empty() {
                0
            } else {
                plain.len() + 16
            };
            out.resize(start + prefix_len + 23 + pad + body_len, 0);
            let (prefix, record) = out[start..].split_at_mut(prefix_len);
            let (sealed_header, record) = record.split_at_mut(23);
            let (padding, body) = record.split_at_mut(pad);
            profile.fill(seq, prefix);
            profile.fill(seq, padding);
            sealed_header[..7].copy_from_slice(&header);
            cipher.seal_record_part(sealed_header, prefix)?;
            if !plain.is_empty() {
                body[..plain.len()].copy_from_slice(plain);
                cipher.seal_record_part(body, padding)?;
                profile.mix(seq, padding, body);
            }
            return Ok(());
        }
        cipher.seal(&header, out)?;
        let start = out.len();
        if !plain.is_empty() {
            out.resize(start + pad, 0);
            if pad > 0 {
                SystemRandom::new()
                    .fill(&mut out[start..])
                    .map_err(|_| invalid("random padding unavailable"))?;
            }
            cipher.seal(plain, out)?;
            for i in (0..pad.min(plain.len() + 16)).step_by(2) {
                out.swap(start + i, start + pad + i);
            }
        }
        Ok(())
    }
    async fn read<'b>(
        &mut self,
        rr: &mut (impl tokio::io::AsyncRead + Unpin),
        buf: &'b mut Vec<u8>,
        version: u8,
    ) -> io::Result<Option<&'b [u8]>> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(invalid("Snell record sequence exhausted"))?;
        let prefix_len = self.profile.as_deref().map_or(0, |p| p.prefix(seq));
        let mut prefix_and_header = [0; profile::MAX_PREFIX + 23];
        let hlen = if self.cipher.is_some() { 23 } else { 7 };
        let wire_header = &mut prefix_and_header[..prefix_len + hlen];
        // EOF at a record boundary is a valid remote half-close.
        let n = rr.read(wire_header).await?;
        if n == 0 {
            return Ok(None);
        }
        rr.read_exact(&mut wire_header[n..]).await?;
        let (prefix, header) = wire_header.split_at_mut(prefix_len);
        let h = if let Some(cipher) = &mut self.cipher {
            cipher.open_with(header, prefix)?
        } else {
            header
        };
        if h[0] != 4 {
            return Err(invalid("invalid Snell record header"));
        }
        let pad = u16::from_be_bytes([h[3], h[4]]) as usize;
        let n = u16::from_be_bytes([h[5], h[6]]) as usize;
        if version == 6 && self.profile.is_none() && (pad != 0 || h[1..3] != [0, 0]) {
            return Err(invalid("invalid unshaped Snell header"));
        }
        if version < 6 && (n > 16383 || pad > 16383 || (n == 0 && pad != 0)) {
            return Err(invalid("invalid Snell frame length"));
        }
        let tag = if self.cipher.is_some() && n > 0 {
            16
        } else {
            0
        };
        buf.resize(pad + n + tag, 0);
        rr.read_exact(buf).await?;
        if n == 0 {
            return Ok(Some(&[]));
        }
        let (padding, body) = buf.split_at_mut(pad);
        let Some(cipher) = &mut self.cipher else {
            return Ok(Some(body));
        };
        if let Some(profile) = &self.profile {
            profile.mix(seq, padding, body);
            return Ok(Some(cipher.open_with(body, padding)?));
        }
        for i in (0..pad.min(body.len())).step_by(2) {
            std::mem::swap(&mut padding[i], &mut body[i]);
        }
        Ok(Some(cipher.open(body)?))
    }
}

// An idle connection owns both directional nonces and the shaping window.
// The waiting reader evicts FIN/RST and unexpected records before checkout.
struct Session {
    network: u64,
    wire: BoxStream,
    enc: Records,
    dec: Records,
    window: usize,
    limit: usize,
    last_write: Instant,
}
type Checkout = oneshot::Sender<Session>;
struct Idle {
    network: u64,
    request: oneshot::Sender<Checkout>,
}
#[derive(Default)]
pub(crate) struct Pool(Mutex<Vec<Idle>>);
impl Pool {
    async fn take(&self) -> Option<Session> {
        loop {
            let idle = self.0.lock().unwrap().pop()?;
            // Do not wait for a reader on a retired tunnel's runtime.
            if idle.network != crate::dns::network_epoch() {
                continue;
            }
            let (get, result) = oneshot::channel();
            if idle.request.send(get).is_ok() {
                if let Ok(session) = result.await {
                    if session.network == crate::dns::network_epoch() {
                        return Some(session);
                    }
                }
            }
        }
    }
    fn put(&self, mut session: Session) {
        let (request, checkout) = oneshot::channel::<Checkout>();
        {
            let mut idle = self.0.lock().unwrap();
            if session.network != crate::dns::network_epoch() {
                return;
            }
            idle.retain(|entry| entry.network == session.network && !entry.request.is_closed());
            if idle.len() >= 10 {
                idle.remove(0);
            }
            idle.push(Idle {
                network: session.network,
                request,
            });
        }
        tokio::spawn(async move {
            let mut unexpected = [0];
            tokio::select! {
                biased;
                _ = session.wire.read(&mut unexpected) => {}
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                result = checkout => if let Ok(send) = result { let _ = send.send(session); }
            }
        });
    }
}

fn datagram_len(value: u16, limit: usize) -> io::Result<usize> {
    let len = usize::from(value);
    if len == 0 || len > limit {
        return Err(invalid("invalid Snell datagram length"));
    }
    Ok(len)
}

async fn upload_udp(
    app: &mut (impl AsyncRead + Unpin),
    remote: &mut (impl AsyncWrite + Unpin),
    encoder: &mut Records,
    limit: usize,
) -> io::Result<()> {
    let mut app = BufReader::with_capacity(64 * 1024, app);
    let mut first = vec![0; limit];
    let mut wire = Vec::new();
    loop {
        let len = datagram_len(app.read_u16().await?, limit)?;
        app.read_exact(&mut first[..len]).await?;
        wire.clear();
        encoder.encode(&first[..len], 0, &mut wire)?;

        // Batch complete datagrams that are already buffered.
        let mut tail = app.buffer();
        let available = tail.len();
        for _ in 1..32 {
            let Some(header) = tail.first_chunk::<2>() else {
                break;
            };
            let len = datagram_len(u16::from_be_bytes(*header), limit)?;
            let Some(payload) = tail.get(2..len + 2) else {
                break;
            };
            encoder.encode(payload, 0, &mut wire)?;
            tail = &tail[len + 2..];
        }
        let consumed = available - tail.len();
        app.consume(consumed);
        remote.write_all(&wire).await?;
    }
}

pub async fn relay(
    mut client: crate::observe::Metered,
    connect: impl std::future::Future<Output = io::Result<BoxStream>>,
    dst: SocketAddrV4,
    hostname: Option<&str>,
    node: &crate::config::Proxy,
    udp: bool,
    chained: bool,
) -> io::Result<()> {
    let profile = node.snell_profile.as_ref();
    let version = node.version.ok_or(invalid("missing Snell version"))?;
    let psk = node.psk.as_deref().ok_or(invalid("missing Snell psk"))?;
    let raw = node.mode.as_deref() == Some("unsafe-raw");
    let reuse = node.reuse && !udp && !chained;
    let idle = if reuse {
        node.snell_pool.take().await
    } else {
        None
    };
    let fresh = idle.is_none();
    // Keep the original network even if a handover happens during checkout or dialing.
    let network = idle
        .as_ref()
        .map_or_else(crate::dns::network_epoch, |s| s.network);
    let (mut remote, mut enc, decoder, mut opening, mut window, mut limit, mut last) =
        if let Some(s) = idle {
            (
                s.wire,
                s.enc,
                Some(s.dec),
                Vec::new(),
                s.window,
                s.limit,
                s.last_write,
            )
        } else {
            let wire = tokio::time::timeout(Duration::from_secs(10), connect).await??;
            let wire: BoxStream = if version == 6 {
                // Keep the read-ahead with the connection when it returns to the pool.
                Box::new(BufReader::with_capacity(64 * 1024, wire))
            } else {
                wire
            };
            let mut salt = [0; 16];
            SystemRandom::new()
                .fill(&mut salt)
                .map_err(|_| invalid("random salt unavailable"))?;
            let enc = Records::new(psk, &salt, profile.cloned(), raw)?;
            let opening = if raw {
                Vec::new()
            } else if let Some(p) = profile {
                p.salt_block(&salt)
            } else {
                salt.to_vec()
            };
            (wire, enc, None, opening, 0, 0, Instant::now())
        };
    let host = hostname
        .map(str::to_owned)
        .unwrap_or_else(|| dst.ip().to_string());
    if host.len() > 255 {
        return Err(invalid("Snell destination name too long"));
    }
    let mut req = vec![1, if udp { 6 } else { 5 }, 0];
    if !udp {
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&dst.port().to_be_bytes());
    }
    let mut extra = [0];
    SystemRandom::new()
        .fill(&mut extra)
        .map_err(|_| invalid("random padding unavailable"))?;
    let pad = if version == 6 || !fresh {
        0
    } else {
        256 + usize::from(extra[0])
    };
    // The CONNECT request and early client data may share a Snell record. The
    // bounded wait also lets server-first protocols send their greeting promptly.
    if version < 6 && !udp {
        let header_len = req.len();
        req.resize(1460 - 55 - pad, 0);
        let n = match tokio::time::timeout(
            Duration::from_millis(2),
            client.read(&mut req[header_len..]),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => 0,
        };
        req.truncate(header_len + n);
    }
    if fresh {
        limit = 1460 - 55 - pad;
    }
    if let Some(p) = profile {
        p.chunk(enc.seq, &mut window, last.elapsed());
    }
    last = Instant::now();
    enc.encode(&req, pad, &mut opening)?;
    remote.write_all(&opening).await?;
    remote.flush().await?;
    let (mut ra, mut wa) = client.split();
    let (mut rr, mut wr) = tokio::io::split(remote);
    let (ready, ack) = tokio::sync::oneshot::channel();
    let upload = async {
        let max_record = if version == 6 { 65535 } else { 16383 };
        if udp {
            tokio::time::timeout(Duration::from_secs(10), ack)
                .await?
                .map_err(|_| invalid("Snell UDP handshake closed"))?;
            return upload_udp(&mut ra, &mut wr, &mut enc, max_record).await;
        }
        let mut buf = vec![0; max_record];
        let mut wire = Vec::new();
        loop {
            limit = if let Some(profile) = profile {
                profile.chunk(enc.seq, &mut window, last.elapsed())
            } else if version == 6 {
                max_record
            } else if last.elapsed() >= Duration::from_secs(31) {
                1421
            } else {
                (limit + 1421).min(max_record)
            };
            let n = ra.read(&mut buf[..limit]).await?;
            last = Instant::now();
            wire.clear();
            enc.encode(&buf[..n], 0, &mut wire)?;
            wr.write_all(&wire).await?;
            if n == 0 {
                break;
            }
        }
        if !reuse {
            wr.shutdown().await?;
        }
        Ok::<(), io::Error>(())
    };
    let download = async {
        let mut dec = if let Some(dec) = decoder {
            dec
        } else {
            let mut peer_salt = [0; 16];
            if let Some(p) = profile {
                let mut block = vec![0; p.salt_len];
                rr.read_exact(&mut block).await?;
                peer_salt = p.salt(&block);
            } else if !raw {
                rr.read_exact(&mut peer_salt).await?;
            }
            Records::new(psk, &peer_salt, profile.cloned(), raw)?
        };
        let mut first = true;
        let mut ready = Some(ready);
        let mut buf = Vec::new();
        loop {
            let Some(data) = dec.read(&mut rr, &mut buf, version).await? else {
                if first {
                    return Err(invalid("missing Snell response"));
                }
                wa.shutdown().await?;
                return Ok::<_, io::Error>(None);
            };
            if data.is_empty() && !first {
                break;
            }
            if first && data.first() != Some(&0) {
                return Err(invalid("Snell connect refused"));
            }
            if let Some(ready) = ready.take() {
                let _ = ready.send(());
            }
            let payload = &data[usize::from(first)..];
            if udp {
                if !payload.is_empty() {
                    let length = (payload.len() as u16).to_be_bytes();
                    wa.write_all_buf(&mut bytes::Buf::chain(length.as_slice(), payload))
                        .await?;
                }
            } else {
                wa.write_all(payload).await?;
            }
            first = false;
        }
        wa.shutdown().await?;
        Ok(Some(dec))
    };
    let (_, decoder) = tokio::try_join!(upload, download)?;
    if reuse {
        if let Some(dec) = decoder {
            node.snell_pool.put(Session {
                network,
                wire: rr.unsplit(wr),
                enc,
                dec,
                window,
                limit,
                last_write: last,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_network_session_is_discarded_even_during_checkout() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::control::RT.block_on(check_stale_sessions());
    }

    async fn check_stale_sessions() {
        let pool = Pool::default();
        let stale = || Session {
            network: crate::dns::network_epoch().wrapping_sub(1),
            wire: Box::new(tokio::io::duplex(64).0),
            enc: Records::new("", &[], None, true).unwrap(),
            dec: Records::new("", &[], None, true).unwrap(),
            window: 0,
            limit: 0,
            last_write: Instant::now(),
        };
        pool.put(stale());
        assert!(pool.0.lock().unwrap().is_empty());

        let (request, checkout) = oneshot::channel::<Checkout>();
        pool.0.lock().unwrap().push(Idle {
            network: crate::dns::network_epoch().wrapping_sub(1),
            request,
        });
        let stale_reader = async { assert!(checkout.await.is_err()) };
        let (_, session) = tokio::join!(stale_reader, pool.take());
        assert!(session.is_none());

        let (request, checkout) = oneshot::channel::<Checkout>();
        pool.0.lock().unwrap().push(Idle {
            network: crate::dns::network_epoch(),
            request,
        });
        let late = async { assert!(checkout.await.unwrap().send(stale()).is_ok()) };
        let (_, session) = tokio::join!(late, pool.take());
        assert!(session.is_none());
    }

    #[tokio::test]
    async fn snell_v6_udp_batches_preserve_each_datagram() {
        let psk = "snell-v6-udp-test";
        let salt = [72; 16];
        let profile = Arc::new(Profile::new(psk));
        let mut enc = Records::new(psk, &salt, Some(profile.clone()), false).unwrap();
        let mut dec = Records::new(psk, &salt, Some(profile), false).unwrap();
        let packets = [vec![1; 1200], vec![2; 31], vec![3; 65535], vec![4; 32]];
        let mut framed = Vec::new();
        for packet in &packets {
            framed.extend_from_slice(&(packet.len() as u16).to_be_bytes());
            framed.extend_from_slice(packet);
        }
        let mut wire = Vec::new();
        let error = upload_udp(&mut framed.as_slice(), &mut wire, &mut enc, 65535)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

        let mut wire = wire.as_slice();
        let mut plain = Vec::new();
        for packet in &packets {
            assert_eq!(
                dec.read(&mut wire, &mut plain, 6).await.unwrap(),
                Some(packet.as_slice())
            );
        }
        assert!(dec.read(&mut wire, &mut plain, 6).await.unwrap().is_none());
    }
}
