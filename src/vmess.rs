use crate::{config::invalid, transport::BoxStream};
use aes::cipher::{BlockEncrypt, KeyInit};
use md5::{Digest, Md5};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use sha2::Sha256;
use std::{
    io,
    net::SocketAddrV4,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

// The VMess header KDF nests HMAC functions; concatenating the path labels produces a different key.
fn nested(labels: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((key, rest)) = labels.split_last() else {
        return Sha256::digest(data).into();
    };
    let mut pad = [0u8; 64];
    pad[..key.len()].copy_from_slice(key);
    let inner: Vec<u8> = pad
        .iter()
        .map(|b| b ^ 0x36)
        .chain(data.iter().copied())
        .collect();
    let digest = nested(rest, &inner);
    let outer: Vec<u8> = pad.iter().map(|b| b ^ 0x5c).chain(digest).collect();
    nested(rest, &outer)
}
fn kdf(key: &[u8], labels: &[&[u8]]) -> [u8; 32] {
    let mut path: Vec<&[u8]> = vec![b"VMess AEAD KDF"];
    path.extend_from_slice(labels);
    nested(&path, key)
}
fn aead_key(alg: &'static aead::Algorithm, key: &[u8]) -> io::Result<aead::LessSafeKey> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(alg, key).map_err(|_| invalid("invalid VMess key"))?,
    ))
}
fn header_key(
    key: &[u8],
    iv: &[u8],
    key_label: &[u8],
    iv_label: &[u8],
    extra: &[&[u8]],
) -> io::Result<(aead::LessSafeKey, aead::Nonce)> {
    let mut labels = vec![key_label];
    labels.extend_from_slice(extra);
    let aes = aead_key(&aead::AES_128_GCM, &kdf(key, &labels)[..16])?;
    labels[0] = iv_label;
    let nonce = kdf(iv, &labels);
    Ok((
        aes,
        aead::Nonce::assume_unique_for_key(nonce[..12].try_into().unwrap()),
    ))
}
struct Body {
    key: boring::aead::AeadCtx,
    iv: [u8; 12],
    counter: u32,
}
impl Body {
    fn new(key: &[u8], iv: &[u8], chacha: bool) -> io::Result<Self> {
        let key = if chacha {
            let a = Md5::digest(key);
            let b = Md5::digest(a);
            boring::aead::AeadCtx::new(
                &boring::aead::Algorithm::chacha20_poly1305(),
                &[a.as_slice(), b.as_slice()].concat(),
                16,
            )
        } else {
            boring::aead::AeadCtx::new(&boring::aead::Algorithm::aes_128_gcm(), key, 16)
        }
        .map_err(|_| invalid("invalid VMess body key"))?;
        Ok(Self {
            key,
            iv: iv[..12].try_into().unwrap(),
            counter: 0,
        })
    }
    fn nonce(&mut self) -> io::Result<[u8; 12]> {
        let count =
            u16::try_from(self.counter).map_err(|_| invalid("VMess session nonce exhausted"))?;
        self.iv[..2].copy_from_slice(&count.to_be_bytes());
        self.counter += 1;
        Ok(self.iv)
    }

    /// Plaintext starts after the first length field. Make room for the remaining
    /// length fields and tags from the end, then seal in wire nonce order.
    fn seal_batch(&mut self, wire: &mut [u8], plain: usize, chunk: usize) -> io::Result<usize> {
        const OVERHEAD: usize = 2 + 16;
        let frames = plain.div_ceil(chunk).max(1);
        for i in (1..frames).rev() {
            let start = 2 + i * chunk;
            let end = 2 + ((i + 1) * chunk).min(plain);
            wire.copy_within(start..end, start + i * OVERHEAD);
        }
        let encoded = plain + frames * OVERHEAD;
        for (i, frame) in wire[..encoded].chunks_mut(chunk + OVERHEAD).enumerate() {
            let len = (plain - i * chunk).min(chunk);
            frame[..2].copy_from_slice(&((len + 16) as u16).to_be_bytes());
            let (payload, tag) = frame[2..].split_at_mut(len);
            let nonce = self.nonce()?;
            self.key
                .seal_in_place_mut(&nonce, payload, tag, &[])
                .map_err(|_| invalid("VMess body seal failed"))?;
        }
        Ok(encoded)
    }
}
fn checksum(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for b in bytes {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ ((0u32.wrapping_sub(crc & 1)) & 0xedb88320);
        }
    }
    !crc
}
pub async fn relay(
    mut client: crate::observe::Metered,
    mut remote: BoxStream,
    dst: SocketAddrV4,
    hostname: Option<&str>,
    uuid: Uuid,
    chacha: bool,
    udp: Option<crate::datagram::Codec>,
) -> io::Result<()> {
    let half_close = client.session();
    let mut random = [0; 45];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| invalid("missing random bytes"))?;
    let iv = &random[..16];
    let key = &random[16..32];
    let auth = random[32];
    let conn = &random[33..41];
    let cmd = Md5::digest(
        [
            uuid.as_bytes().as_slice(),
            b"c48619fe-8f02-49e0-b9e9-edf763e17e21",
        ]
        .concat(),
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let mut id = aes::Block::default();
    id[..8].copy_from_slice(&now.to_be_bytes());
    id[8..12].copy_from_slice(&random[41..45]);
    let crc = checksum(&id[..12]);
    id[12..].copy_from_slice(&crc.to_be_bytes());
    aes::Aes128::new_from_slice(&kdf(&cmd, &[b"AES Auth ID Encryption"])[..16])
        .unwrap()
        .encrypt_block(&mut id);
    let mut instruction = vec![1];
    instruction.extend_from_slice(iv);
    instruction.extend_from_slice(key);
    let command = udp.map_or(1, crate::datagram::Codec::v_command);
    instruction.extend_from_slice(&[auth, 1, if chacha { 4 } else { 3 }, 0, command]);
    if command != 3 {
        instruction.extend(crate::datagram::vmess_address(dst, hostname)?);
    }
    let fnv = instruction.iter().fold(2166136261u32, |h, b| {
        (h ^ u32::from(*b)).wrapping_mul(16777619)
    });
    instruction.extend_from_slice(&fnv.to_be_bytes());
    let mut length = (instruction.len() as u16).to_be_bytes().to_vec();
    let extra = [id.as_slice(), conn];
    let (lk, ln) = header_key(
        &cmd,
        &cmd,
        b"VMess Header AEAD Key_Length",
        b"VMess Header AEAD Nonce_Length",
        &extra,
    )?;
    lk.seal_in_place_append_tag(ln, aead::Aad::from(id.as_slice()), &mut length)
        .map_err(|_| invalid("header seal failed"))?;
    let (pk, pn) = header_key(
        &cmd,
        &cmd,
        b"VMess Header AEAD Key",
        b"VMess Header AEAD Nonce",
        &extra,
    )?;
    pk.seal_in_place_append_tag(pn, aead::Aad::from(id.as_slice()), &mut instruction)
        .map_err(|_| invalid("header seal failed"))?;
    remote
        .write_all(&[id.as_slice(), &length, conn, &instruction].concat())
        .await?;
    remote.flush().await?;
    let rk = Sha256::digest(key);
    let ri = Sha256::digest(iv);
    let mut enc = Body::new(key, iv, chacha)?;
    let dec = Body::new(&rk[..16], &ri[..16], chacha)?;
    let (mut ra, wa) = client.split();
    let (mut rr, mut wr) = tokio::io::split(remote);
    let upload = async {
        // Match the reference writer's bulk frame size. Keep the opening preface in
        // small records while the peer hands off its initial destination inspection.
        const TCP_CHUNK: usize = 15_000;
        let mut preface_left = 16 * 1024usize;
        const BATCH: usize = 4;
        let mut wire = vec![0; 4096 + 18];
        loop {
            let (n, chunk) = if command == 2 {
                let len = usize::from(ra.read_u16().await?);
                if len > 65519 {
                    return Err(invalid("oversized VMess UDP packet"));
                }
                if len == 0 {
                    continue;
                }
                if wire.len() < len + 18 {
                    wire.resize(len + 18, 0);
                }
                ra.read_exact(&mut wire[2..2 + len]).await?;
                (len, len)
            } else {
                let (limit, chunk) = if preface_left > 0 {
                    let n = preface_left.min(4096);
                    (n, n)
                } else {
                    if wire.len() < BATCH * (TCP_CHUNK + 18) {
                        wire.resize(BATCH * (TCP_CHUNK + 18), 0);
                    }
                    (BATCH * TCP_CHUNK, TCP_CHUNK)
                };
                // Use only immediately available bytes. Flush before waiting for
                // more input so a short request can always get its response.
                let segment = &mut wire[2..2 + limit];
                let n = match futures_util::FutureExt::now_or_never(ra.read(segment)) {
                    Some(result) => result?,
                    None => {
                        wr.flush().await?;
                        ra.read(segment).await?
                    }
                };
                preface_left = preface_left.saturating_sub(n);
                (n, chunk)
            };
            let encoded = enc.seal_batch(&mut wire, n, chunk)?;
            wr.write_all(&wire[..encoded]).await?;
            if command == 2 || n == 0 {
                wr.flush().await?;
            }
            if n == 0 {
                break;
            }
        }
        wr.shutdown().await
    };
    let download = async {
        let (rk, ri) = (&rk[..16], &ri[..16]);
        let (lk, ln) = header_key(
            rk,
            ri,
            b"AEAD Resp Header Len Key",
            b"AEAD Resp Header Len IV",
            &[],
        )?;
        let mut head = [0; 18];
        rr.read_exact(&mut head).await?;
        let hs = lk
            .open_in_place(ln, aead::Aad::empty(), &mut head)
            .map_err(|_| invalid("VMess response authentication failed"))?;
        let mut frame = vec![0; u16::from_be_bytes(hs.try_into().unwrap()) as usize + 16];
        rr.read_exact(&mut frame).await?;
        let (pk, pn) = header_key(rk, ri, b"AEAD Resp Header Key", b"AEAD Resp Header IV", &[])?;
        let response = pk
            .open_in_place(pn, aead::Aad::empty(), &mut frame)
            .map_err(|_| invalid("invalid VMess response header"))?;
        if response.len() < 4 || response[0] != auth {
            return Err(invalid("invalid VMess response"));
        }
        crate::record_reader::download(rr, wa, dec, command == 2).await
    };
    crate::relay::join_half_closed(half_close, upload, download).await
}

impl crate::record_reader::Decode for Body {
    const HEADER: usize = 2;
    const EMPTY_IS_FIN: bool = true;

    fn body_len(&mut self, header: &mut [u8]) -> io::Result<usize> {
        let n = usize::from(u16::from_be_bytes(header.try_into().unwrap()));
        if n < 16 {
            return Err(invalid("short VMess record"));
        }
        Ok(n)
    }

    fn open(&mut self, body: &mut [u8]) -> io::Result<usize> {
        let nonce = self.nonce()?;
        let (plain, tag) = body.split_at_mut(body.len() - 16);
        self.key
            .open_in_place_mut(&nonce, plain, tag, &[])
            .map_err(|_| invalid("invalid VMess body"))?;
        Ok(plain.len())
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use crate::record_reader::Decode;

    #[test]
    fn batches_preserve_record_boundaries_content_and_nonces() {
        for chacha in [false, true] {
            let mut tx = Body::new(&[91; 16], &[42; 16], chacha).unwrap();
            let mut rx = Body::new(&[91; 16], &[42; 16], chacha).unwrap();
            for (len, chunk) in [
                (1, 4096),
                (14_999, 15_000),
                (15_000, 15_000),
                (15_001, 15_000),
                (59_999, 15_000),
                (60_000, 15_000),
                (65_519, 65_519),
                (0, 15_000),
            ] {
                let frames = usize::div_ceil(len, chunk).max(1);
                let plain: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
                let mut wire = vec![0; len + frames * 18];
                wire[2..2 + len].copy_from_slice(&plain);
                assert_eq!(tx.seal_batch(&mut wire, len, chunk).unwrap(), wire.len());
                let mut parts = wire.as_mut_slice();
                for i in 0..frames {
                    let (head, rest) = parts.split_at_mut(2);
                    let (body, next) = rest.split_at_mut(rx.body_len(head).unwrap());
                    let count = rx.open(body).unwrap();
                    assert_eq!(&body[..count], &plain[i * chunk..len.min((i + 1) * chunk)]);
                    parts = next;
                }
                assert!(parts.is_empty());
            }
        }
    }
}
