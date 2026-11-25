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
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
};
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
    key: aead::LessSafeKey,
    iv: [u8; 12],
    counter: u32,
}
impl Body {
    fn new(key: &[u8], iv: &[u8], chacha: bool) -> io::Result<Self> {
        let key = if chacha {
            let a = Md5::digest(key);
            let b = Md5::digest(a);
            aead_key(
                &aead::CHACHA20_POLY1305,
                &[a.as_slice(), b.as_slice()].concat(),
            )?
        } else {
            aead_key(&aead::AES_128_GCM, key)?
        };
        Ok(Self {
            key,
            iv: iv[..12].try_into().unwrap(),
            counter: 0,
        })
    }
    fn nonce(&mut self) -> io::Result<aead::Nonce> {
        let count =
            u16::try_from(self.counter).map_err(|_| invalid("VMess session nonce exhausted"))?;
        self.iv[..2].copy_from_slice(&count.to_be_bytes());
        self.counter += 1;
        Ok(aead::Nonce::assume_unique_for_key(self.iv))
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
    let mut dec = Body::new(&rk[..16], &ri[..16], chacha)?;
    let (mut ra, mut wa) = client.split();
    let (read, mut wr) = tokio::io::split(remote);
    let mut rr = tokio::io::BufReader::with_capacity(64 * 1024, read);
    let upload = async {
        let mut buf = vec![0; 4096];
        let mut wire = Vec::with_capacity(buf.len() + 18);
        loop {
            let n = if command == 2 {
                let len = usize::from(ra.read_u16().await?);
                if len > 65519 {
                    return Err(invalid("oversized VMess UDP packet"));
                }
                if len == 0 {
                    continue;
                } // An empty VMess body signals EOF.
                buf.resize(len, 0);
                ra.read_exact(&mut buf).await?;
                len
            } else {
                ra.read(&mut buf).await?
            };
            wire.clear();
            wire.extend_from_slice(&((n + 16) as u16).to_be_bytes());
            wire.extend_from_slice(&buf[..n]);
            let nonce = enc.nonce()?;
            let tag = enc
                .key
                .seal_in_place_separate_tag(nonce, aead::Aad::empty(), &mut wire[2..])
                .map_err(|_| invalid("VMess body seal failed"))?;
            wire.extend_from_slice(tag.as_ref());
            wr.write_all(&wire).await?;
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
        let mut len = [0; 2];
        loop {
            if rr.read(&mut len[..1]).await? == 0 {
                break;
            }
            rr.read_exact(&mut len[1..]).await?;
            let n = u16::from_be_bytes(len) as usize;
            if n < 16 {
                return Err(invalid("short VMess record"));
            }
            frame.resize(n, 0);
            rr.read_exact(&mut frame).await?;
            let nonce = dec.nonce()?;
            let plain = dec
                .key
                .open_in_place(nonce, aead::Aad::empty(), &mut frame)
                .map_err(|_| invalid("invalid VMess body"))?;
            if plain.is_empty() {
                break;
            }
            if command == 2 {
                wa.write_u16(plain.len() as u16).await?;
            }
            wa.write_all(plain).await?;
        }
        wa.shutdown().await
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}
