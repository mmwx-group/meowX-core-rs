#[path = "shadowsocks_read.rs"]
mod read;
#[path = "shadowsocks_udp.rs"]
mod udp;
use crate::record::Cipher;
use crate::{config::invalid, transport::BoxStream};
use aes::cipher::{BlockEncrypt, KeyInit};
use base64::{engine::general_purpose::STANDARD, Engine};
use md5::{Digest, Md5};
use ring::{
    aead, hkdf,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io,
    net::SocketAddrV4,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

pub struct Method {
    alg: &'static aead::Algorithm,
    modern: bool,
    keys: Vec<Vec<u8>>,
}
impl Method {
    pub fn new(cipher: &str, password: &str) -> io::Result<Self> {
        let alg = match cipher {
            "aes-128-gcm" | "2022-blake3-aes-128-gcm" => &aead::AES_128_GCM,
            "aes-256-gcm" | "2022-blake3-aes-256-gcm" => &aead::AES_256_GCM,
            "chacha20-ietf-poly1305" | "2022-blake3-chacha20-poly1305" => &aead::CHACHA20_POLY1305,
            _ => return Err(invalid("unsupported Shadowsocks cipher")),
        };
        let modern = cipher.starts_with("2022-");
        let mut keys = Vec::new();
        if modern {
            for k in password.split(':') {
                let key = STANDARD
                    .decode(k)
                    .map_err(|_| invalid("invalid Shadowsocks PSK"))?;
                if key.len() != alg.key_len() {
                    return Err(invalid("wrong Shadowsocks PSK length"));
                }
                keys.push(key);
            }
            if keys.len() > 1 && alg == &aead::CHACHA20_POLY1305 {
                return Err(invalid("identity headers require AES"));
            }
        } else {
            let mut key = Vec::new();
            let mut prev = Vec::new();
            while key.len() < alg.key_len() {
                let mut d = Md5::new();
                d.update(prev);
                d.update(password.as_bytes());
                prev = d.finalize().to_vec();
                key.extend(&prev);
            }
            key.truncate(alg.key_len());
            keys.push(key);
        }
        Ok(Self { alg, modern, keys })
    }
    fn subkey(&self, salt: &[u8]) -> io::Result<Vec<u8>> {
        let master = self.keys.last().unwrap();
        let mut key = vec![0; self.alg.key_len()];
        if self.modern {
            let digest =
                blake3::derive_key("shadowsocks 2022 session subkey", &[master, salt].concat());
            key.copy_from_slice(&digest[..self.alg.key_len()]);
        } else {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(master);
            prk.expand(&[b"ss-subkey"], self.alg)
                .and_then(|okm| okm.fill(&mut key))
                .map_err(|_| invalid("Shadowsocks HKDF failed"))?;
        }
        Ok(key)
    }
    pub(crate) fn classic_aes128(&self) -> bool {
        !self.modern && self.alg == &aead::AES_128_GCM
    }
    fn direction(&self, salt: &[u8]) -> io::Result<Cipher> {
        Cipher::new(self.alg, &self.subkey(salt)?)
    }
    fn stream_direction(&self, salt: &[u8]) -> io::Result<Cipher> {
        Cipher::stream(self.alg, &self.subkey(salt)?)
    }
    fn identities(&self, salt: &[u8], dst: &mut Vec<u8>) {
        for pair in self.keys.windows(2) {
            let key = blake3::derive_key(
                "shadowsocks 2022 identity subkey",
                &[&pair[0][..], salt].concat(),
            );
            let hash = blake3::hash(&pair[1]);
            let mut block = aes::Block::clone_from_slice(&hash.as_bytes()[..16]);
            if self.alg.key_len() == 16 {
                aes::Aes128::new_from_slice(&key[..16])
                    .unwrap()
                    .encrypt_block(&mut block);
            } else {
                aes::Aes256::new_from_slice(&key)
                    .unwrap()
                    .encrypt_block(&mut block);
            }
            dst.extend_from_slice(&block);
        }
    }
    pub async fn relay(
        &self,
        mut app: crate::observe::Metered,
        mut remote: BoxStream,
        dst: SocketAddrV4,
        hostname: Option<&str>,
    ) -> io::Result<()> {
        let half_close = app.session();
        let mut salt = vec![0; self.alg.key_len()];
        let rng = SystemRandom::new();
        rng.fill(&mut salt)
            .map_err(|_| invalid("random salt unavailable"))?;
        let mut enc = self.stream_direction(&salt)?;
        let mut addr = crate::datagram::socks_address(dst, hostname)?;
        let mut intro = salt.clone();
        if self.modern {
            self.identities(&salt, &mut intro);
            let mut random = [0_u8; 256];
            rng.fill(&mut random)
                .map_err(|_| invalid("random padding unavailable"))?;
            let pad = 1 + usize::from(random[0]) % 255;
            addr.extend_from_slice(&(pad as u16).to_be_bytes());
            addr.extend_from_slice(&random[1..1 + pad]);
            let mut fixed = vec![0];
            fixed.extend_from_slice(&epoch()?.to_be_bytes());
            fixed.extend_from_slice(&(addr.len() as u16).to_be_bytes());
            enc.seal(&fixed, &mut intro)?;
            enc.seal(&addr, &mut intro)?;
        } else {
            enc.record(&addr, &mut intro)?;
        }
        remote.write_all(&intro).await?;
        remote.flush().await?;
        let (mut ra, mut wa) = app.split();
        let (mut rr, mut wr) = tokio::io::split(remote);
        let limit = if self.modern { 65535 } else { 16383 };
        let upload = async {
            let mut wire = vec![0; limit + 34];
            loop {
                let n = ra.read(&mut wire[18..18 + limit]).await?;
                if n == 0 {
                    break;
                }
                wire[..2].copy_from_slice(&(n as u16).to_be_bytes());
                enc.seal_record_part(&mut wire[..18], &[])?;
                enc.seal_record_part(&mut wire[18..18 + n + 16], &[])?;
                wr.write_all(&wire[..n + 34]).await?;
            }
            wr.shutdown().await
        };
        let download = async {
            let mut server_salt = vec![0; self.alg.key_len()];
            if !read_record_start(&mut rr, &mut server_salt).await? {
                return wa.shutdown().await;
            }
            if salt == server_salt {
                return Err(invalid("reflected Shadowsocks salt"));
            }
            let classic_aes128 = self.classic_aes128();
            let mut dec = if classic_aes128 {
                self.direction(&server_salt)?
            } else {
                self.stream_direction(&server_salt)?
            };
            let mut wire = Vec::new();
            if self.modern {
                let len = 11 + salt.len();
                wire.resize(len + 16, 0);
                rr.read_exact(&mut wire).await?;
                let head = dec.open(&mut wire)?;
                let ts = u64::from_be_bytes(head[1..9].try_into().unwrap());
                if head[0] != 1 || epoch()?.abs_diff(ts) > 30 || head[9..9 + salt.len()] != salt {
                    return Err(invalid("invalid Shadowsocks 2022 response"));
                }
                let n = u16::from_be_bytes(head[len - 2..].try_into().unwrap()) as usize;
                wire.resize(n + 16, 0);
                rr.read_exact(&mut wire).await?;
                wa.write_all(dec.open(&mut wire)?).await?;
            }
            read::download(rr, wa, dec, limit, classic_aes128).await
        };
        crate::relay::join_half_closed(half_close, upload, download).await
    }
}
fn epoch() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}
async fn read_record_start<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let n = r.read(buf).await?;
    if n == 0 {
        return Ok(false);
    }
    r.read_exact(&mut buf[n..]).await?;
    Ok(true)
}
