//! Mieru v3, TCP underlay, one SOCKS CONNECT session per connection.
use crate::{config::invalid, transport::BoxStream};
use chacha20::{cipher::consts::U10, hchacha};
use ring::{
    aead, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::SocketAddrV4,
    num::NonZeroU32,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
};

fn seconds() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}
/// 对端段里的时间戳（Unix 分钟）能不能接受：与本地相差 2 分钟以内。
/// 0 一律接受：主控 / agent 的 mieru 服务端（xray fork 的 proxy/mieru）编码会话 / 数据段时从不填时间戳，已经部署的
/// 全是 0；以前照样校验，连这些节点 TCP、UDP 全部不通（mihomo 与 Go 内核都不拒）。会话号的比对不受影响。
fn timestamp_ok(minutes: u32, now_minutes: u32) -> bool {
    minutes == 0 || minutes.abs_diff(now_minutes) <= 2
}
fn random(bytes: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| invalid("system randomness unavailable"))
}
struct Direction<'a> {
    key: &'a [u8; 32],
    cipher: aead::LessSafeKey,
    nonce: [u8; 24],
}
impl<'a> Direction<'a> {
    fn subkey(key: &[u8; 32], nonce: &[u8; 24]) -> io::Result<aead::LessSafeKey> {
        // XChaCha20 uses HChaCha20(key, nonce[..16]) and a 96-bit nonce 0 || nonce[16..].
        let prefix: &[u8; 16] = nonce[..16].try_into().unwrap();
        let subkey = hchacha::<U10>(key.into(), prefix.into());
        let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &subkey)
            .map_err(|_| invalid("invalid Mieru key"))?;
        Ok(aead::LessSafeKey::new(key))
    }

    fn new(key: &'a [u8; 32], nonce: [u8; 24]) -> io::Result<Self> {
        Ok(Self {
            key,
            cipher: Self::subkey(key, &nonce)?,
            nonce,
        })
    }

    fn record_nonce(&self) -> aead::Nonce {
        let mut short = [0; 12];
        short[4..].copy_from_slice(&self.nonce[16..]);
        aead::Nonce::assume_unique_for_key(short)
    }

    fn advance(&mut self) -> io::Result<()> {
        for i in (0..self.nonce.len()).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                if i < 16 {
                    self.cipher = Self::subkey(self.key, &self.nonce)?;
                }
                return Ok(());
            }
        }
        Err(invalid("Mieru nonce exhausted"))
    }

    fn seal(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let start = out.len();
        out.extend_from_slice(bytes);
        let tag = self
            .cipher
            .seal_in_place_separate_tag(self.record_nonce(), aead::Aad::empty(), &mut out[start..])
            .map_err(|_| invalid("Mieru encryption failed"))?;
        out.extend_from_slice(tag.as_ref());
        self.advance()
    }

    fn open(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.cipher
            .open_in_place(self.record_nonce(), aead::Aad::empty(), data)
            .map_err(|_| invalid("invalid Mieru tag"))?;
        self.advance()
    }
    async fn send(
        &mut self,
        w: &mut (impl AsyncWrite + Unpin),
        id: u32,
        seq: u32,
        kind: u8,
        data: &[u8],
    ) -> io::Result<()> {
        let mut meta = [0; 32];
        meta[0] = kind;
        meta[2..6].copy_from_slice(&((seconds()? / 60) as u32).to_be_bytes());
        meta[6..10].copy_from_slice(&id.to_be_bytes());
        meta[10..14].copy_from_slice(&seq.to_be_bytes());
        let len = u16::try_from(data.len()).map_err(|_| invalid("Mieru frame too large"))?;
        let mut padding = [0; 250];
        let tail = if kind == 2 {
            random(&mut padding)?;
            100 + (usize::from(padding[0]) % 151)
        } else {
            0
        };
        if kind <= 5 {
            meta[15..17].copy_from_slice(&len.to_be_bytes());
            meta[17] = tail as u8;
        } else {
            meta[18..20].copy_from_slice(&4096u16.to_be_bytes());
            meta[22..24].copy_from_slice(&len.to_be_bytes());
        }
        let mut frame = Vec::with_capacity(48 + data.len() + 16 + tail);
        self.seal(&meta, &mut frame)?;
        if !data.is_empty() {
            self.seal(data, &mut frame)?;
        }
        frame.extend_from_slice(&padding[..tail]);
        w.write_all(&frame).await
    }
    async fn receive(
        &mut self,
        r: &mut (impl AsyncRead + Unpin),
        id: u32,
        payload: &mut Vec<u8>,
    ) -> io::Result<u8> {
        let mut meta = [0; 48];
        r.read_exact(&mut meta).await?;
        self.open(&mut meta)?;
        if meta[6..10] != id.to_be_bytes()
            || !timestamp_ok(u32::from_be_bytes(meta[2..6].try_into().unwrap()), (seconds()? / 60) as u32)
        {
            return Err(invalid("invalid Mieru session or timestamp"));
        }
        let (prefix, len, suffix) = match meta[0] {
            3..=5 if meta[14] == 0 => {
                let n = u16::from_be_bytes([meta[15], meta[16]]);
                if n > 1024 {
                    return Err(invalid("oversize Mieru control payload"));
                }
                (0, n, meta[17])
            }
            7 | 9 => (meta[21], u16::from_be_bytes([meta[22], meta[23]]), meta[24]),
            _ => return Err(invalid("invalid Mieru server frame")),
        };
        let mut pad = [0; 255];
        r.read_exact(&mut pad[..prefix as usize]).await?;
        payload.clear();
        if len != 0 {
            payload.resize(usize::from(len) + 16, 0);
            r.read_exact(payload).await?;
            self.open(payload)?;
            payload.truncate(usize::from(len));
        }
        r.read_exact(&mut pad[..suffix as usize]).await?;
        Ok(meta[0])
    }
}
fn response_len(data: &[u8]) -> io::Result<Option<usize>> {
    if data.len() < 4 {
        return Ok(None);
    }
    if data[..3] != [5, 0, 0] {
        return Err(invalid("Mieru CONNECT rejected"));
    }
    let size = match data[3] {
        1 => 10,
        4 => 22,
        3 if data.len() < 5 => return Ok(None),
        3 => 7 + usize::from(data[4]),
        _ => return Err(invalid("invalid Mieru SOCKS address")),
    };
    Ok((data.len() >= size).then_some(size))
}
#[path = "mieru_packet.rs"]
pub(crate) mod packet;
fn session_key(user: &str, password: &str) -> io::Result<[u8; 32]> {
    let time = (seconds()? + 60) / 120 * 120;
    let hash = Sha256::new()
        .chain_update(password.as_bytes())
        .chain_update([0])
        .chain_update(user.as_bytes())
        .finalize();
    let mut key = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(64).unwrap(),
        &Sha256::digest(time.to_be_bytes()),
        &hash,
        &mut key,
    );
    Ok(key)
}
pub async fn relay(
    mut client: crate::observe::Metered,
    mut wire: BoxStream,
    dst: SocketAddrV4,
    udp: bool,
    hostname: Option<&str>,
    user: &str,
    password: &str,
) -> io::Result<()> {
    let half_close = client.session();
    let key = session_key(user, password)?;
    let mut nonce = [0; 24];
    random(&mut nonce)?;
    for b in &mut nonce[..12] {
        *b = 0x21 + *b % 94;
    }
    let hint = Sha256::new()
        .chain_update(user.as_bytes())
        .chain_update(&nonce[..16])
        .finalize();
    nonce[20..].copy_from_slice(&hint[..4]);
    let mut send = Direction::new(&key, nonce)?;
    let mut sid = [0; 4];
    random(&mut sid)?;
    let id = u32::from_be_bytes(sid).max(1);
    let mut req = vec![5, if udp { 3 } else { 1 }, 0];
    let destination = if udp {
        SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0)
    } else {
        dst
    };
    req.extend(crate::datagram::socks_address(
        destination,
        if udp { None } else { hostname },
    )?);
    let mut payload = Vec::new();
    let (mut recv, initial) = tokio::time::timeout(Duration::from_secs(10), async {
        wire.write_all(&send.nonce).await?;
        send.send(&mut wire, id, 0, 2, &req).await?;
        let mut nonce = [0; 24];
        wire.read_exact(&mut nonce).await?;
        let mut recv = Direction::new(&key, nonce)?;
        let mut first = Vec::new();
        loop {
            let kind = recv.receive(&mut wire, id, &mut payload).await?;
            if matches!(kind, 4 | 5) {
                return Err(invalid("Mieru session closed during CONNECT"));
            }
            first.extend_from_slice(&payload);
            if let Some(n) = response_len(&first)? {
                return Ok((recv, first.split_off(n)));
            }
        }
    })
    .await??;
    let (mut from_app, mut to_app) = client.split();
    let (r, mut w) = tokio::io::split(wire);
    let mut r = tokio::io::BufReader::with_capacity(32 * 1024, r);
    let upload = async {
        let mut buf = [0; 16384];
        let mut seq = 1u32;
        loop {
            let n = from_app.read(&mut buf).await?;
            if n == 0 {
                send.send(&mut w, id, seq, 4, &[]).await?;
                return w.shutdown().await;
            }
            send.send(&mut w, id, seq, 6, &buf[..n]).await?;
            seq = seq.wrapping_add(1);
        }
    };
    let download = async {
        to_app.write_all(&initial).await?;
        loop {
            let kind = recv.receive(&mut r, id, &mut payload).await?;
            if matches!(kind, 4 | 5) {
                return to_app.shutdown().await;
            }
            to_app.write_all(&payload).await?;
        }
    };
    crate::relay::join_half_closed(half_close, upload, download).await
}

#[cfg(test)]
mod timestamp_tests {
    use super::timestamp_ok;

    #[test]
    fn zero_timestamp_is_accepted_others_must_be_within_two_minutes() {
        let now = 29_600_000;
        assert!(timestamp_ok(0, now));
        assert!(timestamp_ok(now, now));
        assert!(timestamp_ok(now - 2, now) && timestamp_ok(now + 2, now));
        assert!(!timestamp_ok(now - 3, now) && !timestamp_ok(now + 3, now));
        assert!(!timestamp_ok(1, now));
    }
}

#[cfg(test)]
mod cipher_tests {
    use super::*;
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        XChaCha20Poly1305,
    };

    #[test]
    fn matches_xchacha_across_subkey_boundary() {
        let key = [0x35; 32];
        let mut nonce = [0x72; 24];
        nonce[16..].fill(0xff);
        let reference = XChaCha20Poly1305::new((&key).into());
        let mut send = Direction::new(&key, nonce).unwrap();
        let mut recv = Direction::new(&key, nonce).unwrap();
        for size in [32, 1237, 0, 16384] {
            let plain = vec![0xa5; size];
            let original_nonce = nonce;
            let expected = reference.encrypt((&nonce).into(), plain.as_ref()).unwrap();
            let mut sealed = Vec::new();
            send.seal(&plain, &mut sealed).unwrap();
            assert_eq!(sealed, expected);
            *sealed.last_mut().unwrap() ^= 1;
            assert!(recv.open(&mut sealed).is_err());
            assert_eq!(recv.nonce, original_nonce);
            let mut received = expected;
            recv.open(&mut received).unwrap();
            assert_eq!(&received[..size], plain);
            for byte in nonce.iter_mut().rev() {
                *byte = byte.wrapping_add(1);
                if *byte != 0 {
                    break;
                }
            }
            assert_eq!(send.nonce, nonce);
            assert_eq!(recv.nonce, nonce);
        }
    }
}
