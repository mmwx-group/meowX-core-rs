//! UDP 包的混淆。`salamander` 和 Hysteria2 的相同；xwan 另有五种，多一层校验，不是自己人发来的包直接丢掉：
//!
//! 头 | 随机数 8 字节 | AES-256-GCM(长度 2 字节 | 原来的包 | 补零) | 校验 16 字节
use crate::config::invalid;
use blake2::{digest::consts::U32, Blake2b, Digest};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hkdf::{Salt, HKDF_SHA256},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
};

/// 随机数，也是 Salamander 的盐
const NONCE: usize = 8;
const TAG: usize = 16;
/// 头以外多出来的
const EXTRA: usize = NONCE + 2 + TAG;
/// 短于这么多的包随机补零，免得长度说出它是什么。补完最多 1244，离规定的 1380 还远
const PAD_BELOW: usize = 1100;
const MAX_PAD: usize = 96;
const STUN: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// 没有头，全是随机字节
    Aes,
    /// 早已建立的 QUIC 连接
    Quic,
    /// 通话的 STUN
    Stun,
    /// 通话的 DTLS 1.2 数据
    Dtls,
    /// 可打印字符：有些防火墙放行这样开头的包
    Ascii,
}
impl Kind {
    fn header(self) -> usize {
        match self {
            Kind::Aes => 0,
            Kind::Quic => 9,
            Kind::Stun => 20,
            Kind::Dtls => 13,
            Kind::Ascii => 6,
        }
    }
}

/// 节点选的混淆和它的密钥
#[derive(Clone)]
pub(crate) enum Obfs {
    Salamander(Arc<[u8]>),
    Sealed(Kind, Arc<LessSafeKey>),
}
impl Obfs {
    /// `xwan`：除了 `salamander`，还可以用 xwan 自己的几种
    pub(crate) fn new(name: &str, password: &str, xwan: bool) -> io::Result<Self> {
        let kind = match name.to_ascii_lowercase().as_str() {
            "salamander" => return Ok(Self::Salamander(password.as_bytes().into())),
            "aes" if xwan => Kind::Aes,
            "quic" if xwan => Kind::Quic,
            "stun" if xwan => Kind::Stun,
            "dtls" if xwan => Kind::Dtls,
            "ascii" if xwan => Kind::Ascii,
            _ => return Err(invalid("unknown QUIC obfuscation")),
        };
        let key = Salt::new(HKDF_SHA256, b"mmw-d1-obfs-v2").extract(password.as_bytes());
        let key = key
            .expand(&[b"aead"], &AES_256_GCM)
            .map_err(|_| invalid("invalid obfuscation password"))?;
        Ok(Self::Sealed(
            kind,
            Arc::new(LessSafeKey::new(UnboundKey::from(key))),
        ))
    }

    /// 通话开头的样子，第一次往一个地址发包之前先发出去。服务端校验不过，直接丢掉
    pub(crate) fn greetings(&self) -> io::Result<Vec<Vec<u8>>> {
        let Self::Sealed(kind @ (Kind::Stun | Kind::Dtls), _) = self else {
            return Ok(Vec::new());
        };
        (0..2).map(|_| greeting(*kind)).collect()
    }
}

fn greeting(kind: Kind) -> io::Result<Vec<u8>> {
    let mut random = [0; 256];
    fill(&mut random)?;
    let (pick, random) = (random[0], &random[1..]);
    let mut b;
    if kind == Kind::Stun {
        // 绑定请求，带一个软件名
        let n = 8 + 4 * (pick % 8);
        b = random[..20 + usize::from(n)].to_vec();
        b[..4].copy_from_slice(&[0, 1, 0, n]);
        b[4..8].copy_from_slice(&STUN);
        b[20..24].copy_from_slice(&[0x80, 0x22, 0, n - 4]);
    } else {
        // ClientHello
        let n = 96 + pick % 64;
        b = random[..13 + usize::from(n)].to_vec();
        b[..13].copy_from_slice(&[0x16, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, n]);
        b[13..27].copy_from_slice(&[1, 0, 0, n - 12, 0, 0, 0, 0, 0, 0, 0, n - 12, 0xfe, 0xfd]);
    }
    Ok(b)
}

fn fill(b: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(b)
        .map_err(|_| invalid("missing random bytes"))
}

fn mask(key: &[u8], salt: &[u8], payload: &mut [u8]) {
    let block = Blake2b::<U32>::new()
        .chain_update(key)
        .chain_update(salt)
        .finalize();
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= block[i % 32];
    }
}

fn nonce(random: &[u8]) -> Nonce {
    let mut nonce = *b"D1O2\0\0\0\0\0\0\0\0";
    nonce[4..].copy_from_slice(random);
    Nonce::assume_unique_for_key(nonce)
}

/// 一个 UDP 套接字上的混淆
pub(crate) struct Disguise {
    obfs: Obfs,
    /// `quic` 的连接 ID
    id: [u8; 8],
    /// `dtls` 的下一个序号
    sequence: AtomicU64,
}
impl Disguise {
    pub(crate) fn new(obfs: Obfs) -> io::Result<Self> {
        let mut random = [0; 12];
        fill(&mut random)?;
        let (id, sequence) = random.split_at(8);
        Ok(Self {
            obfs,
            id: id.try_into().unwrap(),
            sequence: u64::from(u32::from_be_bytes(sequence.try_into().unwrap())).into(),
        })
    }

    /// 把 `packet` 变成要发出去的样子，放在 `out` 里
    pub(crate) fn seal(&self, packet: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let mut random = [0; NONCE + 2 + 20];
        fill(&mut random)?;
        let (salt, random) = random.split_at(NONCE);
        out.clear();
        let (kind, key) = match &self.obfs {
            Obfs::Salamander(key) => {
                out.extend_from_slice(salt);
                out.extend_from_slice(packet);
                mask(key, salt, &mut out[NONCE..]);
                return Ok(());
            }
            Obfs::Sealed(kind, key) => (*kind, key),
        };
        let header = kind.header();
        let mut body = EXTRA + packet.len();
        if packet.len() < PAD_BELOW {
            body += usize::from(u16::from_be_bytes([random[0], random[1]])) % (MAX_PAD + 1);
        }
        if kind == Kind::Stun {
            body = body.next_multiple_of(4); // STUN 的长度都是这样
        }
        let len = (body as u16).to_be_bytes();
        out.extend_from_slice(&random[2..2 + header]);
        match kind {
            Kind::Aes => {}
            Kind::Quic => {
                out[0] = 0x40 | out[0] & 0x3f;
                out[1..].copy_from_slice(&self.id);
            }
            Kind::Stun => {
                out[..4].copy_from_slice(&[0, 1, len[0], len[1]]);
                out[4..8].copy_from_slice(&STUN);
            }
            Kind::Dtls => {
                let sequence = self.sequence.fetch_add(1, Relaxed).to_be_bytes();
                out[..5].copy_from_slice(&[0x17, 0xfe, 0xfd, 0, 1]);
                out[5..11].copy_from_slice(&sequence[2..]);
                out[11..].copy_from_slice(&len);
            }
            Kind::Ascii => out.iter_mut().for_each(|b| *b = b'!' + *b % 94),
        }
        out.extend_from_slice(salt);
        out.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        out.extend_from_slice(packet);
        out.resize(header + body - TAG, 0);
        let (head, plain) = out.split_at_mut(header + NONCE);
        let tag = key
            .seal_in_place_separate_tag(nonce(salt), Aad::from(&head[..header]), plain)
            .map_err(|_| invalid("cannot obfuscate this packet"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// 收到的 `b` 里原来的包；不是对端发的就没有
    pub(crate) fn open<'a>(&self, b: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let (kind, key) = match &self.obfs {
            Obfs::Salamander(key) => {
                let (salt, packet) = b.split_at_mut_checked(NONCE)?;
                mask(key, salt, packet);
                return Some(packet).filter(|p| !p.is_empty());
            }
            Obfs::Sealed(kind, key) => (*kind, key),
        };
        if b.len() <= kind.header() + EXTRA {
            return None;
        }
        let (head, rest) = b.split_at_mut(kind.header());
        let (random, sealed) = rest.split_at_mut(NONCE);
        let plain = key
            .open_in_place(nonce(random), Aad::from(&*head), sealed)
            .ok()?;
        let (len, packet) = plain.split_at_mut(2);
        packet.get_mut(..usize::from(u16::from_be_bytes([len[0], len[1]])))
    }
}
