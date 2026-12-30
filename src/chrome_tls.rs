//! 自己的 TLS 1.3 客户端：发 Chrome 156 指纹的 ClientHello（`chrome_hello`），节点设了 `client-fingerprint` 时用。
//! 照 MeowX iOS 客户端的 TLS13Client.swift 移植：ClientHello 自己拼，所以 REALITY 能在拼好的 ClientHello 里写认证
//! （BoringSSL / rustls 都不让动 ClientHello，也不交出 key share 的私钥）。
//!
//! - 套件：AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305；组：X25519MLKEM768、X25519，HelloRetryRequest 要的 P-256 / P-384
//! - 证书：标准校验沿用 rustls 的校验器（CA 链 + 主机名，或证书固定 / 跳过），CertificateVerify 签名照验；
//!   压缩证书（brotli，RFC 8879）先解压；REALITY 按叶证书的 HMAC 认证
//! - ALPS：服务端回了 application_settings，就在 Finished 前补一条自己的 EncryptedExtensions（不回的话服务端收到 Finished 就断）
//! - 读一次只读一条完整的记录，不预读：Vision / Miu 的直通（`Switch`）能在任意记录边界来回切
//! - 服务端只肯 TLS 1.2 时接着握 1.2（`chrome_tls12.rs`，ECDHE + AEAD）；REALITY 与 ECH 只有 1.3
use crate::{
    chrome_hello::{self as hello, EchHello, Template},
    reality::Reality,
    record_tls::Switch,
    transport::BoxStream,
};
use ring::{aead, agreement, digest, hkdf, hmac};
use std::{
    io::{self, Read},
    pin::Pin,
    sync::{atomic::Ordering::Relaxed, Arc},
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::rustls::{
    client::danger::ServerCertVerifier,
    internal::msgs::codec::Codec,
    pki_types::{CertificateDer, ServerName},
    DigitallySignedStruct,
};
use x25519_dalek::{PublicKey, StaticSecret};

#[path = "chrome_tls12.rs"]
mod tls12;

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
/// 明文 16 KiB，密文最多再加 256（RFC 8446 §5.2）
const MAX_PLAINTEXT: usize = 1 << 14;
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
/// 压缩证书解压后的上限：正常证书链几 KB，防压缩炸弹
const MAX_CERTIFICATE: usize = 256 << 10;
/// HelloRetryRequest 的 ServerHello.random（RFC 8446 §4.1.3）
const HELLO_RETRY: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// 服务端怎么认证
#[derive(Clone)]
pub enum Peer {
    /// CA 链 + 主机名（或证书固定 / 跳过，由传进来的校验器决定），CertificateVerify 签名照验
    Standard(Arc<dyn ServerCertVerifier>),
    Reality(Reality),
}

#[derive(Clone)]
pub struct Config {
    pub server_name: String,
    /// 空 = 照 Chrome 声明 h2 / http/1.1
    pub alpn: Vec<Vec<u8>>,
    pub peer: Peer,
    /// ECH（RFC 9849）：选好的一份配置；None 时 ClientHello 里是 ECH GREASE
    pub ech: Option<Arc<crate::ech::ClientConfig>>,
}

/// 服务端没接受 ECH（RFC 9849 §6.1.6）：外层握手已按 public_name 认证完、回了 ech_required。带着服务端在 EncryptedExtensions
/// 里给的新配置（ECHConfigList；没给是 None），调用方拿它重连一次（`ech::retry`）
#[derive(Debug)]
pub struct EchRejected(pub Option<Vec<u8>>);
impl std::fmt::Display for EchRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "TLS: server rejected ECH and sent new configs"
        } else {
            "TLS: server rejected ECH"
        })
    }
}
impl std::error::Error for EchRejected {}

/// accept_confirmation（RFC 9849 §7.2）：HKDF-Expand-Label(HKDF-Extract(0, ClientHelloInner.random), label, 摘要, 8)
fn ech_confirmation(suite: Suite, inner_random: &[u8; 32], transcript: &[u8], label: &[u8]) -> Vec<u8> {
    let prk = suite.extract(&[], inner_random);
    suite.expand_label(&prk, label, digest::digest(suite.hash, transcript).as_ref(), 8)
}
/// message_hash(ClientHello1)：走过 HelloRetryRequest 时握手摘要里代替第一个 ClientHello 的那条
fn message_hash(suite: Suite, client_hello: &[u8]) -> Vec<u8> {
    let mut synthetic = vec![254, 0, 0, suite.hash_len() as u8];
    synthetic.extend_from_slice(digest::digest(suite.hash, client_hello).as_ref());
    synthetic
}
/// 某个扩展的内容在消息里的下标范围（`find` 拿到的切片指向消息内部）
fn range_in(message: &[u8], part: &[u8]) -> std::ops::Range<usize> {
    let start = part.as_ptr() as usize - message.as_ptr() as usize;
    start..start + part.len()
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("TLS: {what}"))
}

#[derive(Clone, Copy)]
struct Suite {
    hash: &'static digest::Algorithm,
    hkdf: hkdf::Algorithm,
    hmac: hmac::Algorithm,
    aead: &'static aead::Algorithm,
}
fn suite(id: u16) -> Option<Suite> {
    use ring::{aead::*, digest::*};
    Some(match id {
        0x1301 => Suite { hash: &SHA256, hkdf: hkdf::HKDF_SHA256, hmac: hmac::HMAC_SHA256, aead: &AES_128_GCM },
        0x1302 => Suite { hash: &SHA384, hkdf: hkdf::HKDF_SHA384, hmac: hmac::HMAC_SHA384, aead: &AES_256_GCM },
        0x1303 => Suite { hash: &SHA256, hkdf: hkdf::HKDF_SHA256, hmac: hmac::HMAC_SHA256, aead: &CHACHA20_POLY1305 },
        _ => return None,
    })
}

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}
impl Suite {
    fn hash_len(&self) -> usize {
        self.hash.output_len()
    }
    /// HKDF-Extract：就是 HMAC(salt, ikm)
    fn extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(self.hmac, salt), ikm).as_ref().to_vec()
    }
    /// HKDF-Expand-Label（RFC 8446 §7.1）
    fn expand_label(&self, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let length = (len as u16).to_be_bytes();
        let label_len = [6 + label.len() as u8];
        let context_len = [context.len() as u8];
        let info = [&length[..], &label_len, b"tls13 ", label, &context_len, context];
        let mut out = vec![0; len];
        hkdf::Prk::new_less_safe(self.hkdf, secret)
            .expand(&info, Len(len))
            .and_then(|okm| okm.fill(&mut out))
            .expect("HKDF output length");
        out
    }
    fn derive(&self, secret: &[u8], label: &[u8], transcript: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, transcript, self.hash_len())
    }
    fn finished(&self, secret: &[u8], transcript: &[u8]) -> Vec<u8> {
        let key = self.expand_label(secret, b"finished", &[], self.hash_len());
        hmac::sign(&hmac::Key::new(self.hmac, &key), transcript).as_ref().to_vec()
    }
    fn empty_hash(&self) -> Vec<u8> {
        digest::digest(self.hash, &[]).as_ref().to_vec()
    }
}

/// 一个方向的记录加解密：密钥、IV、序号（nonce = IV ⊕ 序号）
/// 记录格式：TLS 1.3（内层类型、IV ⊕ 序号），或 TLS 1.2 的 AES-GCM（4 字节隐式 salt ‖ 8 字节显式 nonce，RFC 5288）与
/// ChaCha20-Poly1305（IV ⊕ 序号，RFC 7905）；1.2 的 AAD 是 序号 ‖ 类型 ‖ 版本 ‖ 明文长度
enum Format {
    Tls13 { suite: Suite, secret: Vec<u8> },
    Tls12Gcm,
    Tls12Chacha,
}
struct Direction {
    format: Format,
    key: aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}
impl Direction {
    fn new(suite: Suite, secret: Vec<u8>) -> Self {
        let key = suite.expand_label(&secret, b"key", &[], suite.aead.key_len());
        let iv = suite.expand_label(&secret, b"iv", &[], 12);
        Self {
            key: aead::LessSafeKey::new(aead::UnboundKey::new(suite.aead, &key).expect("AEAD key length")),
            iv: iv.try_into().unwrap(),
            format: Format::Tls13 { suite, secret },
            seq: 0,
        }
    }
    /// TLS 1.2：`iv` 是 key_block 里这一侧的 IV（GCM 4 字节 salt，ChaCha20 12 字节）
    fn tls12(algorithm: &'static aead::Algorithm, key: &[u8], iv: &[u8]) -> Self {
        let mut full = [0; 12];
        full[..iv.len()].copy_from_slice(iv);
        Self {
            format: if iv.len() == 4 { Format::Tls12Gcm } else { Format::Tls12Chacha },
            key: aead::LessSafeKey::new(aead::UnboundKey::new(algorithm, key).expect("AEAD key length")),
            iv: full,
            seq: 0,
        }
    }
    fn is_tls12(&self) -> bool {
        !matches!(self.format, Format::Tls13 { .. })
    }
    /// KeyUpdate：application_traffic_secret_N+1 = HKDF-Expand-Label(secret_N, "traffic upd", "", Hash.length)
    fn update(&mut self) {
        if let Format::Tls13 { suite, secret } = &self.format {
            let next = suite.derive(secret, b"traffic upd", &[]);
            *self = Self::new(*suite, next);
        }
    }
    /// 这条记录的序号（用完加一）与 nonce
    fn next(&mut self) -> io::Result<(u64, aead::Nonce)> {
        let seq = self.seq;
        self.seq = seq.checked_add(1).ok_or_else(|| bad("record sequence exhausted"))?;
        let mut nonce = self.iv;
        if matches!(self.format, Format::Tls12Gcm) {
            nonce[4..].copy_from_slice(&seq.to_be_bytes());
        } else {
            for (n, s) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
                *n ^= s;
            }
        }
        Ok((seq, aead::Nonce::assume_unique_for_key(nonce)))
    }
    fn tls12_aad(seq: u64, kind: u8, len: usize) -> [u8; 13] {
        let mut aad = [0; 13];
        aad[..8].copy_from_slice(&seq.to_be_bytes());
        aad[8..].copy_from_slice(&[kind, 3, 3, (len >> 8) as u8, len as u8]);
        aad
    }
    /// 加密成一条完整的记录（含 5B 头）追加到 `out`：明文只拷这一次，在 `out` 里原地加密。
    /// 出错时 `out` 里留着明文，调用方必须整个丢掉
    fn seal(&mut self, kind: u8, plaintext: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let (seq, nonce) = self.next()?;
        // 1.3 把类型放进密文末尾；1.2 的 GCM 在密文前带 8 字节显式 nonce
        let (outer, explicit, inner): (u8, &[u8], &[u8]) = match self.format {
            Format::Tls13 { .. } => (APPLICATION_DATA, &[], &[kind]),
            Format::Tls12Gcm => (kind, &seq.to_be_bytes(), &[]),
            Format::Tls12Chacha => (kind, &[], &[]),
        };
        let len = explicit.len() + plaintext.len() + inner.len() + self.key.algorithm().tag_len();
        let header = [outer, 3, 3, (len >> 8) as u8, len as u8];
        out.reserve(header.len() + len);
        out.extend_from_slice(&header);
        out.extend_from_slice(explicit);
        let start = out.len();
        out.extend_from_slice(plaintext);
        out.extend_from_slice(inner);
        let aad12 = Self::tls12_aad(seq, kind, plaintext.len());
        let aad = aead::Aad::from(if self.is_tls12() { &aad12[..] } else { &header[..] });
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, aad, &mut out[start..])
            .map_err(|_| bad("encrypt failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }
    /// 解一条记录的内容，返回（类型, 明文）：1.3 是内层类型，1.2 是记录头上的类型
    fn open(&mut self, header: [u8; 5], mut body: Vec<u8>) -> io::Result<(u8, Vec<u8>)> {
        let tag = self.key.algorithm().tag_len();
        let (seq, mut nonce) = self.next()?;
        let aad = match self.format {
            Format::Tls13 { .. } => header.to_vec(),
            Format::Tls12Gcm | Format::Tls12Chacha => {
                if matches!(self.format, Format::Tls12Gcm) {
                    // 显式 nonce 以收到的为准（发送方不一定用序号）
                    if body.len() < 8 {
                        return Err(bad("record too short"));
                    }
                    let mut n = self.iv;
                    n[4..].copy_from_slice(&body[..8]);
                    nonce = aead::Nonce::assume_unique_for_key(n);
                    body.drain(..8);
                }
                let len = body.len().checked_sub(tag).ok_or_else(|| bad("record too short"))?;
                Self::tls12_aad(seq, header[0], len).to_vec()
            }
        };
        let n = self
            .key
            .open_in_place(nonce, aead::Aad::from(aad), &mut body)
            .map_err(|_| bad("bad record MAC"))?
            .len();
        body.truncate(n);
        if self.is_tls12() {
            return Ok((header[0], body));
        }
        while body.last() == Some(&0) {
            body.pop();
        }
        let kind = body.pop().ok_or_else(|| bad("record without content type"))?;
        Ok((kind, body))
    }
}

/// 握手期间按记录读：明文记录原样、加密记录用握手密钥解开；跳过兼容模式的 ChangeCipherSpec
async fn read_record(io: &mut BoxStream) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0; 5];
    io.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_CIPHERTEXT {
        return Err(bad("record too long"));
    }
    let mut body = vec![0; len];
    io.read_exact(&mut body).await?;
    Ok((header, body))
}

fn alert_error(description: u8) -> io::Error {
    let what = match description {
        40 => "handshake_failure",
        42 => "bad_certificate",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        50 => "decode_error",
        70 => "protocol_version",
        80 => "internal_error",
        112 => "unrecognized_name",
        120 => "no_application_protocol",
        _ => "",
    };
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!("TLS: server sent alert {description} {what}"),
    )
}

/// 按 TLS 的长度前缀读
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(bad("truncated message"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> io::Result<usize> {
        let b = self.take(3)?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]) as usize)
    }
    fn u8_prefixed(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn u16_prefixed(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn u24_prefixed(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u24()?;
        self.take(n)
    }
    /// 扩展列表（类型, 内容）
    fn extensions(&mut self) -> io::Result<Vec<(u16, &'a [u8])>> {
        let mut list = Reader(self.u16_prefixed()?);
        let mut out = vec![];
        while !list.0.is_empty() {
            let kind = list.u16()?;
            out.push((kind, list.u16_prefixed()?));
        }
        Ok(out)
    }
}

/// 从累积的握手字节里切出一条完整的消息（4B 头 + 内容）；不足一条返回 None。消息可以跨多条记录（长证书链）
fn next_message(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buffer.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([0, buffer[1], buffer[2], buffer[3]]) as usize;
    if buffer.len() < 4 + len {
        return None;
    }
    let rest = buffer.split_off(4 + len);
    Some(std::mem::replace(buffer, rest))
}

struct ServerHello<'a> {
    random: &'a [u8],
    session_id: &'a [u8],
    suite: u16,
    extensions: Vec<(u16, &'a [u8])>,
}
fn parse_server_hello(message: &[u8]) -> io::Result<ServerHello<'_>> {
    if message.first() != Some(&2) {
        return Err(bad("expected ServerHello"));
    }
    let mut r = Reader(&message[4..]);
    r.u16()?; // legacy_version
    let random = r.take(32)?;
    let session_id = r.u8_prefixed()?;
    let suite = r.u16()?;
    r.u8()?; // compression
    let extensions = r.extensions()?;
    Ok(ServerHello {
        random,
        session_id,
        suite,
        extensions,
    })
}
fn find<'a>(extensions: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    extensions.iter().find(|e| e.0 == kind).map(|e| e.1)
}

/// 这次握手生成的 key share：单独的 X25519、X25519MLKEM768（自带一把 X25519），HelloRetryRequest 之后可能是 P-256 / P-384
struct Shares {
    x25519: StaticSecret,
    hybrid: Option<(<ml_kem::MlKem768 as ml_kem::Kem>::DecapsulationKey, StaticSecret, Vec<u8>)>,
    nist: Option<(u16, agreement::EphemeralPrivateKey)>,
}
impl Shares {
    fn new() -> io::Result<Self> {
        use ml_kem::{Kem, KeyExport};
        let x25519 = StaticSecret::from(hello::random_bytes::<32>());
        let (decapsulation, encapsulation) = ml_kem::MlKem768::generate_keypair();
        let hybrid_x25519 = StaticSecret::from(hello::random_bytes::<32>());
        let mut public = encapsulation.to_bytes().to_vec();
        public.extend_from_slice(PublicKey::from(&hybrid_x25519).as_bytes());
        Ok(Self {
            x25519,
            hybrid: Some((decapsulation, hybrid_x25519, public)),
            nist: None,
        })
    }
    fn x25519_public(&self) -> [u8; 32] {
        *PublicKey::from(&self.x25519).as_bytes()
    }
    fn agree(self, group: u16, server: &[u8]) -> io::Result<Vec<u8>> {
        fn x25519(secret: &StaticSecret, server: &[u8]) -> io::Result<Vec<u8>> {
            let key: [u8; 32] = server.try_into().map_err(|_| bad("bad X25519 key share"))?;
            let shared = secret.diffie_hellman(&PublicKey::from(key));
            if !shared.was_contributory() {
                return Err(bad("degenerate X25519 key share"));
            }
            Ok(shared.as_bytes().to_vec())
        }
        match group {
            hello::X25519 => x25519(&self.x25519, server),
            hello::X25519MLKEM768 => {
                use ml_kem::Decapsulate;
                let (decapsulation, secret, _) = self.hybrid.ok_or_else(|| bad("unexpected key share group"))?;
                let (ciphertext, x) = server
                    .split_at_checked(1088)
                    .filter(|(_, x)| x.len() == 32)
                    .ok_or_else(|| bad("bad X25519MLKEM768 key share"))?;
                let mut shared = decapsulation
                    .decapsulate_slice(ciphertext)
                    .map_err(|_| bad("bad X25519MLKEM768 key share"))?
                    .to_vec();
                shared.extend_from_slice(&x25519(&secret, x)?);
                Ok(shared)
            }
            _ => {
                let (nist, key) = self.nist.ok_or_else(|| bad("unexpected key share group"))?;
                if nist != group {
                    return Err(bad("unexpected key share group"));
                }
                let curve = if group == hello::SECP256R1 { &agreement::ECDH_P256 } else { &agreement::ECDH_P384 };
                agreement::agree_ephemeral(key, &agreement::UnparsedPublicKey::new(curve, server), |s| s.to_vec())
                    .map_err(|_| bad("bad ECDHE key share"))
            }
        }
    }
}

/// 握手摘要：按套件的哈希累积握手消息
struct Transcript(digest::Context);
impl Transcript {
    fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }
    fn current(&self) -> Vec<u8> {
        self.0.clone().finish().as_ref().to_vec()
    }
}

/// 握手完成后的连接
pub struct Stream {
    io: BoxStream,
    recv: Direction,
    send: Direction,
    /// 正在读的记录：头部读到几字节、内容（预分配到记录长度）读到几字节
    header: [u8; 5],
    header_read: usize,
    body: Vec<u8>,
    body_read: usize,
    /// 解出来还没交出去的应用数据
    plain: Vec<u8>,
    plain_at: usize,
    /// 握手后的握手消息（NewSessionTicket、KeyUpdate）可能跨记录
    post_handshake: Vec<u8>,
    eof: bool,
    /// 加密好还没写出去的记录
    out: Vec<u8>,
    out_at: usize,
    close_sent: bool,
    switch: Option<Arc<Switch>>,
}

impl Stream {
    fn new(io: BoxStream, recv: Direction, send: Direction, switch: Option<Arc<Switch>>) -> Self {
        Self {
            io,
            recv,
            send,
            header: [0; 5],
            header_read: 0,
            body: vec![],
            body_read: 0,
            plain: vec![],
            plain_at: 0,
            post_handshake: vec![],
            eof: false,
            out: vec![],
            out_at: 0,
            close_sent: false,
            switch,
        }
    }

    fn at_record_boundary(&self) -> bool {
        self.header_read == 0
    }

    /// 读满一条记录；读完返回 Some((头, 内容))
    fn poll_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<([u8; 5], Vec<u8>)>> {
        while self.header_read < 5 {
            let mut buf = ReadBuf::new(&mut self.header[self.header_read..]);
            ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(Err(if self.header_read == 0 {
                    io::ErrorKind::UnexpectedEof.into()
                } else {
                    bad("truncated record")
                }));
            }
            self.header_read += n;
            if self.header_read == 5 {
                let len = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                if len > MAX_CIPHERTEXT {
                    return Poll::Ready(Err(bad("record too long")));
                }
                self.body = vec![0; len];
                self.body_read = 0;
            }
        }
        while self.body_read < self.body.len() {
            let mut buf = ReadBuf::new(&mut self.body[self.body_read..]);
            ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(Err(bad("truncated record")));
            }
            self.body_read += n;
        }
        self.header_read = 0;
        Poll::Ready(Ok((self.header, std::mem::take(&mut self.body))))
    }

    /// 握手之后服务端发的握手消息：NewSessionTicket 不用（不做会话恢复），KeyUpdate 换接收密钥、要求时回一个并换发送密钥
    fn post_handshake(&mut self, data: &[u8]) -> io::Result<()> {
        self.post_handshake.extend_from_slice(data);
        while let Some(message) = next_message(&mut self.post_handshake) {
            match message[0] {
                // NewSessionTicket（不做会话恢复）、HelloRequest（TLS 1.2 的重协商请求，不重协商）
                0 | 4 => {}
                24 => {
                    self.recv.update();
                    if message.get(4) == Some(&1) {
                        let mut out = std::mem::take(&mut self.out);
                        self.send.seal(HANDSHAKE, &[24, 0, 0, 1, 0], &mut out)?;
                        self.out = out;
                        self.send.update();
                    }
                }
                _ => return Err(bad("unexpected post-handshake message")),
            }
        }
        Ok(())
    }

    /// 把加密好的记录写出去
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_at..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += n;
        }
        self.out.clear();
        self.out_at = 0;
        Poll::Ready(Ok(()))
    }

    fn raw(&self, read: bool) -> bool {
        self.switch.as_ref().is_some_and(|s| if read { s.read.load(Relaxed) } else { s.write.load(Relaxed) })
    }
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_at < this.plain.len() {
                let n = (this.plain.len() - this.plain_at).min(buf.remaining());
                buf.put_slice(&this.plain[this.plain_at..this.plain_at + n]);
                this.plain_at += n;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // 直通：已经解出来的应用数据先交完，且正好在记录边界上（之后的字节已经不是外层 TLS 了）
            if this.raw(true) && this.at_record_boundary() {
                return Pin::new(&mut this.io).poll_read(cx, buf);
            }
            let (header, body) = match ready!(this.poll_record(cx)) {
                Ok(record) => record,
                // 对端不发 close_notify 直接断开：按 EOF 交给上层（同 rustls 的宽松处理，代理服务端常这样）
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    this.eof = true;
                    continue;
                }
                Err(e) => return Poll::Ready(Err(e)),
            };
            if header[0] == CHANGE_CIPHER_SPEC {
                continue;
            }
            if header[0] != APPLICATION_DATA && !this.recv.is_tls12() {
                return Poll::Ready(Err(bad("unexpected plaintext record")));
            }
            let (kind, data) = this.recv.open(header, body)?;
            match kind {
                APPLICATION_DATA => {
                    this.plain = data;
                    this.plain_at = 0;
                }
                HANDSHAKE => {
                    this.post_handshake(&data)?;
                    if !this.out.is_empty() {
                        // KeyUpdate 的回应：尽量现在就发；写不出去也不要紧，下一次写或 flush 会带出去
                        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                            return Poll::Ready(Err(e));
                        }
                    }
                }
                ALERT if data.first() == Some(&1) && data.get(1) == Some(&0) => this.eof = true,
                ALERT => return Poll::Ready(Err(alert_error(data.get(1).copied().unwrap_or(0)))),
                _ => return Poll::Ready(Err(bad("unexpected record type"))),
            }
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if this.raw(false) {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_PLAINTEXT);
        let mut out = std::mem::take(&mut this.out);
        this.send.seal(APPLICATION_DATA, &buf[..n], &mut out)?;
        this.out = out;
        // 已经收下了：写不出去的部分留给下一次写或 flush
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 直通写之后外层 TLS 已经不在了，不再发 close_notify
        if !this.close_sent && !this.raw(false) {
            this.close_sent = true;
            let mut out = std::mem::take(&mut this.out);
            this.send.seal(ALERT, &[1, 0], &mut out)?;
            this.out = out;
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

/// 握手完成后的连接（Miu v3 专用：把底层流、双向 TLS 1.3 记录密钥、RFC 8446 §7.5 Exporter 与 ALPN 交给 Miu 记录层）
pub(crate) struct MiuTlsParts {
    pub io: BoxStream,
    pub tx: crate::miu_wire::Tls13Cipher,
    pub rx: crate::miu_wire::Tls13Cipher,
    pub ekm: [u8; 32],
    pub alpn_h2: bool,
    pub initial_plain: Vec<u8>,
}

enum HandshakeDone {
    Tls12(Stream),
    Tls13 {
        io: BoxStream,
        suite_id: u16,
        suite: Suite,
        client_ap: Vec<u8>,
        server_ap: Vec<u8>,
        exporter_secret: Vec<u8>,
        alpn: Option<Vec<u8>>,
    },
}

/// 握手。`switch` 是 Vision / Miu 的直通开关（只在握手完成后起作用）
pub async fn connect(
    config: &Config,
    io: BoxStream,
    switch: Option<Arc<Switch>>,
) -> io::Result<Stream> {
    match handshake_inner(config, io, switch.clone()).await? {
        HandshakeDone::Tls12(stream) => Ok(stream),
        HandshakeDone::Tls13 {
            io,
            suite,
            client_ap,
            server_ap,
            ..
        } => Ok(Stream::new(
            io,
            Direction::new(suite, server_ap),
            Direction::new(suite, client_ap),
            switch,
        )),
    }
}

/// Miu v3 专用握手：要求外层必须是 TLS 1.3（标准 TLS 1.3 或 REALITY），返回通道绑定 EKM 与双向 AEAD 记录密钥。
pub(crate) async fn connect_miu(config: &Config, io: BoxStream) -> io::Result<MiuTlsParts> {
    match handshake_inner(config, io, None).await? {
        HandshakeDone::Tls12(_) => Err(bad("Miu v3 requires outer TLS 1.3")),
        HandshakeDone::Tls13 {
            io,
            suite_id,
            client_ap,
            server_ap,
            exporter_secret,
            alpn,
            ..
        } => {
            let wire_suite = crate::miu_wire::Tls13Suite::from_id(suite_id)
                .ok_or_else(|| bad("unsupported TLS 1.3 suite"))?;
            let ekm_vec = wire_suite.export_keying_material(
                &exporter_secret,
                crate::miu_wire::EXPORTER_LABEL,
                &[],
                32,
            );
            let ekm: [u8; 32] = ekm_vec
                .try_into()
                .map_err(|_| bad("bad exporter length"))?;
            let tx = crate::miu_wire::Tls13Cipher::from_secret(wire_suite, client_ap);
            let rx = crate::miu_wire::Tls13Cipher::from_secret(wire_suite, server_ap);
            let alpn_h2 = alpn.as_deref() == Some(b"h2");
            Ok(MiuTlsParts {
                io,
                tx,
                rx,
                ekm,
                alpn_h2,
                initial_plain: Vec::new(),
            })
        }
    }
}

async fn handshake_inner(
    config: &Config,
    mut io: BoxStream,
    switch: Option<Arc<Switch>>,
) -> io::Result<HandshakeDone> {
    let mut shares = Shares::new()?;
    let random = hello::random_bytes::<32>();
    let hybrid_public = shares.hybrid.as_ref().map(|h| h.2.clone()).unwrap_or_default();
    let mut template = Template::new(&config.server_name, &config.alpn, &shares.x25519_public(), &hybrid_public);
    let offered_alpn = template.alpn();
    let reality = match &config.peer {
        Peer::Reality(r) => Some(r),
        Peer::Standard(_) => None,
    };
    // REALITY：session_id 先置 0 拼出整个 ClientHello，再用单独那份 X25519 的私钥算认证写回 session_id
    // （服务端先找 group = X25519 的 share，没有才取混合 share 的尾 32 字节）
    let session_id = if reality.is_some() { [0; 32] } else { hello::random_bytes::<32>() };
    // ECH：发外层（SNI 是 public_name，真正的 ClientHello 加密在里面）；REALITY 不会同时带 ECH
    let mut ech = match &config.ech {
        Some(c) if reality.is_none() => Some(EchHello::new(c.clone(), &template, session_id, random)?),
        _ => None,
    };
    let mut client_hello = match &ech {
        Some(e) => e.outer.clone(),
        None => template.message(&random, &session_id, None),
    };
    let proof = match reality {
        Some(r) => Some(r.seal(&shares.x25519, &mut client_hello)?),
        None => None,
    };
    let session_id: [u8; 32] = client_hello[39..71].try_into().unwrap();
    let mut record = vec![HANDSHAKE, 3, 1];
    record.extend_from_slice(&(client_hello.len() as u16).to_be_bytes());
    record.extend_from_slice(&client_hello);
    io.write_all(&record).await?;
    io.flush().await?;

    // ServerHello（明文）；HelloRetryRequest 时重发 ClientHello 再读
    let mut plain = vec![];
    let read_plain_message = async |io: &mut BoxStream, plain: &mut Vec<u8>| -> io::Result<Vec<u8>> {
        loop {
            if let Some(m) = next_message(plain) {
                return Ok(m);
            }
            let (header, body) = read_record(io).await?;
            match header[0] {
                HANDSHAKE => plain.extend_from_slice(&body),
                CHANGE_CIPHER_SPEC => {}
                ALERT => return Err(alert_error(body.get(1).copied().unwrap_or(0))),
                _ => return Err(bad("expected ServerHello")),
            }
        }
    };
    let mut server_hello = read_plain_message(&mut io, &mut plain).await?;
    let mut retry: Option<(Vec<u8>, Vec<u8>)> = None; // (HelloRetryRequest, 第二个 ClientHello)
    // ECH：HelloRetryRequest 也接受了 ECH 时内层的那一份（第一个内层, HRR, 第二个内层），内层握手摘要用它
    let mut inner_retry: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = None;
    let mut sent_ccs = false;
    let first_hello = client_hello.clone();
    {
        let sh = parse_server_hello(&server_hello)?;
        if sh.random == HELLO_RETRY {
            if reality.is_some() {
                // REALITY 服务端自己从不发 HRR：它照抄目标站点的 ServerHello，收到 HRR 说明目标站点两个组都不要，
                // 服务端已经把连接原样转给了目标站点，认证不可能成功（换一个支持 X25519 的 dest）
                return Err(bad("REALITY target asked for a HelloRetryRequest; choose a dest that supports X25519"));
            }
            if !hello::TLS13_SUITES.contains(&sh.suite) {
                return Err(bad("unsupported cipher suite"));
            }
            let group = find(&sh.extensions, hello::KEY_SHARE)
                .map(|b| Reader(b).u16())
                .transpose()?;
            let cookie = find(&sh.extensions, hello::COOKIE)
                .map(|b| Reader(b).u16_prefixed().map(<[u8]>::to_vec))
                .transpose()?;
            if let Some(group) = group {
                // 第一个 ClientHello 已经带了 X25519 与 X25519MLKEM768，HRR 只可能要 P-256 / P-384
                let curve = match group {
                    hello::SECP256R1 => &agreement::ECDH_P256,
                    hello::SECP384R1 => &agreement::ECDH_P384,
                    _ => return Err(bad("HelloRetryRequest asked for an unsupported group")),
                };
                let rng = ring::rand::SystemRandom::new();
                let key = agreement::EphemeralPrivateKey::generate(curve, &rng).map_err(|_| bad("ECDHE keygen"))?;
                let public = key.compute_public_key().map_err(|_| bad("ECDHE keygen"))?;
                template.replace(hello::KEY_SHARE, hello::key_share_body(&[(group, public.as_ref())]));
                shares.nist = Some((group, key));
            } else if cookie.is_none() {
                return Err(bad("malformed HelloRetryRequest"));
            }
            let second = match &mut ech {
                Some(e) => {
                    // HRR 里带对了确认值 = 服务端接受了 ECH，内外两份一起重编；否则按外层继续（之后以 EchRejected 结束）
                    let hrr_suite = suite(sh.suite).unwrap();
                    let accepted = find(&sh.extensions, hello::ECH).filter(|v| v.len() == 8).is_some_and(|value| {
                        let mut zeroed = server_hello.clone();
                        zeroed[range_in(&server_hello, value)].fill(0);
                        let mut transcript = message_hash(hrr_suite, &e.inner);
                        transcript.extend_from_slice(&zeroed);
                        ech_confirmation(hrr_suite, &e.inner_random, &transcript, b"hrr ech accept confirmation") == value
                    });
                    let first_inner = e.inner.clone();
                    e.retry(&template, cookie.as_deref(), accepted)?;
                    if accepted {
                        inner_retry = Some((first_inner, server_hello.clone(), e.inner.clone()));
                    }
                    e.outer.clone()
                }
                None => template.message(&random, &session_id, cookie.as_deref()),
            };
            // 兼容模式（RFC 8446 附录 D.4）：Chrome 收到 HRR 后先发一条 CCS 再发第二个 ClientHello
            let mut out = vec![CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1, HANDSHAKE, 3, 3];
            out.extend_from_slice(&(second.len() as u16).to_be_bytes());
            out.extend_from_slice(&second);
            io.write_all(&out).await?;
            io.flush().await?;
            sent_ccs = true;
            retry = Some((server_hello.clone(), second));
            server_hello = read_plain_message(&mut io, &mut plain).await?;
        }
    }
    let sh = parse_server_hello(&server_hello)?;
    if sh.random == HELLO_RETRY {
        return Err(bad("second HelloRetryRequest"));
    }
    // 没有 supported_versions：服务端只肯 TLS 1.2，接着握 1.2（REALITY 与 ECH 要求 1.3）
    if find(&sh.extensions, hello::SUPPORTED_VERSIONS).is_none() && retry.is_none() {
        let verifier = match &config.peer {
            Peer::Standard(v) if ech.is_none() => v,
            Peer::Standard(_) => return Err(bad("server chose TLS 1.2; ECH needs TLS 1.3")),
            Peer::Reality(_) => return Err(bad("REALITY server chose TLS 1.2")),
        };
        return tls12::handshake(
            config,
            verifier,
            io,
            switch,
            &client_hello,
            &server_hello,
            plain,
            &random,
            &offered_alpn,
        )
        .await
        .map(HandshakeDone::Tls12);
    }
    if find(&sh.extensions, hello::SUPPORTED_VERSIONS) != Some(&[3, 4]) {
        return Err(bad("unsupported TLS version"));
    }
    if !plain.is_empty() {
        return Err(bad("unexpected data after ServerHello"));
    }
    if sh.session_id != session_id {
        return Err(bad("ServerHello session ID mismatch"));
    }
    let suite_id = sh.suite;
    if !hello::TLS13_SUITES.contains(&suite_id) {
        return Err(bad("unsupported cipher suite"));
    }
    if let Some((hrr, _)) = &retry {
        if parse_server_hello(hrr)?.suite != suite_id {
            return Err(bad("cipher suite changed after HelloRetryRequest"));
        }
    }
    let suite = suite(suite_id).unwrap();
    let mut key_share = Reader(find(&sh.extensions, hello::KEY_SHARE).ok_or_else(|| bad("missing key share"))?);
    let group = key_share.u16()?;
    let server_share = key_share.u16_prefixed()?.to_vec();
    if retry.is_some() && shares.nist.as_ref().is_some_and(|(g, _)| *g != group) {
        return Err(bad("unexpected key share group"));
    }

    // ECH：ServerHello random 末 8 字节是不是内层握手的确认值（RFC 9849 §7.2）。是 = 接受，之后全按内层走；
    // 否 = 拒绝，按外层握完、以 public_name 校验证书，然后 ech_required 中止
    let mut ech_accepted = false;
    let mut ech_rejected = false;
    if let Some(e) = &ech {
        if retry.is_some() && inner_retry.is_none() {
            ech_rejected = true; // HRR 已经没接受
        } else {
            let mut prefix = match &inner_retry {
                Some((first, hrr, second)) => [message_hash(suite, first), hrr.clone(), second.clone()].concat(),
                None => e.inner.clone(),
            };
            let mut zeroed = server_hello.clone();
            zeroed[30..38].fill(0);
            prefix.extend_from_slice(&zeroed);
            if ech_confirmation(suite, &e.inner_random, &prefix, b"ech accept confirmation") == server_hello[30..38] {
                ech_accepted = true;
            } else if inner_retry.is_some() {
                return Err(bad("ECH accepted in HelloRetryRequest but not in ServerHello"));
            } else {
                ech_rejected = true;
            }
        }
    }
    // 证书按哪个名字校验：ECH 被拒时是外层的 public_name（RFC 9849 §6.1.6）
    let certificate_name = match &ech {
        Some(e) if ech_rejected => e.public_name().to_string(),
        _ => config.server_name.clone(),
    };
    let mut ech_retry_configs = None;

    // 握手摘要：走过 HRR 的是 message_hash(CH1) ‖ HRR ‖ CH2 ‖ SH（RFC 8446 §4.4.1）；ECH 接受时用内层的 ClientHello
    let mut transcript = Transcript(digest::Context::new(suite.hash));
    let flight = match (&inner_retry, &retry) {
        (Some(inner), _) if ech_accepted => Some(inner.clone()),
        (_, Some((hrr, second))) => Some((first_hello.clone(), hrr.clone(), second.clone())),
        _ => None,
    };
    if let Some((first, hrr, second)) = &flight {
        transcript.update(&message_hash(suite, first));
        transcript.update(hrr);
        transcript.update(second);
    } else if ech_accepted {
        transcript.update(&ech.as_ref().unwrap().inner);
    } else {
        transcript.update(&client_hello);
    }
    transcript.update(&server_hello);

    let shared = shares.agree(group, &server_share)?;
    let zeros = vec![0; suite.hash_len()];
    let early = suite.extract(&zeros, &zeros);
    let derived = suite.derive(&early, b"derived", &suite.empty_hash());
    let handshake_secret = suite.extract(&derived, &shared);
    let hello_hash = transcript.current();
    let client_hs = suite.derive(&handshake_secret, b"c hs traffic", &hello_hash);
    let server_hs = suite.derive(&handshake_secret, b"s hs traffic", &hello_hash);
    let mut server_keys = Direction::new(suite, server_hs.clone());

    // 加密的握手消息，直到服务端 Finished
    let mut buffer = vec![];
    let mut certificates: Option<Vec<Vec<u8>>> = None;
    let mut through_certificate = None;
    let mut signature: Option<Vec<u8>> = None;
    let mut alps = false;
    let mut negotiated_alpn: Option<Vec<u8>> = None;
    let mut certificate_request: Option<Vec<u8>> = None;
    'handshake: loop {
        let (header, body) = read_record(&mut io).await?;
        match header[0] {
            CHANGE_CIPHER_SPEC => continue,
            ALERT => return Err(alert_error(body.get(1).copied().unwrap_or(0))),
            APPLICATION_DATA => {}
            _ => return Err(bad("unexpected record during handshake")),
        }
        let (kind, data) = server_keys.open(header, body)?;
        match kind {
            HANDSHAKE => buffer.extend_from_slice(&data),
            ALERT => return Err(alert_error(data.get(1).copied().unwrap_or(0))),
            _ => return Err(bad("unexpected record during handshake")),
        }
        while let Some(message) = next_message(&mut buffer) {
            match message[0] {
                // EncryptedExtensions
                8 => {
                    let extensions = Reader(&message[4..]).extensions()?;
                    if let Some(body) = find(&extensions, hello::ALPN) {
                        let mut r = Reader(body);
                        let selected = Reader(r.u16_prefixed()?).u8_prefixed()?.to_vec();
                        if !offered_alpn.contains(&selected) {
                            return Err(bad("server selected an ALPN protocol we did not offer"));
                        }
                        negotiated_alpn = Some(selected);
                    }
                    alps = find(&extensions, hello::ALPS).is_some();
                    // ECH 被拒：服务端可能在这里给新的配置（retry_configs，就是一份 ECHConfigList）
                    if ech_rejected {
                        ech_retry_configs = find(&extensions, hello::ECH).map(<[u8]>::to_vec);
                    }
                }
                // CertificateRequest：没有客户端证书，Finished 前回一个空的 Certificate
                13 => {
                    let context = Reader(&message[4..]).u8_prefixed()?.to_vec();
                    certificate_request = Some(context);
                }
                // Certificate / CompressedCertificate
                11 | 25 => {
                    let plain = if message[0] == 25 { decompress(&message)? } else { message.clone() };
                    certificates = Some(parse_certificates(&plain)?);
                }
                // CertificateVerify：签的是到 Certificate 为止的握手摘要
                15 => {
                    through_certificate = Some(transcript.current());
                    signature = Some(message[4..].to_vec());
                }
                // Finished
                20 => {
                    let expected = suite.finished(&server_hs, &transcript.current());
                    if message[4..] != expected[..] {
                        return Err(bad("bad server Finished"));
                    }
                    transcript.update(&message);
                    if !buffer.is_empty() {
                        return Err(bad("unexpected data after server Finished"));
                    }
                    break 'handshake;
                }
                _ => return Err(bad("unexpected handshake message")),
            }
            transcript.update(&message);
        }
    }

    // 认证服务端：证书 + CertificateVerify（Finished 已经验过）
    let certificates = certificates.ok_or_else(|| bad("missing certificate"))?;
    let leaf = CertificateDer::from(certificates.first().ok_or_else(|| bad("empty certificate"))?.clone());
    let signature = signature.ok_or_else(|| bad("missing CertificateVerify"))?;
    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    signed.extend_from_slice(&through_certificate.unwrap());
    let signature = DigitallySignedStruct::read_bytes(&signature).map_err(|_| bad("bad CertificateVerify"))?;
    match (&config.peer, &proof) {
        (Peer::Standard(verifier), _) => {
            let name = ServerName::try_from(certificate_name).map_err(io::Error::other)?;
            let intermediates: Vec<_> = certificates[1..].iter().map(|c| CertificateDer::from(c.clone())).collect();
            verifier
                .verify_server_cert(&leaf, &intermediates, &name, &[], crate::clock::unix())
                .map_err(io::Error::other)?;
            verifier.verify_tls13_signature(&signed, &leaf, &signature).map_err(io::Error::other)?;
        }
        (Peer::Reality(_), Some(proof)) => {
            if !crate::reality::verify_leaf(proof, &leaf) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "REALITY peer authentication failed"));
            }
            tokio_rustls::rustls::crypto::verify_tls13_signature(
                &signed,
                &leaf,
                &signature,
                &tokio_rustls::rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
            .map_err(io::Error::other)?;
        }
        (Peer::Reality(_), None) => unreachable!(),
    }

    // ECH 被拒（RFC 9849 §6.1.6）：外层已认证到 public_name，回 ech_required 中止（用客户端握手密钥加密，不发 Finished），
    // 把服务端给的 retry_configs 交给调用方重连
    if ech_rejected {
        let mut out = vec![];
        if !sent_ccs {
            out.extend_from_slice(&[CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
        }
        Direction::new(suite, client_hs).seal(ALERT, &[2, 121], &mut out)?;
        let _ = io.write_all(&out).await;
        let _ = io.flush().await;
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, EchRejected(ech_retry_configs)));
    }

    // 应用流量密钥（摘要含服务端 Finished）
    let server_finished_hash = transcript.current();
    let derived = suite.derive(&handshake_secret, b"derived", &suite.empty_hash());
    let master = suite.extract(&derived, &zeros);
    let client_ap = suite.derive(&master, b"c ap traffic", &server_finished_hash);
    let server_ap = suite.derive(&master, b"s ap traffic", &server_finished_hash);
    let exporter_secret = suite.derive(&master, b"exp master", &server_finished_hash);

    // 客户端这一轮：[CCS] → [EncryptedExtensions(ALPS)] → [空 Certificate] → Finished，用客户端握手密钥加密
    let mut flight = vec![];
    if alps {
        // application_settings 的内容为空（同 uTLS / iOS 客户端）
        let mut ee = vec![8, 0, 0, 6, 0, 4];
        ee.extend_from_slice(&hello::ALPS.to_be_bytes());
        ee.extend_from_slice(&[0, 0]);
        transcript.update(&ee);
        flight.extend_from_slice(&ee);
    }
    if let Some(context) = certificate_request {
        let mut certificate = vec![11, 0, 0, (context.len() + 4) as u8, context.len() as u8];
        certificate.extend_from_slice(&context);
        certificate.extend_from_slice(&[0, 0, 0]);
        transcript.update(&certificate);
        flight.extend_from_slice(&certificate);
    }
    let verify = suite.finished(&client_hs, &transcript.current());
    flight.extend_from_slice(&[20, 0, 0, verify.len() as u8]);
    flight.extend_from_slice(&verify);
    let mut out = vec![];
    if !sent_ccs {
        out.extend_from_slice(&[CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
    }
    Direction::new(suite, client_hs).seal(HANDSHAKE, &flight, &mut out)?;
    io.write_all(&out).await?;
    io.flush().await?;

    Ok(HandshakeDone::Tls13 {
        io,
        suite_id,
        suite,
        client_ap,
        server_ap,
        exporter_secret,
        alpn: negotiated_alpn,
    })
}

/// TLS 1.3 Certificate 消息里的证书（DER），叶证书在前
fn parse_certificates(message: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let mut r = Reader(&message[4..]);
    r.u8_prefixed()?; // certificate_request_context
    let mut list = Reader(r.u24_prefixed()?);
    let mut out = vec![];
    while !list.0.is_empty() {
        out.push(list.u24_prefixed()?.to_vec());
        list.u16_prefixed()?; // 每张证书的扩展
    }
    Ok(out)
}

/// CompressedCertificate（RFC 8879）→ 普通的 Certificate 消息。只认我们声明过的 brotli；声明长度超限、解不出来、
/// 解出的长度与声明不一致都算错
fn decompress(message: &[u8]) -> io::Result<Vec<u8>> {
    let mut r = Reader(&message[4..]);
    if r.u16()? != 2 {
        return Err(bad("certificate compressed with an algorithm we did not offer"));
    }
    let declared = r.u24()?;
    if declared == 0 || declared > MAX_CERTIFICATE {
        return Err(bad("compressed certificate too large"));
    }
    let compressed = r.u24_prefixed()?;
    let mut plain = Vec::with_capacity(declared + 4);
    plain.extend_from_slice(&[11, (declared >> 16) as u8, (declared >> 8) as u8, declared as u8]);
    brotli_decompressor::Decompressor::new(compressed, 4096)
        .take(declared as u64 + 1)
        .read_to_end(&mut plain)
        .map_err(|_| bad("bad compressed certificate"))?;
    if plain.len() != declared + 4 {
        return Err(bad("compressed certificate length mismatch"));
    }
    Ok(plain)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::transport::Tls;
    use tokio::io::duplex;
    use tokio_rustls::{
        rustls::{self, pki_types::PrivatePkcs8KeyDer, NamedGroup},
        TlsAcceptor,
    };

    /// 本机 rustls 服务端：自签 localhost 证书；`tweak` 改套件 / 组 / 客户端证书等
    pub(crate) fn server(
        tweak: impl FnOnce(&mut rustls::crypto::CryptoProvider),
    ) -> (String, Vec<u8>, rustls::ServerConfig) {
        server_with(&rustls::version::TLS13, tweak)
    }

    fn server_with(
        version: &'static rustls::SupportedProtocolVersion,
        tweak: impl FnOnce(&mut rustls::crypto::CryptoProvider),
    ) -> (String, Vec<u8>, rustls::ServerConfig) {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = pair.cert.der().to_vec();
        let key = PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
        let mut provider = rustls::crypto::ring::default_provider();
        tweak(&mut provider);
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(der.clone())], key.into())
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        (pair.cert.pem(), der, cfg)
    }

    fn client(pem: &str, pin: Option<[u8; 32]>) -> Tls {
        let roots = if pin.is_some() { vec![] } else { vec![pem.to_string()] };
        let mut tls = Tls::with_trust("localhost".into(), &roots, &[], pin, false).unwrap();
        tls.set_profile(Some("chrome")).unwrap();
        tls
    }

    /// 握手后双向各传一段跨多条记录的数据，服务端 close_notify 后客户端读到 EOF
    async fn round_trip(tls: &Tls, cfg: rustls::ServerConfig) -> io::Result<()> {
        let (a, b) = duplex(1 << 16);
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let (c, s) = tokio::join!(tls.connect(Box::new(a)), acceptor.accept(b));
        let (mut c, mut s) = (c?, s?);
        assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let up: Vec<u8> = (0..100_000u32).map(|i| (i * 7) as u8).collect();
        let down: Vec<u8> = (0..70_000u32).map(|i| (i * 13) as u8).collect();
        let (up2, down2) = (up.clone(), down.clone());
        let server = async move {
            let mut got = vec![0; up2.len()];
            s.read_exact(&mut got).await?;
            assert_eq!(got, up2);
            s.write_all(&down2).await?;
            s.shutdown().await?;
            io::Result::Ok(())
        };
        let client = async move {
            c.write_all(&up).await?;
            c.flush().await?;
            let mut got = vec![];
            c.read_to_end(&mut got).await?;
            assert_eq!(got, down);
            io::Result::Ok(())
        };
        let (a, b) = tokio::join!(server, client);
        a?;
        b
    }

    /// RFC 8448 §3 的客户端应用数据记录：逐字节对上，且追加在 `out` 已有内容之后
    #[test]
    fn seal_matches_the_rfc8448_record_and_appends() {
        let hex = |s: &str| -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() };
        let secret = hex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");
        let plaintext: Vec<u8> = (0..50).collect();
        let mut out = b"kept".to_vec();
        Direction::new(suite(0x1301).unwrap(), secret).seal(APPLICATION_DATA, &plaintext, &mut out).unwrap();
        let record = "1703030043a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f2b9819a8a5b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae63aeebb21694915e4";
        assert_eq!(out, [b"kept".to_vec(), hex(record)].concat());
    }

    /// 每种记录格式连着加密几条（空的、最大的）到同一个缓冲，长度字段对得上，对端按序解得开
    #[test]
    fn sealed_records_open_in_order_for_every_format() {
        let tls13 = |id| Direction::new(suite(id).unwrap(), vec![7; suite(id).unwrap().hash_len()]);
        let formats: [fn() -> Direction; 2] = [
            || Direction::tls12(&aead::AES_128_GCM, &[1; 16], &[2; 4]),
            || Direction::tls12(&aead::CHACHA20_POLY1305, &[1; 32], &[2; 12]),
        ];
        let pairs = [0x1301, 0x1302, 0x1303].map(|id| (tls13(id), tls13(id)));
        for (mut send, mut recv) in pairs.into_iter().chain(formats.map(|f| (f(), f()))) {
            let records = [(APPLICATION_DATA, vec![9; MAX_PLAINTEXT]), (ALERT, vec![1, 0]), (APPLICATION_DATA, vec![])];
            let mut out = vec![];
            for (kind, data) in &records {
                send.seal(*kind, data, &mut out).unwrap();
            }
            let mut rest = &out[..];
            for (kind, data) in records {
                let header: [u8; 5] = rest[..5].try_into().unwrap();
                let (body, next) = rest[5..].split_at(u16::from_be_bytes([header[3], header[4]]) as usize);
                assert_eq!(recv.open(header, body.to_vec()).unwrap(), (kind, data));
                rest = next;
            }
            assert!(rest.is_empty());
        }
    }

    #[tokio::test]
    async fn chrome_fingerprint_handshakes_with_each_tls13_suite_and_verifies_the_chain() {
        for suite in [
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let (pem, _, cfg) = server(|p| p.cipher_suites.retain(|s| s.suite() == suite));
            round_trip(&client(&pem, None), cfg).await.unwrap();
        }
    }

    /// 服务端只肯 TLS 1.2：三种 AEAD 套件、三种 ECDHE 组都握得上，证书链照验，数据双向通、close_notify 照收
    #[tokio::test]
    async fn tls12_only_servers_get_an_ecdhe_aead_handshake() {
        for suite in [
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ] {
            for group in [NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1] {
                let (pem, _, cfg) = server_with(&rustls::version::TLS12, |p| {
                    p.cipher_suites.retain(|s| s.suite() == suite);
                    p.kx_groups.retain(|g| g.name() == group);
                });
                round_trip(&client(&pem, None), cfg).await.unwrap_or_else(|e| panic!("{suite:?} {group:?}: {e}"));
            }
        }
        // 不信任的证书照样拒
        let (_, _, cfg) = server_with(&rustls::version::TLS12, |_| {});
        let (other, _, _) = server(|_| {});
        assert!(round_trip(&client(&other, None), cfg).await.is_err());
    }

    #[tokio::test]
    async fn hello_retry_request_for_nist_curves_is_followed() {
        for group in [NamedGroup::secp256r1, NamedGroup::secp384r1] {
            let (pem, _, cfg) = server(|p| p.kx_groups.retain(|g| g.name() == group));
            round_trip(&client(&pem, None), cfg).await.unwrap();
        }
    }

    #[tokio::test]
    async fn untrusted_or_misnamed_certificates_are_rejected_and_pins_replace_the_chain() {
        let (pem, der, cfg) = server(|_| {});
        let (other, _, _) = server(|_| {});
        // 不信任的 CA
        let err = round_trip(&client(&other, None), cfg.clone()).await.unwrap_err();
        assert!(err.to_string().contains("UnknownIssuer") || err.to_string().contains("invalid peer certificate"), "{err}");
        // 主机名对不上
        let mut tls = Tls::with_trust("example.com".into(), &[pem.clone()], &[], None, false).unwrap();
        tls.set_profile(Some("chrome")).unwrap();
        assert!(round_trip(&tls, cfg.clone()).await.is_err());
        // 证书固定：链与主机名都不看
        let pin: [u8; 32] = digest::digest(&digest::SHA256, &der).as_ref().try_into().unwrap();
        round_trip(&client(&pem, Some(pin)), cfg.clone()).await.unwrap();
        assert!(round_trip(&client(&pem, Some([0; 32])), cfg).await.is_err());
    }

    #[tokio::test]
    async fn client_certificate_requests_get_an_empty_certificate() {
        let (pem, der, mut cfg) = server(|_| {});
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(der)).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();
        let mut rebuilt = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(cfg.cert_resolver.clone());
        rebuilt.alpn_protocols = cfg.alpn_protocols.clone();
        cfg = rebuilt;
        round_trip(&client(&pem, None), cfg).await.unwrap();
    }

    #[tokio::test]
    async fn server_key_update_is_answered_and_traffic_continues() {
        let (pem, _, cfg) = server(|_| {});
        let tls = client(&pem, None);
        let (a, b) = duplex(1 << 16);
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let (c, s) = tokio::join!(tls.connect(Box::new(a)), acceptor.accept(b));
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        for round in 0..3u8 {
            s.get_mut().1.refresh_traffic_keys().unwrap();
            s.write_all(&[round; 5000]).await.unwrap();
            s.flush().await.unwrap();
            let mut got = [0; 5000];
            c.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [round; 5000]);
            // 客户端回的 KeyUpdate 之后发的数据用新密钥，服务端照样解得开
            c.write_all(&[round + 1; 3000]).await.unwrap();
            c.flush().await.unwrap();
            let mut got = [0; 3000];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [round + 1; 3000]);
        }
    }

    /// 同 record_tls 的那个用例：外层 TLS 的一条记录、内层直通的一段、又一条外层记录挤在同一次读里，
    /// 切进直通只拿到中间那段，切回来接着解外层
    #[tokio::test]
    async fn raw_switch_reads_and_writes_at_record_boundaries_both_ways() {
        let (pem, _, cfg) = server(|_| {});
        let tls = client(&pem, None);
        let switch = Arc::new(Switch::default());
        let (a, b) = duplex(1 << 16);
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let (c, s) = tokio::join!(
            crate::record_tls::connect(&tls, Box::new(a), Arc::clone(&switch)),
            acceptor.accept(b)
        );
        let (mut c, mut s) = (c.unwrap(), s.unwrap());
        let raw = [9u8; 37];
        s.write_all(b"switch").await.unwrap();
        s.flush().await.unwrap();
        s.get_mut().0.write_all(&raw).await.unwrap();
        s.write_all(b"done").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0; 64];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"switch");
        switch.read.store(true, Relaxed);
        c.read_exact(&mut buf[..raw.len()]).await.unwrap();
        assert_eq!(buf[..raw.len()], raw);
        switch.read.store(false, Relaxed);
        c.read_exact(&mut buf[..4]).await.unwrap();
        assert_eq!(&buf[..4], b"done");
        // 写：TLS → 直通 → TLS（同 Miu 的 RAW 段）。rustls 服务端会把后面的直通字节也读进它的缓冲，所以每段读完再写下一段
        c.write_all(b"tls-1").await.unwrap();
        c.flush().await.unwrap();
        let mut got = [0; 5];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"tls-1");
        switch.write.store(true, Relaxed);
        c.write_all(&raw).await.unwrap();
        c.flush().await.unwrap();
        switch.write.store(false, Relaxed);
        let mut got = [0; 37];
        s.get_mut().0.read_exact(&mut got).await.unwrap();
        assert_eq!(got, raw);
        c.write_all(b"tls-2").await.unwrap();
        c.flush().await.unwrap();
        let mut got = [0; 5];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"tls-2");
    }

    /// 对真实的 REALITY 服务端（metacubex/utls 的 RealityServer，同 sing-box；MeowX iOS 仓库的 scripts/reality-loopback）握手，
    /// 发一段数据、读回服务端的 204。REALITY_SERVER=127.0.0.1:端口，REALITY_PUBKEY=服务端公钥，REALITY_SNI=dest 的域名，
    /// short-id 固定 0123456789abcdef。浏览器指纹（自己的 TLS）与不带指纹（rustls）各连一次
    #[tokio::test]
    #[ignore = "requires a local REALITY server"]
    async fn reality_loopback() -> io::Result<()> {
        let server = std::env::var("REALITY_SERVER").map_err(io::Error::other)?;
        let key = std::env::var("REALITY_PUBKEY").map_err(io::Error::other)?;
        let sni = std::env::var("REALITY_SNI").map_err(io::Error::other)?;
        for fingerprint in [Some("chrome"), None] {
            let options: crate::reality::Options =
                serde_json::from_value(serde_json::json!({"public-key": key, "short-id": "0123456789abcdef"}))
                    .map_err(io::Error::other)?;
            let mut tls = Tls::with_trust(sni.clone(), &[], &[], None, false)?;
            tls.reality = Some(options.parse()?);
            tls.set_profile(fingerprint)?;
            let tcp = tokio::net::TcpStream::connect(&server).await?;
            let mut c = tls.connect(Box::new(tcp)).await?;
            c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await?;
            c.flush().await?;
            let mut got = vec![];
            c.read_to_end(&mut got).await?;
            assert!(got.starts_with(b"HTTP/1.1 204"), "{fingerprint:?}: {:?}", String::from_utf8_lossy(&got));
        }
        Ok(())
    }

    /// 对公网站点握手（CA 链 + 主机名校验）：Cloudflare 发 brotli 压缩证书，Google 的前端会接 ALPS。握完按 HTTP/2 发客户端前言，
    /// 读到服务端的 SETTINGS 帧就算成。TLS_SITES 可以换站点（逗号分隔）
    #[tokio::test]
    #[ignore = "requires internet access"]
    async fn public_sites() -> io::Result<()> {
        let sites = std::env::var("TLS_SITES")
            .unwrap_or_else(|_| "www.google.com,www.cloudflare.com,www.amd.com,www.microsoft.com,github.com".into());
        for site in sites.split(',') {
            let mut tls = Tls::with_trust(site.into(), &[], &[], None, false)?;
            tls.set_profile(Some("chrome"))?;
            let tcp = tokio::net::TcpStream::connect((site, 443)).await?;
            let mut c = tls.connect(Box::new(tcp)).await.map_err(|e| io::Error::other(format!("{site}: {e}")))?;
            c.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00").await?;
            c.flush().await?;
            let mut frame = [0; 9];
            c.read_exact(&mut frame).await.map_err(|e| io::Error::other(format!("{site}: {e}")))?;
            assert_eq!(frame[3], 4, "{site}: first frame should be SETTINGS");
            eprintln!("{site}: ok");
        }
        Ok(())
    }

    /// 对 Go crypto/tls 的 ECH 服务端（会话里用标准库写的测试程序）：配置对时接受、服务端看到的是真 SNI；只认 P-256 的那个先回
    /// HelloRetryRequest 再接受；配置错时被拒、外层按 public_name 认证完，拿服务端给的新配置重连就接受。
    /// ECH_ANY / ECH_P256 = 两个监听地址，ECH_GOOD / ECH_BAD = base64 的 ECHConfigList，ECH_ROOT = 自签证书 PEM 的路径
    #[tokio::test]
    #[ignore = "requires a local ECH server"]
    async fn ech_loopback() -> io::Result<()> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let env = |k: &str| std::env::var(k).map_err(io::Error::other);
        let root = std::fs::read_to_string(env("ECH_ROOT")?)?;
        let list = |k: &str| -> io::Result<crate::ech::Selected> {
            crate::ech::decode(&STANDARD.decode(env(k)?).map_err(io::Error::other)?)
        };
        let mut tls = Tls::with_trust("inner.example.test".into(), &[root], &[], None, false)?;
        tls.set_profile(Some("chrome"))?;
        async fn line(tls: &Tls, addr: &str) -> io::Result<String> {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            let mut c = tls.connect(Box::new(tcp)).await?;
            let mut got = String::new();
            c.read_to_string(&mut got).await?;
            Ok(got)
        }
        for server in ["ECH_ANY", "ECH_P256"] {
            let got = line(&tls.encrypted(list("ECH_GOOD")?)?, &env(server)?).await?;
            assert_eq!(got.trim(), "inner.example.test ECH=true", "{server}");
        }
        let err = line(&tls.encrypted(list("ECH_BAD")?)?, &env("ECH_ANY")?).await.unwrap_err();
        let retry = crate::ech::retry(&err).ok_or_else(|| io::Error::other(format!("no retry configs: {err}")))?;
        let got = line(&tls.encrypted(retry)?, &env("ECH_ANY")?).await?;
        assert_eq!(got.trim(), "inner.example.test ECH=true");
        Ok(())
    }

    /// Cloudflare 的真实 ECH：ECH_CF = crypto.cloudflare.com 的 HTTPS 记录里的 ech（base64）。/cdn-cgi/trace 里 sni=encrypted
    /// 说明服务端是从内层 ClientHello 拿到的 SNI
    #[tokio::test]
    #[ignore = "requires internet access"]
    async fn cloudflare_ech() -> io::Result<()> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let list = STANDARD.decode(std::env::var("ECH_CF").map_err(io::Error::other)?).map_err(io::Error::other)?;
        let mut tls = Tls::with_trust("crypto.cloudflare.com".into(), &[], &["http/1.1".into()], None, false)?;
        tls.set_profile(Some("chrome"))?;
        let tls = tls.encrypted(crate::ech::decode(&list)?)?;
        let tcp = tokio::net::TcpStream::connect(("crypto.cloudflare.com", 443)).await?;
        let mut c = tls.connect(Box::new(tcp)).await?;
        c.write_all(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: crypto.cloudflare.com\r\nConnection: close\r\n\r\n").await?;
        c.flush().await?;
        let mut got = String::new();
        c.read_to_string(&mut got).await?;
        eprintln!("{}", got.lines().filter(|l| l.starts_with("sni=") || l.starts_with("tls=") || l.starts_with("http=")).collect::<Vec<_>>().join(" "));
        assert!(got.contains("sni=encrypted"), "{got}");
        Ok(())
    }
}
