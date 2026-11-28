//! Chrome 156 的 TLS 1.3 ClientHello，节点设了 `client-fingerprint` 与 REALITY 时发它（由 `chrome_tls` 握手）。
//! 照 MeowX iOS 客户端的 ChromeFingerprint.swift 移植（那份照本机 Chrome 156.0.8078.49 实抓的 ClientHello 复刻）：GREASE、
//! cipher 列表、扩展集与各扩展内容，含后量子 key share（X25519MLKEM768）、ECH GREASE、新码点的 ALPS、Trust Anchor IDs；
//! 首尾两个 GREASE 扩展之间每条连接随机排序。与 uTLS `HelloChrome_133` 只差两处：signature_algorithms 前面多了 GREASE 与
//! ML-DSA 三个方案，多了 Trust Anchor IDs 扩展。
//!
//! 与 iOS 的一处不同：ALPN 用节点配置的（没配时照 Chrome 发 h2 / http/1.1），只有声明了 h2 才带 ALPS。WebSocket 这类只能
//! 走 HTTP/1.1 的传输要是也声明 h2，服务端可能选 h2，之后就对不上了。
use ring::rand::{SecureRandom, SystemRandom};

pub const SERVER_NAME: u16 = 0x0000;
pub const SUPPORTED_GROUPS: u16 = 0x000A;
pub const SIGNATURE_ALGORITHMS: u16 = 0x000D;
pub const ALPN: u16 = 0x0010;
pub const SUPPORTED_VERSIONS: u16 = 0x002B;
pub const COOKIE: u16 = 0x002C;
pub const KEY_SHARE: u16 = 0x0033;
pub const ECH: u16 = 0xFE0D;
/// application_settings（ALPS）Chrome 133 起的新码点。服务端在 EncryptedExtensions 里回了它，客户端就要在 Finished 之前
/// 补一条自己的 EncryptedExtensions。
pub const ALPS: u16 = 0x44CD;
/// Trust Anchor IDs（draft-ietf-tls-trust-anchor-ids）
const TRUST_ANCHOR_IDS: u16 = 0xCA34;
/// Chrome 156 发的 Trust Anchor IDs：Chrome 根证书库里各锚点的 ID，同一版本每次相同，照抓到的原样发（升级指纹时一并重抓）
const TRUST_ANCHOR_IDS_BODY: &str = concat!(
    "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df130214",
    "08839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b",
    "08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d6790904",
    "04d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f",
);

pub const X25519: u16 = 0x001D;
pub const SECP256R1: u16 = 0x0017;
pub const SECP384R1: u16 = 0x0018;
pub const X25519MLKEM768: u16 = 0x11EC;
/// TLS 1.3 的三个套件（Chrome 都声明，服务端选的必须在里面）
pub const TLS13_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
/// 没配 ALPN 时 Chrome 声明的
pub const DEFAULT_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    SystemRandom::new().fill(&mut out).expect("system random");
    out
}
fn random_below(n: usize) -> usize {
    (u32::from_be_bytes(random_bytes()) as usize) % n
}
/// RFC 8701 的 16 个 GREASE 值之一：0x?A?A
fn grease() -> u16 {
    let n = (random_bytes::<1>()[0] & 0x0F) as u16;
    (n << 12) | 0x0A00 | (n << 4) | 0x0A
}

/// 一条连接的 ClientHello 定下来的形状：GREASE 取值、洗过牌的扩展顺序、ECH GREASE 的内容。HelloRetryRequest 之后的第二个
/// ClientHello 照它重编：只换 key_share、需要时插入 cookie，其余逐字节相同（本机 Chrome 156 实抓：random、session_id、扩展顺序、
/// GREASE、ECH GREASE 全部原样，key_share 只剩服务端要的那一组，GREASE share 也去掉）。
#[derive(Clone)]
pub struct Template {
    cipher_grease: u16,
    /// 扩展（类型, 内容），已是线上顺序：首尾两个 GREASE、中间洗过牌
    extensions: Vec<(u16, Vec<u8>)>,
    /// cookie 扩展插在第几个扩展之前（中段里随机一处、同一连接固定）
    cookie_index: usize,
}

impl Template {
    /// `x25519` = X25519 公钥 32B，`hybrid` = X25519MLKEM768 的 1216B（ML-KEM 封装公钥 1184 ‖ 另一把 X25519 公钥 32；
    /// 两份里的 X25519 是各自独立的密钥，同 Chrome / uTLS：用同一把的话旁观者比一下两份的尾 32 字节就能认出来）
    pub fn new(server_name: &str, alpn: &[Vec<u8>], x25519: &[u8], hybrid: &[u8]) -> Self {
        let cipher_grease = grease();
        let first = grease();
        let mut last = grease();
        if first == last {
            last ^= 0x1010; // 两个扩展 GREASE 必须不同
        }
        // supported_groups 与 key_share 的 GREASE 组用同一个值：RFC 8446 §4.2.8 要求 key_share 里每个组都出现在
        // supported_groups，严格的服务端（如 Akamai）否则回 illegal_parameter
        let group_grease = grease();
        let alpn: Vec<&[u8]> = if alpn.is_empty() {
            DEFAULT_ALPN.to_vec()
        } else {
            alpn.iter().map(Vec::as_slice).collect()
        };

        let mut middle: Vec<(u16, Vec<u8>)> = Vec::with_capacity(18);
        middle.push((SERVER_NAME, server_name_body(server_name)));
        middle.push((0x0017, vec![])); // extended_master_secret
        middle.push((0xFF01, vec![0])); // renegotiation_info
        let mut groups = Writer::default();
        groups.u16_prefixed(|w| {
            for g in [group_grease, X25519MLKEM768, X25519, SECP256R1, SECP384R1] {
                w.u16(g);
            }
        });
        middle.push((SUPPORTED_GROUPS, groups.0));
        middle.push((0x000B, vec![1, 0])); // ec_point_formats = uncompressed
        middle.push((0x0023, vec![])); // session_ticket
        let mut protocols = Writer::default();
        protocols.u16_prefixed(|w| {
            for p in &alpn {
                w.u8_prefixed(|w| w.bytes(p));
            }
        });
        middle.push((ALPN, protocols.0));
        middle.push((0x0005, vec![1, 0, 0, 0, 0])); // status_request（OCSP）
        let mut algorithms = Writer::default();
        algorithms.u16_prefixed(|w| {
            // GREASE、ML-DSA-44 / 65 / 87（没有公共 CA 签这种证书，服务端选它只会是自己拿着 ML-DSA 证书），之后同 Chrome 133
            w.u16(grease());
            for s in [0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601] {
                w.u16(s);
            }
        });
        middle.push((SIGNATURE_ALGORITHMS, algorithms.0));
        middle.push((0x0012, vec![])); // signed_certificate_timestamp
        middle.push((
            KEY_SHARE,
            key_share_body(&[(group_grease, &[0]), (X25519MLKEM768, hybrid), (X25519, x25519)]),
        ));
        middle.push((0x002D, vec![1, 1])); // psk_key_exchange_modes = psk_dhe_ke
        let mut versions = Writer::default();
        versions.u8_prefixed(|w| {
            w.u16(grease());
            w.u16(0x0304);
            w.u16(0x0303);
        });
        middle.push((SUPPORTED_VERSIONS, versions.0));
        middle.push((0x001B, vec![2, 0, 2])); // compress_certificate = brotli
        if alpn.contains(&&b"h2"[..]) {
            let mut alps = Writer::default();
            alps.u16_prefixed(|w| w.u8_prefixed(|w| w.bytes(b"h2")));
            middle.push((ALPS, alps.0));
        }
        middle.push((ECH, ech_grease()));
        middle.push((TRUST_ANCHOR_IDS, hex(TRUST_ANCHOR_IDS_BODY)));
        // Chrome 每条连接都把扩展洗牌（uTLS ShuffleChromeTLSExtensions）：首尾两个 GREASE 不动，其余随机排列。ClientHello 远超
        // 511 字节，没有 padding 扩展；不做会话恢复，也没有 pre_shared_key
        for i in (1..middle.len()).rev() {
            middle.swap(i, random_below(i + 1));
        }
        let cookie_index = 1 + random_below(middle.len());
        let mut extensions = Vec::with_capacity(middle.len() + 2);
        extensions.push((first, vec![]));
        extensions.extend(middle);
        extensions.push((last, vec![0]));
        Self {
            cipher_grease,
            extensions,
            cookie_index,
        }
    }

    /// 换掉某个扩展的内容（没有这个扩展就不动）
    pub fn replace(&mut self, kind: u16, data: Vec<u8>) {
        if let Some(e) = self.extensions.iter_mut().find(|e| e.0 == kind) {
            e.1 = data;
        }
    }

    pub fn alpn(&self) -> Vec<Vec<u8>> {
        let Some((_, body)) = self.extensions.iter().find(|e| e.0 == ALPN) else {
            return vec![];
        };
        let mut out = vec![];
        let mut i = 2;
        while i < body.len() {
            let n = body[i] as usize;
            out.push(body[i + 1..i + 1 + n].to_vec());
            i += 1 + n;
        }
        out
    }

    /// Chrome 的 cipher 列表（首个是 GREASE）
    fn suites(&self) -> Vec<u16> {
        vec![
            self.cipher_grease,
            0x1301, 0x1302, 0x1303, // TLS 1.3
            0xC02B, 0xC02F, 0xC02C, 0xC030, // ECDHE-ECDSA / RSA AES-GCM
            0xCCA9, 0xCCA8, // ECDHE ChaCha20
            0xC013, 0xC014, // ECDHE-RSA AES-CBC-SHA
            0x009C, 0x009D, // RSA AES-GCM
            0x002F, 0x0035, // RSA AES-CBC-SHA
        ]
    }

    /// 线上的扩展列表：有 cookie 时插在 `cookie_index` 处
    fn wire(&self, cookie: Option<&[u8]>) -> Vec<(u16, Vec<u8>)> {
        let mut out = self.extensions.clone();
        if let Some(cookie) = cookie {
            let mut body = Writer::default();
            body.u16_prefixed(|w| w.bytes(cookie));
            out.insert(self.cookie_index, (COOKIE, body.0));
        }
        out
    }

    /// ClientHello handshake 消息（含 4B 头）
    pub fn message(&self, random: &[u8; 32], session_id: &[u8; 32], cookie: Option<&[u8]>) -> Vec<u8> {
        encode(random, session_id, &self.suites(), &self.wire(cookie))
    }
}

/// 按给定字段编一个 ClientHello handshake 消息（含 4B 头），compression 固定 null
fn encode(random: &[u8; 32], session_id: &[u8], suites: &[u16], extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Writer::default();
    body.u16(0x0303); // legacy_version
    body.bytes(random);
    body.u8_prefixed(|w| w.bytes(session_id));
    body.u16_prefixed(|w| {
        for c in suites {
            w.u16(*c);
        }
    });
    body.u8_prefixed(|w| w.u8(0));
    body.u16_prefixed(|w| {
        for (kind, data) in extensions {
            w.u16(*kind);
            w.u16_prefixed(|w| w.bytes(data));
        }
    });
    let mut message = Writer::default();
    message.u8(1); // client_hello
    message.u24_prefixed(|w| w.bytes(&body.0));
    message.0
}

/// ech_outer_extensions（只出现在 ClientHelloInner 里）
const ECH_OUTER_EXTENSIONS: u16 = 0xFD00;

/// 一次握手的 ECH 内外两份 ClientHello（RFC 9849 §6.1，照 MeowX iOS 客户端的 ECHClientHello.swift），都从同一份模板派生：
/// - 外层（线上真正发出去的）：模板原样，SNI 换成 public_name，ECH GREASE 换成真的 encrypted_client_hello（outer）；
/// - 内层（加密在外层的 payload 里）：模板原样，SNI 是真正的服务器名，ECH 扩展是 inner（0x01），supported_versions 只留 GREASE
///   与 TLS 1.3，套件只留 GREASE 与三个 1.3 套件；与外层相同的扩展（key_share、supported_groups……）用 ech_outer_extensions
///   引用外层，不重复加密。内外共用 session_id 与 key share 的密钥，random 各自独立。
///
/// 服务端解开后按外层的扩展顺序把被引用的扩展原样补回，`inner` 就是补回之后的样子，进内层握手摘要
pub struct EchHello {
    config: std::sync::Arc<crate::ech::ClientConfig>,
    pub inner_random: [u8; 32],
    outer_random: [u8; 32],
    session_id: [u8; 32],
    enc: Vec<u8>,
    sealer: Box<dyn tokio_rustls::rustls::crypto::hpke::HpkeSealer>,
    /// 最近一次的内层 ClientHello（服务端补回之后的样子，含 4B 头）
    pub inner: Vec<u8>,
    /// 最近一次的外层 ClientHello（线上发的，含 4B 头）
    pub outer: Vec<u8>,
    /// 第一个外层的 encrypted_client_hello 扩展体：HelloRetryRequest 没接受 ECH 时第二个外层原样抄它（同 Go crypto/tls）
    first_outer: Vec<u8>,
}

impl EchHello {
    pub fn new(
        config: std::sync::Arc<crate::ech::ClientConfig>,
        template: &Template,
        session_id: [u8; 32],
        outer_random: [u8; 32],
    ) -> std::io::Result<Self> {
        let (enc, sealer) = config.sealer()?;
        let mut this = Self {
            config,
            inner_random: random_bytes(),
            outer_random,
            session_id,
            enc,
            sealer,
            inner: vec![],
            outer: vec![],
            first_outer: vec![],
        };
        this.build(template, None, true)?;
        Ok(this)
    }

    pub fn public_name(&self) -> &str {
        &self.config.public_name
    }

    /// HelloRetryRequest 之后的第二个外层 ClientHello（`template` 已换好 key share）。`accepted`（HRR 接受了 ECH）时内层跟着
    /// 重编、用同一个 HPKE 上下文重新加密（enc 置空，RFC 9849 §6.1.5）；没接受时内层不再有意义，ECH 扩展照抄第一个
    pub fn retry(&mut self, template: &Template, cookie: Option<&[u8]>, accepted: bool) -> std::io::Result<()> {
        if accepted {
            self.build(template, cookie, false)
        } else {
            let first = self.first_outer.clone();
            self.outer = encode(&self.outer_random, &self.session_id, &template.suites(), &self.outer_extensions(template, cookie, first));
            Ok(())
        }
    }

    /// 外层的扩展：模板原样，SNI 换成 public_name、ECH 换成给定的扩展体
    fn outer_extensions(&self, template: &Template, cookie: Option<&[u8]>, ech: Vec<u8>) -> Vec<(u16, Vec<u8>)> {
        template
            .wire(cookie)
            .into_iter()
            .map(|(kind, data)| match kind {
                SERVER_NAME => (kind, server_name_body(&self.config.public_name)),
                ECH => (kind, ech.clone()),
                _ => (kind, data),
            })
            .collect()
    }

    /// ECHClientHello（outer）：type ‖ cipher_suite ‖ config_id ‖ enc<0..2^16-1> ‖ payload<1..2^16-1>
    fn outer_body(&self, enc: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut w = Writer::default();
        w.u8(0);
        w.u16(self.config.kdf);
        w.u16(self.config.aead);
        w.u8(self.config.config_id);
        w.u16_prefixed(|w| w.bytes(enc));
        w.u16_prefixed(|w| w.bytes(payload));
        w.0
    }

    fn build(&mut self, template: &Template, cookie: Option<&[u8]>, include_enc: bool) -> std::io::Result<()> {
        let extensions = template.wire(cookie);
        // 内层留在原处、不引用外层的扩展：SNI、ECH、supported_versions（内外不同）
        let inner_only = |k: u16| matches!(k, SERVER_NAME | ECH | SUPPORTED_VERSIONS);
        let compressed: Vec<(u16, Vec<u8>)> = extensions.iter().filter(|e| !inner_only(e.0)).cloned().collect();
        let mut decoded = vec![]; // 服务端补回之后的内层扩展
        let mut encoded = vec![]; // 实际加密的内层扩展
        let mut referenced = false;
        for (kind, data) in &extensions {
            if inner_only(*kind) {
                let data = match *kind {
                    ECH => vec![1], // ECHClientHello type = inner
                    SUPPORTED_VERSIONS => inner_versions(data),
                    _ => data.clone(),
                };
                decoded.push((*kind, data.clone()));
                encoded.push((*kind, data));
            } else if !referenced {
                // 第一个可引用的扩展处放 ech_outer_extensions，按外层顺序列出全部可引用的（服务端在外层里顺着往后找）
                referenced = true;
                decoded.extend(compressed.iter().cloned());
                let mut list = Writer::default();
                list.u8_prefixed(|w| {
                    for (k, _) in &compressed {
                        w.u16(*k);
                    }
                });
                encoded.push((ECH_OUTER_EXTENSIONS, list.0));
            }
        }
        let inner_suites = [template.cipher_grease, 0x1301, 0x1302, 0x1303];
        self.inner = encode(&self.inner_random, &self.session_id, &inner_suites, &decoded);
        // EncodedClientHelloInner：ClientHello 结构（不含 4B 头）、legacy_session_id 置空，后面补 0（§6.1.3 的推荐填充）
        let mut plain = encode(&self.inner_random, &[], &inner_suites, &encoded).split_off(4);
        let name = extensions.iter().find(|e| e.0 == SERVER_NAME).map(|e| e.1.len().saturating_sub(5));
        let max = self.config.max_name_length as usize;
        let mut padding = match name {
            Some(n) => max.saturating_sub(n),
            None => max + 9,
        };
        padding += 31 - ((plain.len() + padding - 1) % 32);
        plain.resize(plain.len() + padding, 0);

        // 外层：先放全 0 的 payload 算 AAD（ClientHelloOuterAAD = 外层 ClientHello 去掉 4B 头），加密后换上真的
        let enc = if include_enc { self.enc.clone() } else { vec![] };
        let suites = template.suites();
        let placeholder = self.outer_body(&enc, &vec![0; plain.len() + 16]);
        let aad = encode(&self.outer_random, &self.session_id, &suites, &self.outer_extensions(template, cookie, placeholder))
            .split_off(4);
        let payload = self.sealer.seal(&aad, &plain).map_err(std::io::Error::other)?;
        let body = self.outer_body(&enc, &payload);
        if include_enc {
            self.first_outer = body.clone();
        }
        self.outer = encode(&self.outer_random, &self.session_id, &suites, &self.outer_extensions(template, cookie, body));
        Ok(())
    }
}

/// 内层的 supported_versions：只留 GREASE 与 TLS 1.3（RFC 9849 §6.1：内层不得声明 1.2 及以下）
fn inner_versions(outer: &[u8]) -> Vec<u8> {
    let is_grease = |v: u16| v & 0x0F0F == 0x0A0A && v >> 12 == (v >> 4) & 0x0F;
    let mut w = Writer::default();
    w.u8_prefixed(|w| {
        for c in outer[1..].chunks(2) {
            let v = u16::from_be_bytes([c[0], c[1]]);
            if v == 0x0304 || is_grease(v) {
                w.u16(v);
            }
        }
    });
    w.0
}

fn server_name_body(name: &str) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16_prefixed(|w| {
        w.u8(0); // host_name
        w.u16_prefixed(|w| w.bytes(name.as_bytes()));
    });
    w.0
}

pub fn key_share_body(entries: &[(u16, &[u8])]) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16_prefixed(|w| {
        for (group, key) in entries {
            w.u16(*group);
            w.u16_prefixed(|w| w.bytes(key));
        }
    });
    w.0
}

/// ECH GREASE（BoringSSL 的缺省做法，uTLS BoringGREASEECH）：没有真的 ECH 配置时照样发一份长得像的。
/// `outer(0) ‖ HKDF-SHA256 ‖ AES-128-GCM ‖ config_id 随机 ‖ enc(32) ‖ payload`，payload 是随机字节，
/// 长度 = {128, 160, 192, 224} 里随机一档 + 16（AEAD tag）。enc 是一把现生成的 X25519 公钥，不是任意 32 字节：
/// 任意字节只有一半落在曲线上，可统计区分
fn ech_grease() -> Vec<u8> {
    let mut w = Writer::default();
    w.u8(0);
    w.u16(0x0001);
    w.u16(0x0001);
    w.u8(random_bytes::<1>()[0]);
    let secret = x25519_dalek::StaticSecret::from(random_bytes::<32>());
    w.u16_prefixed(|w| w.bytes(x25519_dalek::PublicKey::from(&secret).as_bytes()));
    let len = [128, 160, 192, 224][random_below(4)] + 16;
    let mut payload = vec![0; len];
    SystemRandom::new().fill(&mut payload).expect("system random");
    w.u16_prefixed(|w| w.bytes(&payload));
    w.0
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// 按 TLS 的长度前缀写字节
#[derive(Default)]
pub struct Writer(pub Vec<u8>);
impl Writer {
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    fn prefixed(&mut self, width: usize, f: impl FnOnce(&mut Self)) {
        let at = self.0.len();
        self.0.resize(at + width, 0);
        f(self);
        let len = self.0.len() - at - width;
        let bytes = (len as u32).to_be_bytes();
        self.0[at..at + width].copy_from_slice(&bytes[4 - width..]);
    }
    pub fn u8_prefixed(&mut self, f: impl FnOnce(&mut Self)) {
        self.prefixed(1, f)
    }
    pub fn u16_prefixed(&mut self, f: impl FnOnce(&mut Self)) {
        self.prefixed(2, f)
    }
    pub fn u24_prefixed(&mut self, f: impl FnOnce(&mut Self)) {
        self.prefixed(3, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 逐个读出扩展（类型, 内容）
    fn extensions(message: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let sid = message[38] as usize;
        let mut i = 39 + sid;
        let suites = u16::from_be_bytes([message[i], message[i + 1]]) as usize;
        i += 2 + suites;
        i += 1 + message[i] as usize;
        let end = i + 2 + u16::from_be_bytes([message[i], message[i + 1]]) as usize;
        i += 2;
        let mut out = vec![];
        while i < end {
            let kind = u16::from_be_bytes([message[i], message[i + 1]]);
            let len = u16::from_be_bytes([message[i + 2], message[i + 3]]) as usize;
            out.push((kind, message[i + 4..i + 4 + len].to_vec()));
            i += 4 + len;
        }
        assert_eq!(i, message.len());
        out
    }

    #[test]
    fn chrome_hello_has_the_chrome_156_shape() {
        let x = random_bytes::<32>();
        let hybrid = vec![7; 1216];
        let t = Template::new("www.example.com", &[], &x, &hybrid);
        let m = t.message(&[1; 32], &[2; 32], None);
        assert_eq!(m[0], 1);
        assert_eq!(u32::from_be_bytes([0, m[1], m[2], m[3]]) as usize, m.len() - 4);
        let ext = extensions(&m);
        let is_grease = |v: u16| v & 0x0F0F == 0x0A0A && v >> 12 == (v >> 4) & 0x0F;
        assert!(is_grease(ext[0].0) && ext[0].1.is_empty());
        assert!(is_grease(ext.last().unwrap().0) && ext.last().unwrap().1 == [0]);
        let kinds: std::collections::BTreeSet<u16> = ext[1..ext.len() - 1].iter().map(|e| e.0).collect();
        let expected = [
            0x0000, 0x0005, 0x000A, 0x000B, 0x000D, 0x0010, 0x0012, 0x0017, 0x001B, 0x0023, 0x002B, 0x002D,
            0x0033, 0x44CD, 0xCA34, 0xFE0D, 0xFF01,
        ];
        assert_eq!(kinds, expected.into_iter().collect());
        // key_share：GREASE(1B) ‖ X25519MLKEM768(1216) ‖ X25519(32)，GREASE 组与 supported_groups 的第一项相同
        let shares = &ext.iter().find(|e| e.0 == KEY_SHARE).unwrap().1;
        let groups = &ext.iter().find(|e| e.0 == SUPPORTED_GROUPS).unwrap().1;
        assert_eq!(&shares[2..4], &groups[2..4]);
        assert_eq!(shares.len(), 2 + 4 + 1 + 4 + 1216 + 4 + 32);
        assert_eq!(&shares[shares.len() - 32..], &x);
        assert_eq!(t.alpn(), vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        // HelloRetryRequest 之后只换 key_share、插 cookie，其它字节不变
        let mut retry = t.clone();
        retry.replace(KEY_SHARE, key_share_body(&[(SECP256R1, &[4; 65])]));
        let m2 = retry.message(&[1; 32], &[2; 32], Some(b"cookie"));
        let ext2 = extensions(&m2);
        assert_eq!(ext2.len(), ext.len() + 1);
        assert!(ext2.iter().any(|e| e.0 == COOKIE && e.1 == b"\x00\x06cookie"));
        let same: Vec<_> = ext2.iter().filter(|e| e.0 != COOKIE && e.0 != KEY_SHARE).collect();
        let before: Vec<_> = ext.iter().filter(|e| e.0 != KEY_SHARE).collect();
        assert_eq!(same, before);
    }

    #[test]
    fn alps_only_goes_with_h2() {
        let t = Template::new("a.example", &[b"http/1.1".to_vec()], &[1; 32], &[2; 1216]);
        let ext = extensions(&t.message(&[0; 32], &[0; 32], None));
        assert!(!ext.iter().any(|e| e.0 == ALPS));
        assert_eq!(t.alpn(), vec![b"http/1.1".to_vec()]);
    }

    /// 去掉 GREASE 之后逐项比对：本机 Chrome 156 实抓的 ClientHello（MeowX iOS 仓库的 ChromeFingerprintFixtures，
    /// 抓的是 https://www.example.test/）与我们生成的那份。扩展顺序每条连接都洗牌，只比集合；
    /// 各扩展的内容除了随机部分（key share 的公钥、ECH GREASE 的载荷）都要相同
    #[test]
    fn matches_a_real_chrome_156_capture() {
        let text = include_str!("../tests/resources/chrome156-clienthello.hex");
        let real = hex(text.trim());
        let ours = Template::new("www.example.test", &[], &[1; 32], &[2; 1216]).message(&[0; 32], &[0; 32], None);
        let is_grease = |v: u16| v & 0x0F0F == 0x0A0A && v >> 12 == (v >> 4) & 0x0F;
        let u16s = |b: &[u8]| -> Vec<u16> {
            b.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).filter(|v| !is_grease(*v)).collect()
        };
        // 套件
        let suites = |m: &[u8]| {
            let i = 39 + m[38] as usize;
            let n = u16::from_be_bytes([m[i], m[i + 1]]) as usize;
            u16s(&m[i + 2..i + 2 + n])
        };
        assert_eq!(suites(&ours), suites(&real));
        // 扩展：类型集合，各扩展的内容（去掉 GREASE 与随机部分）
        let normalize = |m: &[u8]| -> std::collections::BTreeMap<u16, Vec<u8>> {
            extensions(m)
                .into_iter()
                .filter(|(k, _)| !is_grease(*k))
                .map(|(k, v)| {
                    let v = match k {
                        SUPPORTED_GROUPS | SIGNATURE_ALGORITHMS => {
                            u16s(&v[2..]).iter().flat_map(|x| x.to_be_bytes()).collect()
                        }
                        SUPPORTED_VERSIONS => u16s(&v[1..]).iter().flat_map(|x| x.to_be_bytes()).collect(),
                        // key share：只比（组, 长度）
                        KEY_SHARE => {
                            let mut out = vec![];
                            let mut i = 2;
                            while i < v.len() {
                                let g = u16::from_be_bytes([v[i], v[i + 1]]);
                                let n = u16::from_be_bytes([v[i + 2], v[i + 3]]);
                                if !is_grease(g) {
                                    out.extend_from_slice(&g.to_be_bytes());
                                    out.extend_from_slice(&n.to_be_bytes());
                                }
                                i += 4 + n as usize;
                            }
                            out
                        }
                        // ECH GREASE：类型、KDF、AEAD、enc 长度；载荷长度在 144 / 176 / 208 / 240 里
                        ECH => {
                            let enc = u16::from_be_bytes([v[6], v[7]]) as usize;
                            let payload = u16::from_be_bytes([v[8 + enc], v[9 + enc]]);
                            assert!([144, 176, 208, 240].contains(&payload), "{payload}");
                            let mut out = v[..5].to_vec();
                            out.extend_from_slice(&(enc as u16).to_be_bytes());
                            out
                        }
                        _ => v,
                    };
                    (k, v)
                })
                .collect()
        };
        assert_eq!(normalize(&ours), normalize(&real));
    }
}
