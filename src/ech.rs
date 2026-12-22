//! ECH policy for proxy TLS peers. DNS-derived lists are scoped to this node.
#[path = "ech_hpke.rs"]
mod hpke;
use crate::{
    config::{invalid, Config},
    relay::Network,
};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use serde::Deserialize;
use std::{
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_rustls::rustls::{
    self, client::EchConfig, internal::msgs::codec::Codec, pki_types::EchConfigListBytes,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Options {
    enable: bool,
    config: Option<String>,
    query_server_name: Option<String>,
}
#[derive(Clone)]
pub struct Selected {
    pub mode:EchConfig,
    pub bytes:Vec<u8>,
}
pub struct Plan {
    query: String,
    fixed: Option<Selected>,
    cached: Mutex<Option<(Instant, Selected)>>,
}
pub(crate) fn decode(bytes: &[u8]) -> io::Result<Selected> {
    Ok(Selected{mode:EchConfig::new(EchConfigListBytes::from(bytes), hpke::SUITES).map_err(io::Error::other)?,bytes:bytes.to_vec()})
}
impl Options {
    pub fn enabled(&self) -> bool {
        self.enable
    }
    pub fn plan(self, sni: &str) -> io::Result<Option<Arc<Plan>>> {
        if !self.enable {
            return Ok(None);
        }
        let fixed = self
            .config
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                let list = [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
                    .iter()
                    .find_map(|e| e.decode(s).ok())
                    .ok_or(invalid("invalid ECH config encoding"))?;
                decode(&list)
            })
            .transpose()?;
        let name = self
            .query_server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(sni)
            .trim_end_matches('.');
        if !crate::config::valid_server(name) || name.len() > 253 {
            return Err(invalid("invalid ECH DNS name"));
        }
        Ok(Some(Arc::new(Plan {
            query: name.into(),
            fixed,
            cached: Mutex::new(None),
        })))
    }
}

impl Plan {
    pub async fn mode(&self, cfg: &Config, net: &impl Network) -> io::Result<Selected> {
        if let Some((_, mode)) = self
            .cached
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(until, _)| *until > Instant::now())
        {
            return Ok(mode.clone());
        }
        if let Some(fixed) = &self.fixed {
            return Ok(fixed.clone());
        }
        use ring::rand::{SecureRandom, SystemRandom};
        let mut wire = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        SystemRandom::new()
            .fill(&mut wire[..2])
            .map_err(|_| invalid("missing DNS query ID"))?;
        for part in self.query.split('.') {
            if part.is_empty() || part.len() > 63 {
                return Err(invalid("invalid ECH DNS label"));
            }
            wire.push(part.len() as u8);
            wire.extend_from_slice(part.as_bytes());
        }
        wire.extend_from_slice(&[0, 0, 65, 0, 1]);
        let answer = crate::dns::lookup(cfg, &wire, net).await?;
        let (ttl, list) = https_ech(&answer, wire.len())
            .ok_or(invalid("DNS HTTPS response has no ECH config"))?;
        let mode = decode(list)?;
        *self.cached.lock().unwrap() = Some((
            Instant::now() + Duration::from_secs(u64::from(ttl.min(600))),
            mode.clone(),
        ));
        Ok(mode)
    }
    pub fn remember(&self, retry: &Selected) {
        *self.cached.lock().unwrap() =
            Some((Instant::now() + Duration::from_secs(300), retry.clone()));
    }
}

/// 服务端拒绝 ECH、外层握手已按 public_name 认证完之后给的新配置（rustls 与自己的浏览器指纹 TLS 各报各的错）
pub fn retry(err: &io::Error) -> Option<Selected> {
    if let Some(rejected) = err.get_ref()?.downcast_ref::<crate::chrome_tls::EchRejected>() {
        return decode(rejected.0.as_deref()?).ok();
    }
    let rustls::Error::PeerIncompatible(
        rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs)),
    ) = err.get_ref()?.downcast_ref::<rustls::Error>()?
    else {
        return None;
    };
    decode(&configs.get_encoding()).ok()
}

fn word(w: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes(w.get(i..i + 2)?.try_into().ok()?))
}
fn parameters(rdata: &[u8]) -> Option<(u16, &[u8])> {
    let priority = word(rdata, 0)?;
    if priority == 0 {
        return None;
    }
    let mut pos = 2;
    loop {
        let n = usize::from(*rdata.get(pos)?);
        pos += 1;
        if n == 0 {
            break;
        }
        if n > 63 {
            return None;
        }
        pos += n;
    }
    while pos < rdata.len() {
        let key = word(rdata, pos)?;
        let len = usize::from(word(rdata, pos + 2)?);
        pos += 4;
        let value = rdata.get(pos..pos + len)?;
        pos += len;
        if key == 5 {
            return Some((priority, value));
        }
    }
    None
}
fn https_ech(answer: &[u8], mut pos: usize) -> Option<(u32, &[u8])> {
    if answer.get(3)? & 15 != 0 {
        return None;
    }
    let mut best = None;
    for _ in 0..word(answer, 6)? {
        pos = crate::dns::skip_name(answer, pos)?;
        let kind = word(answer, pos)?;
        let class = word(answer, pos + 2)?;
        let ttl = u32::from_be_bytes(answer.get(pos + 4..pos + 8)?.try_into().ok()?);
        let len = usize::from(word(answer, pos + 8)?);
        pos += 10;
        let data = answer.get(pos..pos + len)?;
        pos += len;
        if kind == 65 && class == 1 {
            if let Some((priority, list)) = parameters(data) {
                if best.is_none_or(|(rank, _, _)| priority < rank) {
                    best = Some((priority, ttl, list));
                }
            }
        }
    }
    best.map(|(_, ttl, list)| (ttl, list))
}

/// 自己的浏览器指纹 TLS（`chrome_tls`）用的 ECH 配置（RFC 9849 §4，同 MeowX iOS 客户端的 ECH.swift）：从 ECHConfigList 里
/// 按顺序选第一份能用的——版本 0xfe0d、KEM 是 X25519 / P-256、对称套件是 HKDF-SHA256 配 AES-128-GCM / AES-256-GCM /
/// ChaCha20-Poly1305（与 rustls 那条路用同一套 HPKE）、public_name 像个域名、没有不认识的强制扩展
pub struct ClientConfig {
    /// 整份 ECHConfig（含 version 与 length）：HPKE 的 info 是 "tls ech" ‖ 0x00 ‖ 它
    raw: Vec<u8>,
    pub config_id: u8,
    public_key: Vec<u8>,
    pub kdf: u16,
    pub aead: u16,
    pub max_name_length: u8,
    /// 外层 ClientHello 的 SNI；ECH 被拒时证书按它校验
    pub public_name: String,
    suite: &'static dyn tokio_rustls::rustls::crypto::hpke::Hpke,
}
impl ClientConfig {
    pub fn select(list: &[u8]) -> io::Result<Self> {
        let malformed = || invalid("malformed ECH config list");
        let total = word(list, 0).ok_or_else(malformed)? as usize;
        if total != list.len() - 2 {
            return Err(malformed());
        }
        let mut pos = 2;
        while pos < list.len() {
            let version = word(list, pos).ok_or_else(malformed)?;
            let len = word(list, pos + 2).ok_or_else(malformed)? as usize;
            let raw = list.get(pos..pos + 4 + len).ok_or_else(malformed)?;
            pos += 4 + len;
            if version == 0xFE0D {
                if let Some(config) = Self::parse(raw).ok_or_else(malformed)? {
                    return Ok(config);
                }
            }
        }
        Err(invalid("no supported ECH config (KEM / cipher suite / public name)"))
    }

    /// 结构坏了是 None；结构对但用不了是 Some(None)
    fn parse(raw: &[u8]) -> Option<Option<Self>> {
        let mut p = 4;
        let take = |p: &mut usize, n: usize| -> Option<&[u8]> {
            let v = raw.get(*p..*p + n)?;
            *p += n;
            Some(v)
        };
        let config_id = take(&mut p, 1)?[0];
        let kem = word(raw, p)?;
        p += 2;
        let n = word(raw, p)? as usize;
        p += 2;
        let public_key = take(&mut p, n)?.to_vec();
        let n = word(raw, p)? as usize;
        p += 2;
        let suites = take(&mut p, n)?;
        if suites.len() % 4 != 0 {
            return None;
        }
        let max_name_length = take(&mut p, 1)?[0];
        let n = take(&mut p, 1)?[0] as usize;
        let public_name = String::from_utf8(take(&mut p, n)?.to_vec()).ok();
        let n = word(raw, p)? as usize;
        p += 2;
        let extensions = take(&mut p, n)?;
        if p != raw.len() {
            return None;
        }
        let mut i = 0;
        let mut mandatory = false;
        while i < extensions.len() {
            let kind = word(extensions, i)?;
            let n = word(extensions, i + 2)? as usize;
            extensions.get(i + 4..i + 4 + n)?;
            mandatory |= kind & 0x8000 != 0;
            i += 4 + n;
        }
        let Some(public_name) = public_name.filter(|n| dns_name(n)) else {
            return Some(None);
        };
        if mandatory {
            return Some(None);
        }
        // hpke::SUITES 的顺序：X25519 × (AES-128, AES-256, ChaCha20)，P-256 × 同上；KDF 都是 HKDF-SHA256
        let base = match (kem, public_key.len()) {
            (0x0020, 32) => 0,
            (0x0010, 65) => 3,
            _ => return Some(None),
        };
        let Some((kdf, aead)) = suites
            .chunks(4)
            .map(|c| (u16::from_be_bytes([c[0], c[1]]), u16::from_be_bytes([c[2], c[3]])))
            .find(|(kdf, aead)| *kdf == 1 && (1..=3).contains(aead))
        else {
            return Some(None);
        };
        Some(Some(Self {
            raw: raw.to_vec(),
            config_id,
            public_key,
            kdf,
            aead,
            max_name_length,
            public_name,
            suite: hpke::SUITES[base + aead as usize - 1],
        }))
    }

    /// 这次握手的 HPKE 发送方上下文：返回 enc（发送方临时公钥）与加密器。第一个 ClientHello 用它加密，
    /// HelloRetryRequest 之后的第二个接着用同一个上下文（RFC 9849 §6.1.5）
    pub fn sealer(&self) -> io::Result<(Vec<u8>, Box<dyn tokio_rustls::rustls::crypto::hpke::HpkeSealer>)> {
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&self.raw);
        let key = tokio_rustls::rustls::crypto::hpke::HpkePublicKey(self.public_key.clone());
        let (enc, sealer) = self.suite.setup_sealer(&info, &key).map_err(io::Error::other)?;
        Ok((enc.0, sealer))
    }
}

/// public_name 的粗检（同 Go crypto/tls）：至少两段，字母数字与连字符，不以连字符开头结尾
fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').count() > 1
        && name.split('.').all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

