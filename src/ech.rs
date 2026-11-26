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
fn decode(bytes: &[u8]) -> io::Result<Selected> {
    Ok(Selected{mode:EchConfig::new(EchConfigListBytes::from(bytes), hpke::SUITES).map_err(io::Error::other)?,bytes:bytes.to_vec()})
}
impl Options {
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

/// Only rustls emits this error after authenticating the outer handshake.
pub fn retry(err: &io::Error) -> Option<Selected> {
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
