use crate::{
    carrier::pipe,
    config::{invalid, Kind},
    http_carrier::random_index,
    transport::BoxStream,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::Value;
use std::{
    io,
    sync::{Arc, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{self as aio, AsyncReadExt, AsyncWriteExt};

#[derive(Default, Deserialize)]
struct Options {
    mode: Option<String>,
    host: Option<String>,
    path: Option<String>,
}

pub(crate) struct Plan {
    snell: bool,
    tls: bool,
    host: String,
    path: String,
    port: u16,
}

impl Plan {
    pub(crate) fn take(node: &mut Value) -> io::Result<Option<OptionsForNode>> {
        let Some(fields) = node.as_object_mut() else {
            return Err(invalid("invalid proxy"));
        };
        let opts = match fields.get("type").and_then(Value::as_str) {
            Some("ss") => {
                let plugin = fields.remove("plugin");
                let opts = fields.remove("plugin-opts");
                match plugin.as_ref().and_then(Value::as_str).map(str::trim) {
                    None if plugin.as_ref().is_none_or(Value::is_null) => return Ok(None),
                    Some("") => return Ok(None),
                    Some("obfs" | "simple-obfs") => opts,
                    _ => return Err(invalid("unsupported Shadowsocks plugin")),
                }
            }
            Some("snell") => {
                let Some(opts) = fields.remove("obfs-opts") else {
                    return Ok(None);
                };
                if fields.get("version").and_then(Value::as_u64) == Some(6) {
                    return Ok(None);
                }
                Some(opts)
            }
            _ => return Ok(None),
        };
        let opts: Option<Options> = serde_json::from_value(opts.unwrap_or_default())
            .map_err(|_| invalid("invalid obfs options"))?;
        Ok(Some(OptionsForNode(opts.unwrap_or_default())))
    }

    fn identity(&self) -> io::Result<(String, String)> {
        static SNELL_ID: OnceLock<(String, String)> = OnceLock::new();
        if self.snell {
            if let Some(value) = SNELL_ID.get() {
                return Ok(value.clone());
            }
        }
        let mut key = [0; 16];
        random(&mut key)?;
        let agent = if self.snell {
            format!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.{}; rv:64.0) Gecko/20100101 Firefox/{}.0", 9 + random_index(6)?, 22 + random_index(43)?)
        } else {
            format!("curl/7.{}.{}", random_index(52)?, random_index(3)?)
        };
        let pair = (agent, STANDARD.encode(key));
        Ok(if self.snell {
            SNELL_ID.get_or_init(|| pair).clone()
        } else {
            pair
        })
    }

    fn first(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        if self.tls {
            let limit = if self.snell { 1024 } else { 2048 };
            let n = data.len().min(limit);
            let mut packet = hello(&self.host, &data[..n])?;
            for piece in data[n..].chunks(16384) {
                record(&mut packet, 23, 3, piece);
            }
            return Ok(packet);
        }
        let (agent, key) = self.identity()?;
        let mut host = self.host.clone();
        if !self.snell && self.port != 80 {
            host = format!("{host}:{}", self.port);
        }
        let path = &self.path;
        let mut header = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
        let size = data.len();
        if self.snell {
            header.push_str(&format!(
                "Content-Length: {size}\r\nSec-WebSocket-Key: {key}\r\n\r\n"
            ));
        } else {
            header.push_str(&format!(
                "Sec-WebSocket-Key: {key}\r\nContent-Length: {size}\r\n\r\n"
            ));
        }
        let mut out = header.into_bytes();
        out.extend_from_slice(data);
        Ok(out)
    }

    pub(crate) fn open(self: &Arc<Self>, wire: BoxStream) -> BoxStream {
        let plan = self.clone();
        pipe(move |app| async move {
            let (mut source, mut sink) = aio::split(app);
            let (read, mut write) = aio::split(wire);
            let up = async {
                let mut buf = vec![0; 16384];
                let n = source.read(&mut buf).await?;
                if n > 0 {
                    write.write_all(&plan.first(&buf[..n])?).await?;
                    if plan.tls {
                        let mut frame = Vec::with_capacity(buf.len() + 5);
                        loop {
                            let n = source.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            frame.clear();
                            record(&mut frame, 23, 3, &buf[..n]);
                            write.write_all(&frame).await?;
                        }
                    } else {
                        aio::copy(&mut source, &mut write).await?;
                    }
                }
                write.shutdown().await
            };
            let down = async {
                let mut read = aio::BufReader::new(read);
                if plan.tls {
                    let mut stage = 0;
                    let mut buf = Vec::new();
                    loop {
                        let mut hdr = [0; 5];
                        if read.read(&mut hdr[..1]).await? == 0 {
                            break;
                        }
                        read.read_exact(&mut hdr[1..]).await?;
                        if stage == 0 && (hdr[0] != 22 || hdr[1] != 3) {
                            return Err(invalid("invalid obfs TLS greeting"));
                        }
                        buf.resize(usize::from(u16::from_be_bytes([hdr[3], hdr[4]])), 0);
                        read.read_exact(&mut buf).await?;
                        if stage == 2 || (stage == 1 && hdr[0] != 20) {
                            sink.write_all(&buf).await?;
                        }
                        stage = (stage + 1).min(2);
                    }
                } else {
                    let mut prefix = [0; 5];
                    read.read_exact(&mut prefix).await?;
                    if &prefix != b"HTTP/" {
                        return Err(invalid("invalid obfs HTTP response"));
                    }
                    let mut end = 0u32;
                    for _ in prefix.len()..8192 {
                        end = (end << 8) | u32::from(read.read_u8().await?);
                        if end == 0x0d0a0d0a {
                            break;
                        }
                    }
                    if end != 0x0d0a0d0a {
                        return Err(invalid("oversized obfs HTTP response"));
                    }
                    aio::copy_buf(&mut read, &mut sink).await?;
                }
                sink.shutdown().await
            };
            tokio::try_join!(up, down)?;
            Ok(())
        })
    }
}

pub(crate) struct OptionsForNode(Options);
impl OptionsForNode {
    pub fn build(self, kind: Kind, port: u16) -> io::Result<Option<Arc<Plan>>> {
        let opts = self.0;
        let snell = kind == Kind::Snell;
        let mode = opts
            .mode
            .as_deref()
            .unwrap_or(if snell { "" } else { "http" })
            .trim()
            .to_ascii_lowercase();
        let tls = match mode.as_str() {
            "" | "none" | "off" if snell => return Ok(None),
            "http" => false,
            "tls" => true,
            _ => return Err(invalid("unsupported obfs mode")),
        };
        let host = opts
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(if snell && tls {
                "cloudfront.net"
            } else {
                "bing.com"
            })
            .to_owned();
        if host.len() > 255 || host.bytes().any(|b| !(33..=126).contains(&b)) {
            return Err(invalid("invalid obfs host"));
        }
        let path = if snell { None } else { opts.path }
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "/".into());
        if !path.starts_with('/') || path.parse::<http::uri::PathAndQuery>().is_err() {
            return Err(invalid("invalid obfs HTTP path"));
        }
        Ok(Some(Arc::new(Plan {
            snell,
            tls,
            host,
            path,
            port,
        })))
    }
}

const SUITES: &[u8] = &[
    0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
    0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
    0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
    0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
];
const EXTENSIONS: &[u8] = &[
    0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d,
    0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02,
    0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01,
    0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03, 0x00, 0x16, 0x00, 0x00, 0x00, 0x17,
    0x00, 0x00,
];
fn random(buf: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| invalid("random generator unavailable"))
}
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn record(out: &mut Vec<u8>, kind: u8, minor: u8, bytes: &[u8]) {
    out.extend_from_slice(&[kind, 3, minor]);
    field(out, bytes);
}
fn hello(host: &str, ticket: &[u8]) -> io::Result<Vec<u8>> {
    let mut ext = vec![0, 35];
    field(&mut ext, ticket);
    let mut name = vec![0];
    field(&mut name, host.as_bytes());
    let mut names = Vec::new();
    field(&mut names, &name);
    ext.extend_from_slice(&[0, 0]);
    field(&mut ext, &names);
    ext.extend_from_slice(EXTENSIONS);
    let mut body = vec![3, 3];
    let mut nonce = [0; 32];
    random(&mut nonce)?;
    nonce[..4].copy_from_slice(
        &(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32)
            .to_be_bytes(),
    );
    body.extend_from_slice(&nonce);
    body.push(32);
    random(&mut nonce)?;
    body.extend_from_slice(&nonce);
    field(&mut body, SUITES);
    body.extend_from_slice(&[1, 0]);
    field(&mut body, &ext);
    let mut handshake = vec![1, 0];
    field(&mut handshake, &body);
    let mut frame = Vec::new();
    record(&mut frame, 22, 1, &handshake);
    Ok(frame)
}
