//! Read a bounded TCP preface for routing. Always replay all bytes to the outbound.
mod quic;
use crate::{
    config::{invalid, valid_server},
    providers::List,
};
use serde_json::Value;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_rustls::rustls::server::Acceptor;

#[derive(Default)]
pub struct Policy {
    ports: Vec<(u16, u16, bool, bool)>,
    udp: Vec<(u16, u16)>,
    names: std::sync::Mutex<
        crate::bounded_map::BoundedMap<
            (SocketAddr, SocketAddr),
            (std::time::Instant, String),
            1024,
        >,
    >,
    skip_src: Vec<ipnet::IpNet>,
    skip_dst: Vec<ipnet::IpNet>,
    skip_names: Vec<String>,
    force_names: Vec<String>,
    sets: List,
    pure: bool,
    mapped: bool,
}
#[derive(Default)]
pub struct Preface {
    pub bytes: Vec<u8>,
    pub host: String,
    pub http: Option<(String, String)>,
    pub replace: bool,
}
fn strings(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}
impl Policy {
    pub fn new(v: &Value, sets: &List) -> io::Result<Self> {
        if v["enable"] != true {
            return Ok(Self::default());
        }
        let nets = |key: &str| {
            strings(&v[key])
                .map(|s| s.parse().map_err(|_| invalid("invalid sniffer IP range")))
                .collect::<io::Result<Vec<_>>>()
        };
        let mut ports = vec![];
        let mut udp = vec![];
        for (name, tls) in [("HTTP", false), ("TLS", true), ("QUIC", true)] {
            let spec = &v["sniff"][name];
            let selected = if v["sniff"].is_object() {
                !spec.is_null()
            } else if v["sniffing"].is_array() {
                strings(&v["sniffing"]).any(|s| s.eq_ignore_ascii_case(name))
            } else {
                true
            };
            if !selected {
                continue;
            }
            let replace = spec["override-destination"]
                .as_bool()
                .or(v["override-destination"].as_bool())
                .unwrap_or(false);
            let ranges = spec["ports"].as_array().or(v["port-whitelist"].as_array());
            if let Some(ranges) = ranges.filter(|r| !r.is_empty()) {
                for val in ranges {
                    let text = val
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| val.to_string());
                    let (lo, hi) = text.split_once('-').unwrap_or((&text, &text));
                    let (a, b) = (
                        lo.parse().map_err(|_| invalid("invalid sniff port"))?,
                        hi.parse().map_err(|_| invalid("invalid sniff port"))?,
                    );
                    if a == 0 || a > b {
                        return Err(invalid("invalid sniff port range"));
                    }
                    if name == "QUIC" {
                        udp.push((a, b));
                    } else {
                        ports.push((a, b, tls, replace));
                    }
                }
            } else {
                for &port in if tls { &[443, 8443] } else { &[80, 8080] } {
                    if name == "QUIC" {
                        udp.push((port, port));
                    } else {
                        ports.push((port, port, tls, replace));
                    }
                }
            }
        }
        Ok(Self {
            udp,
            names: Default::default(),
            ports,
            skip_src: nets("skip-src-address")?,
            skip_dst: nets("skip-dst-address")?,
            skip_names: strings(&v["skip-domain"]).map(str::to_owned).collect(),
            force_names: strings(&v["force-domain"]).map(str::to_owned).collect(),
            sets: sets.clone(),
            pure: v["parse-pure-ip"].as_bool().unwrap_or(true),
            mapped: v["force-dns-mapping"].as_bool().unwrap_or(true),
        })
    }
    fn matches(&self, patterns: &[String], host: &str) -> bool {
        !host.is_empty()
            && patterns
                .iter()
                .any(|p| crate::fake_ip::matches(host, p, &self.sets))
    }
    pub fn datagram(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        known: &str,
        bytes: &[u8],
    ) -> Option<String> {
        if !self
            .udp
            .iter()
            .any(|(lo, hi)| (*lo..=*hi).contains(&dst.port()))
            || self.skip_src.iter().any(|r| r.contains(&src.ip()))
            || self.skip_dst.iter().any(|r| r.contains(&dst.ip()))
            || self.matches(&self.skip_names, known)
            || (if known.is_empty() {
                !self.pure
            } else {
                !self.mapped && !self.matches(&self.force_names, known)
            })
        {
            return None;
        }
        let key = (src, dst);
        if let Some((_, host)) = self
            .names
            .lock()
            .unwrap()
            .get(&key)
            .filter(|(t, _)| t.elapsed() < Duration::from_secs(60))
        {
            return Some(host.clone());
        }
        let host = quic::name(bytes)?;
        if !valid_server(&host) || self.matches(&self.skip_names, &host) {
            return None;
        }
        self.names
            .lock()
            .unwrap()
            .insert(key, (std::time::Instant::now(), host.clone()));
        Some(host)
    }
    pub async fn inspect(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        src: IpAddr,
        dst: SocketAddr,
        known: &str,
    ) -> io::Result<Preface> {
        let mut result = Preface::default();
        let candidates = self
            .ports
            .iter()
            .filter(|(a, b, _, _)| (*a..=*b).contains(&dst.port()));
        let mut schemes = [None, None];
        for &(_, _, tls, replace) in candidates {
            schemes[tls as usize] = Some(replace);
        }
        if schemes == [None, None]
            || self.skip_src.iter().any(|r| r.contains(&src))
            || self.skip_dst.iter().any(|r| r.contains(&dst.ip()))
            || self.matches(&self.skip_names, known)
            || (if known.is_empty() {
                !self.pure
            } else {
                !self.mapped && !self.matches(&self.force_names, known)
            })
        {
            return Ok(result);
        }
        let mut acceptor = Acceptor::default();
        let until = tokio::time::Instant::now() + Duration::from_millis(180);
        let mut buf = [0; 2048];
        while result.bytes.len() < 16384 {
            let n = match tokio::time::timeout_at(until, stream.read(&mut buf)).await {
                Ok(read) => read?,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            result.bytes.extend_from_slice(&buf[..n]);
            let tls = result.bytes[0] == 22;
            let Some(replace) = schemes[tls as usize] else {
                break;
            };
            let host = if tls {
                let mut block = &buf[..n];
                while !block.is_empty() {
                    if acceptor.read_tls(&mut block)? == 0 {
                        break;
                    }
                }
                match acceptor.accept() {
                    Ok(None) => continue,
                    Ok(Some(hello)) => hello.client_hello().server_name().unwrap_or("").to_owned(),
                    Err(_) => break,
                }
            } else {
                if !result.bytes[0].is_ascii_uppercase() {
                    break;
                }
                let Some(end) = result.bytes.windows(4).position(|s| s == b"\r\n\r\n") else {
                    continue;
                };
                let Ok(head) = std::str::from_utf8(&result.bytes[..end]) else {
                    break;
                };
                let mut lines = head.split("\r\n");
                let mut first = lines.next().unwrap_or("").split_whitespace();
                let (_, Some(path), Some(version)) = (first.next(), first.next(), first.next())
                else {
                    break;
                };
                if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
                    break;
                }
                let mut host = String::new();
                let mut agent = "";
                for h in lines.filter_map(|h| h.split_once(':')) {
                    if h.0.eq_ignore_ascii_case("host") {
                        if let Ok(v) = h.1.trim().parse::<http::uri::Authority>() {
                            host = v.host().to_owned();
                        }
                    } else if h.0.eq_ignore_ascii_case("user-agent") {
                        agent = h.1.trim();
                    }
                }
                if !self.matches(&self.skip_names, &host) && valid_server(&host) {
                    result.http = Some((agent.to_owned(), format!("http://{host}{path}")));
                }
                host
            };
            if valid_server(&host) && !self.matches(&self.skip_names, &host) {
                result.host = host.to_ascii_lowercase();
                result.replace = replace;
            }
            break;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    #[tokio::test]
    async fn fragmented_header_preserves_bytes_and_skip_domains() {
        let settings = serde_json::json!({"enable":true,"sniff":{"HTTP":{"ports":[8080],"override-destination":true}},"skip-domain":["+.skip.test"]});
        let policy = Policy::new(&settings, &Default::default()).unwrap();
        for (host, expected) in [("my.test", "my.test"), ("a.skip.test", "")] {
            let (mut client, mut core) = tokio::io::duplex(512);
            let header =
                format!("GET /a?q=1 HTTP/1.1\r\nHost: {host}:8080\r\nUser-Agent: Qa\r\n\r\nabc")
                    .into_bytes();
            let (result, ()) = tokio::join!(
                policy.inspect(
                    &mut core,
                    "127.0.0.1".parse().unwrap(),
                    "192.0.2.1:8080".parse().unwrap(),
                    ""
                ),
                async {
                    client.write_all(&header[..10]).await.unwrap();
                    tokio::task::yield_now().await;
                    client.write_all(&header[10..]).await.unwrap();
                }
            );
            let result = result.unwrap();
            assert_eq!(result.host, expected);
            assert_eq!(result.bytes, header);
            assert_eq!(result.replace, !expected.is_empty());
            assert_eq!(result.http.is_some(), !expected.is_empty());
        }
    }
    #[tokio::test]
    async fn wrong_port_never_reads_from_a_server_first_connection() {
        let policy = Policy::new(&serde_json::json!({"enable":true}), &Default::default()).unwrap();
        let (_client, mut core) = tokio::io::duplex(64);
        let got = tokio::time::timeout(
            Duration::from_millis(20),
            policy.inspect(
                &mut core,
                "127.0.0.1".parse().unwrap(),
                "192.0.2.1:22".parse().unwrap(),
                "",
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(got.bytes.is_empty());
    }
}
