//! A single QUIC connection multiplexes independent DNS questions on bidirectional streams.
use super::*;
use crate::config::Target;
use bytes::{Buf, Bytes};
use std::{net::SocketAddr, sync::Arc};

pub(super) struct Session {
    _endpoint: quinn::Endpoint,
    _bridge: Option<Arc<crate::quic_path::Bridge>>,
    conn: quinn::Connection,
    h3: Option<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
}
impl Session {
    pub fn alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }
    pub async fn open(
        cfg: &Config,
        route: Option<&(Arc<Config>, Target)>,
        host: &str,
        port: u16,
        h3: bool,
        net: &impl Network,
    ) -> io::Result<Self> {
        let fixed = host.parse::<IpAddr>().ok().or_else(|| {
            cfg.hosts
                .get(host)?
                .iter()
                .copied()
                .find(|ip| ip.is_ipv4() || cfg.ipv6)
        });
        let (socket, peer, bridge) = if let Some((active, target)) = route {
            let peer = SocketAddr::new(fixed.unwrap_or(Ipv4Addr::LOCALHOST.into()), port);
            let outer = crate::udp::packet_channel(
                active,
                *target,
                peer,
                fixed.is_none().then(|| host.to_owned()),
                net,
            )
            .await?;
            let (s, p, b) = crate::quic_path::bridge(outer).await?;
            (s, p, Some(b))
        } else {
            let ip = match fixed {
                Some(ip) => ip,
                None => {
                    let v4 = bootstrap(host, &cfg.dns_servers.default, net, false)
                        .await
                        .unwrap_or_default();
                    match v4.first() {
                        Some(ip) => *ip,
                        None if cfg.ipv6 => *bootstrap(host, &cfg.dns_servers.default, net, true)
                            .await?
                            .first()
                            .ok_or(invalid("missing QUIC DNS address"))?,
                        None => return Err(invalid("missing QUIC DNS address")),
                    }
                }
            };
            if ip.is_ipv6() && !cfg.ipv6 {
                return Err(invalid("IPv6 disabled"));
            }
            let s = std::net::UdpSocket::bind(if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })?;
            s.set_nonblocking(true)?;
            net.protect_to(crate::socket::handle(&s), ip)?;
            (s, SocketAddr::new(ip, port), None)
        };
        let endpoint = crate::quic_path::endpoint(socket, bridge.is_some())?;
        let tls = crate::transport::Tls::new(
            host.into(),
            &cfg.dns_roots,
            &[if h3 { "h3" } else { "doq" }.into()],
        )?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls.config().clone())
            .map_err(io::Error::other)?;
        let client = quinn::ClientConfig::new(Arc::new(crypto));
        let conn = endpoint
            .connect_with(client, peer, host)
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let sender = if h3 {
            let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(async move {
                driver.wait_idle().await;
            });
            Some(sender)
        } else {
            None
        };
        Ok(Self {
            _endpoint: endpoint,
            _bridge: bridge,
            conn,
            h3: sender,
        })
    }
    pub async fn query(&self, uri: &http::Uri, q: &[u8]) -> io::Result<Vec<u8>> {
        if q.len() < 12 {
            return Err(invalid("short DNS query"));
        }
        if let Some(mut sender) = self.h3.clone() {
            // Same as DoH over TCP: ID 0 on the wire, the caller's ID back on the answer.
            let mut wire = q.to_vec();
            wire[..2].copy_from_slice(&[0, 0]);
            let path = uri
                .path_and_query()
                .map(|v| v.as_str())
                .filter(|p| *p != "/" && !p.is_empty())
                .unwrap_or("/dns-query");
            let authority = uri.authority().ok_or(invalid("missing DoH3 authority"))?;
            let request = http::Request::post(format!("https://{authority}{path}"))
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .body(())
                .map_err(io::Error::other)?;
            let mut stream = sender
                .send_request(request)
                .await
                .map_err(io::Error::other)?;
            stream
                .send_data(Bytes::from(wire))
                .await
                .map_err(io::Error::other)?;
            stream.finish().await.map_err(io::Error::other)?;
            let response = stream.recv_response().await.map_err(io::Error::other)?;
            if response.status() != http::StatusCode::OK {
                return Err(invalid("DoH3 HTTP request failed"));
            }
            let mut bytes = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.map_err(io::Error::other)? {
                let n = chunk.remaining();
                if n + bytes.len() > 65535 {
                    return Err(invalid("oversized DoH3 response"));
                }
                bytes.extend(chunk.copy_to_bytes(n));
            }
            if bytes.len() < 12 {
                return Err(invalid("short DoH3 response"));
            }
            bytes[..2].copy_from_slice(&q[..2]);
            return Ok(bytes);
        }
        let (mut tx, mut rx) = self.conn.open_bi().await.map_err(io::Error::other)?;
        let len = u16::try_from(q.len()).map_err(io::Error::other)?;
        tx.write_all(&len.to_be_bytes())
            .await
            .map_err(io::Error::other)?;
        tx.write_all(&[0, 0]).await.map_err(io::Error::other)?;
        tx.write_all(&q[2..]).await.map_err(io::Error::other)?;
        tx.finish().map_err(io::Error::other)?;
        let mut framed = rx.read_to_end(65537).await.map_err(io::Error::other)?;
        if framed.len() < 14
            || usize::from(u16::from_be_bytes([framed[0], framed[1]])) + 2 != framed.len()
            || framed[2..4] != [0, 0]
        {
            return Err(invalid("invalid DoQ response"));
        }
        framed[2..4].copy_from_slice(&q[..2]);
        Ok(framed.split_off(2))
    }
}
