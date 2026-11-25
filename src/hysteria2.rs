#[path = "hysteria2_udp.rs"]
mod udp;
use crate::{
    config::{invalid, Proxy},
    relay::Network,
};
use quinn::{crypto::rustls::QuicClientConfig, Connection, Endpoint};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::timeout,
};
pub(crate) use udp::relay as datagrams;

#[path = "hysteria2_brutal.rs"]
mod brutal;
#[path = "hysteria2_path.rs"]
mod path;
pub(crate) use path::bandwidth;
pub(crate) use path::Options;
struct Session {
    hop: Option<tokio::task::JoinHandle<()>>,
    udp: bool,
    _endpoint: Endpoint,
    _http3: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    quic: Connection,
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Some(task) = self.hop.take() {
            task.abort();
        }
        self.quic.close(0u32.into(), b"session closed");
    }
}
#[derive(Default)]
pub struct Pool {
    session: Mutex<Option<Session>>,
}
impl Pool {
    async fn dial(node: &Proxy, net: &impl Network, datagrams: bool) -> io::Result<Session> {
        let tls = node
            .transport
            .as_ref()
            .ok_or(invalid("Hysteria2 requires TLS"))?;
        let ip = match node.server.parse::<Ipv4Addr>() {
            Ok(ip) => ip,
            Err(_) => net
                .resolve(&node.server)
                .await?
                .into_iter()
                .next()
                .ok_or(invalid("missing Hysteria2 IPv4 endpoint"))?,
        };
        let rate = Arc::<brutal::Rate>::default();
        let first = node.hy_options.choose(node.port)?;
        let logical = SocketAddrV4::new(ip, first);
        let mut ep = Endpoint::new_with_abstract_socket(
            Default::default(),
            None,
            node.hy_options.socket(net, logical, first, rate.clone())?,
            Arc::new(quinn::TokioRuntime),
        )?;
        let mut config = tls.config().clone();
        config.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(config).map_err(io::Error::other)?,
        ));
        let mut transport = quinn::TransportConfig::default();
        if datagrams && cfg!(target_os = "android") {
            // Keep independent QUIC packets as separate UDP writes on Android. Some
            // virtual network paths accept UDP_SEGMENT but drop the batched payload.
            transport.enable_segmentation_offload(false);
        }
        if node.hy_options.up > 0 {
            transport.congestion_controller_factory(rate.clone());
        }
        client.transport_config(Arc::new(transport));
        ep.set_default_client_config(client);
        let quic = ep
            .connect(logical.into(), &tls.server_name())
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic.clone()))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            driver.wait_idle().await;
        });
        let request = http::Request::post("https://hysteria/auth")
            .header(
                "hysteria-auth",
                node.password
                    .as_deref()
                    .ok_or(invalid("missing Hysteria2 password"))?,
            )
            .header("hysteria-cc-rx", node.hy_options.down.to_string())
            .header("hysteria-padding", "")
            .body(())
            .map_err(io::Error::other)?;
        let mut stream = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        stream.finish().await.map_err(io::Error::other)?;
        let response = stream.recv_response().await.map_err(io::Error::other)?;
        if response.status().as_u16() != 233 {
            return Err(invalid("Hysteria2 authentication rejected"));
        }
        let udp = response
            .headers()
            .get("hysteria-udp")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"));
        rate.negotiate(
            node.hy_options.up,
            response
                .headers()
                .get("hysteria-cc-rx")
                .and_then(|v| v.to_str().ok())
                .or(Some("0")),
        );
        let hop = node.hy_options.hop(net.clone(), ep.clone(), logical, rate);
        Ok(Session {
            hop,
            udp,
            _endpoint: ep,
            _http3: sender,
            quic,
        })
    }
    async fn connection(&self, node: &Proxy, net: &impl Network) -> io::Result<Connection> {
        let mut session = self.session.lock().await;
        if let Some(s) = session.as_ref().filter(|s| s.quic.close_reason().is_none()) {
            return Ok(s.quic.clone());
        }
        let new = Self::dial(node, net, false).await?;
        let conn = new.quic.clone();
        *session = Some(new);
        Ok(conn)
    }
    pub async fn relay(
        &self,
        mut app: crate::observe::Metered,
        node: &Proxy,
        dst: SocketAddrV4,
        hostname: Option<&str>,
        net: &impl Network,
    ) -> io::Result<()> {
        let (mut wr, mut rr) = timeout(Duration::from_secs(10), async {
            let conn = self.connection(node, net).await?;
            let (mut wr, rr) = conn.open_bi().await.map_err(io::Error::other)?;
            let addr =
                crate::datagram::authority(dst, hostname);
            let mut request = vec![0x44, 0x01];
            if addr.len() < 64 {
                request.push(addr.len() as u8);
            } else {
                request.extend(((addr.len() as u16) | 0x4000).to_be_bytes());
            }
            request.extend_from_slice(addr.as_bytes());
            request.push(0);
            wr.write_all(&request).await.map_err(io::Error::other)?;
            Ok::<_, io::Error>((wr, rr))
        })
        .await??;
        let (mut ra, mut wa) = app.split();
        let upload = async {
            tokio::io::copy(&mut ra, &mut wr).await?;
            wr.finish().map_err(io::Error::other)
        };
        let download = async {
            timeout(Duration::from_secs(10), async {
                let status = rr.read_u8().await?;
                discard_field(&mut rr).await?;
                discard_field(&mut rr).await?;
                if status != 0 {
                    return Err(invalid("Hysteria2 CONNECT rejected"));
                }
                Ok(())
            })
            .await??;
            // Quinn hands out already decrypted, ordered chunks. Only batch data already available.
            let mut chunks: [bytes::Bytes; 32] = Default::default();
            while let Some(n) = rr
                .read_chunks(&mut chunks)
                .await
                .map_err(io::Error::other)?
            {
                let mut slices: [io::IoSlice<'_>; 32] =
                    std::array::from_fn(|i| io::IoSlice::new(&chunks[i]));
                let mut remaining = &mut slices[..n];
                while !remaining.is_empty() {
                    let written = wa.write_vectored(remaining).await?;
                    if written == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    io::IoSlice::advance_slices(&mut remaining, written);
                }
                chunks[..n].fill(bytes::Bytes::new());
            }
            wa.shutdown().await
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    }
}
async fn discard_field(r: &mut quinn::RecvStream) -> io::Result<()> {
    let first = r.read_u8().await?;
    let width = 1u32 << (first >> 6);
    let mut n = u64::from(first & 63);
    for _ in 1..width {
        n = (n << 8) | u64::from(r.read_u8().await?);
    }
    if n > 65535 {
        return Err(invalid("oversized Hysteria2 response"));
    }
    let mut sink = tokio::io::sink();
    let copied = tokio::io::copy(&mut r.take(n), &mut sink).await?;
    if copied != n {
        return Err(invalid("truncated Hysteria2 response"));
    }
    Ok(())
}
