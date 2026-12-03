#[path = "hysteria2_udp.rs"]
mod udp;
#[path = "hysteria2_io.rs"]
mod io_worker;
#[cfg(target_os="macos")]
#[path="hysteria2_macos.rs"]
mod macos;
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
    io: Arc<io_worker::IoWorker>,
    hop: Option<tokio::task::JoinHandle<()>>,
    parent: Option<usize>,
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
    session: Mutex<Option<CachedSession>>,
}
enum CachedSession {
    Direct(Arc<Session>),
    Routed(std::sync::Weak<Session>),
}
impl Pool {
    async fn dial(cfg: &Arc<crate::config::Config>, parent: crate::config::Target, node: &Proxy, net: &impl Network, datagrams: bool) -> io::Result<Session> {
        let tls = node
            .transport
            .as_ref()
            .ok_or(invalid("Hysteria2 requires TLS"))?;
        let ip = match node.server.parse::<Ipv4Addr>() {
            Ok(ip) => ip,
            // 节点域名：命中节点策略 / 写了 proxy-server-nameserver 走节点解析，否则照旧系统解析（dns::resolve_node_server）。
            // 端口跳跃沿用这里解析出的地址，重连（会话断了重拨）会再走一遍
            Err(_) => crate::dns::resolve_node_server(cfg, &node.server, net)
                .await?
                .into_iter()
                .next()
                .ok_or(invalid("missing Hysteria2 IPv4 endpoint"))?,
        };
        let rate = Arc::<brutal::Rate>::default();
        let first = node.hy_options.choose(node.port)?;
        let logical = SocketAddrV4::new(ip, first);
        let io = io_worker::IoWorker::acquire()?;
        let mut ep = Endpoint::new_with_abstract_socket(
            Default::default(),
            None,
            node.hy_options.socket(net,cfg,parent,logical,first,rate.clone(),&*io).await?,
            io.clone(),
        )?;
        let mut config = tls.config().clone();
        config.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(config).map_err(io::Error::other)?,
        ));
        let mut transport = quinn::TransportConfig::default();
        // Allow the sender to keep a high-bandwidth, high-RTT stream in flight.
        // Credits are ceilings; Quinn allocates only for bytes actually received.
        transport.stream_receive_window((8u32 << 20).into());
        transport.receive_window((20u32 << 20).into());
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
        let hop = node.hy_options.hop(net.clone(), Arc::downgrade(cfg),parent,ep.clone(), logical, rate, io.clone());
        Ok(Session {
            io,
            hop,
            parent: if let crate::config::Target::Proxy(i) = parent { Some(i) } else { None },
            udp,
            _endpoint: ep,
            _http3: sender,
            quic,
        })
    }
    async fn connection(&self, cfg: &Arc<crate::config::Config>, node: &Proxy, net: &impl Network) -> io::Result<Arc<Session>> {
        let mut stored = self.session.lock().await;
        let target = cfg.packet_parent(node)?;
        let parent = if let crate::config::Target::Proxy(i)=target {Some(i)} else {None};
        let live = match stored.as_ref() {
            Some(CachedSession::Direct(s))=>Some(s.clone()),
            Some(CachedSession::Routed(s))=>s.upgrade(),
            None=>None,
        };
        if let Some(s)=live.filter(|s| s.parent==parent && s.quic.close_reason().is_none()) {return Ok(s)}
        let session=Arc::new(Self::dial(cfg,target,node,net,false).await?);
        *stored=Some(if parent.is_some(){CachedSession::Routed(Arc::downgrade(&session))}else{CachedSession::Direct(session.clone())});
        Ok(session)
    }
    pub async fn relay(
        &self,
        app: crate::observe::Metered,
        cfg: &Arc<crate::config::Config>,
        node: &Proxy,
        dst: SocketAddrV4,
        hostname: Option<&str>,
        net: &impl Network,
    ) -> io::Result<()> {
        let (session,wr, rr) = timeout(Duration::from_secs(10), async {
            let conn = self.connection(cfg,node, net).await?;
            let (mut wr, rr) = conn.quic.open_bi().await.map_err(io::Error::other)?;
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
            Ok::<_, io::Error>((conn,wr, rr))
        })
        .await??;
        // Dropping the caller must cancel the relay on its I/O worker as well.
        let mut jobs = tokio::task::JoinSet::new();
        jobs.spawn_on(relay_stream(app, wr, rr), &session.io.handle);
        jobs.join_next().await.expect("one relay task").map_err(io::Error::other)?
    }
}

async fn relay_stream(
    mut app: crate::observe::Metered,
    mut wr: quinn::SendStream,
    mut rr: quinn::RecvStream,
) -> io::Result<()> {
    let half_close = app.session();
    let (mut ra, mut wa) = app.split();
    let upload = async {
        // Transfer ownership to Quinn; the stream send window bounds queued bytes.
        let mut buffer = bytes::BytesMut::new();
        loop {
            if buffer.capacity() < 4096 {
                buffer.reserve(32 * 1024);
            }
            if ra.read_buf(&mut buffer).await? == 0 {
                break;
            }
            wr.write_chunk(buffer.split().freeze())
                .await
                .map_err(io::Error::other)?;
        }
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
        let mut chunks: [bytes::Bytes; 32] = Default::default();
        while let Some(n) = rr
            .read_chunks(&mut chunks)
            .await
            .map_err(io::Error::other)?
        {
            if n == 1 {
                wa.write_all(&chunks[0]).await?;
            } else {
                let mut slices = [io::IoSlice::new(&[]); 32];
                for (slice, chunk) in slices.iter_mut().zip(&chunks[..n]) {
                    *slice = io::IoSlice::new(chunk);
                }
                let mut remaining = &mut slices[..n];
                while !remaining.is_empty() {
                    let written = wa.write_vectored(remaining).await?;
                    if written == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    io::IoSlice::advance_slices(&mut remaining, written);
                }
            }
            chunks[..n].fill(bytes::Bytes::new());
        }
        wa.shutdown().await
    };
    crate::relay::join_half_closed(half_close, upload, download).await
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

/// Hysteria2 节点域名用哪个解析器。不做真握手：解析出的地址上收到 QUIC 首包就说明拨的是它
/// （会话断了重拨、UDP 会话另开连接都从 Pool::dial 走；端口跳跃沿用这次解析出的地址）
#[cfg(test)]
mod endpoint_dns_tests {
    use super::*;
    use crate::dns::node_fixture::{scenarios, HOST};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hysteria2_endpoint_resolves_through_the_node_resolver() {
        for case in scenarios(Some(Ipv4Addr::LOCALHOST), None).await {
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = server.local_addr().unwrap().port();
            let cfg = case.config(serde_json::json!([
                {"name":"hy2","type":"hysteria2","server":HOST,"port":port,"password":"p","sni":HOST,"skip-cert-verify":true}
            ]));
            let dial = Pool::dial(&cfg, crate::config::Target::Direct, &cfg.proxies[0], &case.net, false);
            let first = async {
                let mut buf = [0; 2048];
                server.recv_from(&mut buf).await.map(|(n, _)| n)
            };
            tokio::select! {
                got = timeout(Duration::from_secs(5), first) => {
                    assert!(got.expect("解析出的地址上没收到 QUIC 首包").unwrap() >= 1200, "{}", case.label);
                }
                done = dial => panic!("{}：没人应答的握手不该先结束（{:?}）", case.label, done.err()),
            }
            case.check(false);
        }
    }
}
