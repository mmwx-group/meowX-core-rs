//! 出站协议的统一接口。
//!
//! 在拨好的线路（TCP → TLS → ws/grpc/h2 → shadow-tls / obfs）上握手并转发的协议，各自实现 [`Outbound`]；
//! [`relay`] 是唯一按 [`Kind`] 分派的地方。接一个新的流式协议：实现 `Outbound`，在 `relay` 里加一行，
//! 再在 config.rs 里解析它的字段。
//!
//! 自带传输的协议（Hysteria2 和 xwan 的 QUIC、WireGuard / Tailscale、Mieru 的 UDP 底层、naive 的 Chromium 网络栈）不经这条线路，仍在
//! `relay::forward` 里各有一条分支；协议的共性判断收在 [`Kind`] 的几个方法上，不再到处写 `matches!`。
use crate::{
    config::{invalid, Kind, Proxy},
    datagram::Codec,
    observe::Metered,
    record_tls::Switch,
    transport::BoxStream,
};
use std::{future::Future, io, net::SocketAddrV4, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    time::timeout,
};

/// 拨号加协议握手的时限
const HANDSHAKE: Duration = Duration::from_secs(10);

impl Kind {
    /// WireGuard / Tailscale：节点内是一张 IP 网络，TCP 经用户态栈或系统 overlay 打开
    pub(crate) fn is_mesh(self) -> bool {
        matches!(self, Kind::Wireguard | Kind::Tailscale)
    }
    /// 仅用于 dialer-proxy 的下一跳节点地址。最终 TCP 目标域名可交给所有非 mesh 出站。
    pub(crate) fn resolves_chain_exit(self) -> bool {
        matches!(self, Kind::Http | Kind::Socks5 | Kind::Ssh)
    }
    /// 自带传输（QUIC 或 WireGuard），不在 TCP 线路上握手
    pub(crate) fn owns_transport(self) -> bool {
        matches!(self, Kind::Hysteria2 | Kind::Xwan) || self.is_mesh()
    }
}

/// 一条要经节点转发的连接
pub(crate) struct Session<'a> {
    pub node: &'a Proxy,
    pub dst: SocketAddrV4,
    /// 目标是域名时由节点解析
    pub host: Option<&'a str>,
    /// UDP over stream 时的数据报编码；None 为 TCP
    pub udp: Option<Codec>,
    /// 线路是经 dialer-proxy 的前一跳打开的
    pub chained: bool,
    /// Vision / Miu RAW 用来在 TLS 记录边界切换直通
    pub switch: Option<&'a Arc<Switch>>,
    /// Trojan 走纯 TCP + TLS（没有 ws / grpc 等承载）
    pub plain_tcp_trojan: bool,
    /// 并且是不带指纹、ECH、REALITY 的标准 TLS
    pub standard_trojan: bool,
}
impl Session<'_> {
    /// 链式拨号时，握手完成才算这条连接建立
    fn ready(&self, client: &Metered) {
        if self.chained {
            if let Some(session) = client.session() {
                session.ready();
            }
        }
    }
}

pub(crate) trait Outbound {
    /// 在 `wire` 给出的线路上握手，然后在 `client` 与节点之间转发，直到任一方结束。
    /// `wire` 还没开始拨号：要复用会话的协议（AnyTLS、Snell、SSH）可以不拨。
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>;
}

/// 唯一按协议类型分派的地方
pub(crate) async fn relay<W>(s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
where
    W: Future<Output = io::Result<BoxStream>>,
{
    match s.node.kind {
        Kind::Miu => Miu.relay(s, client, wire).await,
        Kind::Mieru => Mieru.relay(s, client, wire).await,
        Kind::Snell => Snell.relay(s, client, wire).await,
        Kind::Ssh => Ssh.relay(s, client, wire).await,
        Kind::Vmess => Vmess.relay(s, client, wire).await,
        Kind::Ss => Shadowsocks.relay(s, client, wire).await,
        Kind::Anytls => AnyTls.relay(s, client, wire).await,
        Kind::Http => Http.relay(s, client, wire).await,
        Kind::Socks5 => Socks5.relay(s, client, wire).await,
        Kind::Trojan => Trojan.relay(s, client, wire).await,
        Kind::Vless => Vless.relay(s, client, wire).await,
        Kind::Hysteria2 | Kind::Xwan | Kind::Naive | Kind::Wireguard | Kind::Tailscale => {
            Err(invalid("unexpected stream relay path"))
        }
    }
}

struct Miu;
impl Outbound for Miu {
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        // A dynamic dialer can select a different front hop (including DIRECT) for each flow.
        // A path probe must also exercise the wire actually chosen by the caller.
        let isolated;
        let pool = if s.chained || s.node.dialer.is_some() || client.probe.is_some() {
            isolated = crate::miu::Pool::isolated();
            &isolated
        } else {
            &s.node.miu_pool
        };
        Box::pin(pool.relay(
            client,
            Box::pin(wire),
            crate::datagram::stream_address(s.dst, s.host, s.udp)?,
            s.node.psk.as_deref().ok_or(invalid("missing Miu PSK"))?,
            s.switch.map(AsRef::as_ref),
            s.udp.is_some(),
        ))
        .await
    }
}

struct Mieru;
impl Outbound for Mieru {
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        crate::mieru::relay(
            client,
            timeout(HANDSHAKE, wire).await??,
            s.dst,
            s.udp.is_some(),
            s.host,
            s.node
                .username
                .as_deref()
                .ok_or(invalid("missing Mieru username"))?,
            s.node
                .password
                .as_deref()
                .ok_or(invalid("missing Mieru password"))?,
        )
        .await
    }
}

struct Snell;
impl Outbound for Snell {
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        crate::snell::relay(client, wire, s.dst, s.host, s.node, s.udp.is_some(), s.chained).await
    }
}

struct Ssh;
impl Outbound for Ssh {
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        if s.udp.is_some() {
            return Err(invalid("SSH does not carry UDP"));
        }
        crate::ssh::relay(
            client,
            s.node.ssh.as_ref().ok_or(invalid("missing SSH plan"))?,
            s.node
                .username
                .as_deref()
                .ok_or(invalid("missing SSH username"))?,
            s.node.password.as_deref(),
            s.dst,
            s.host,
            s.chained,
            wire,
        )
        .await
    }
}

struct Vmess;
impl Outbound for Vmess {
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        let wire = timeout(HANDSHAKE, wire).await??;
        let chacha = matches!(
            s.node.cipher.as_deref(),
            Some("chacha20-poly1305" | "chacha20-ietf-poly1305")
        );
        crate::vmess::relay(
            client,
            wire,
            s.dst,
            s.host,
            s.node.uuid.ok_or(invalid("missing VMess UUID"))?,
            chacha,
            s.udp,
        )
        .await
    }
}

struct Shadowsocks;
impl Outbound for Shadowsocks {
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        let method = s
            .node
            .ss
            .as_ref()
            .ok_or(invalid("unexpected stream relay path"))?;
        let wire = timeout(HANDSHAKE, wire).await??;
        method.relay(client, wire, s.dst, s.host).await
    }
}

struct AnyTls;
impl Outbound for AnyTls {
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        // A session carried by this flow's front hop ends when that hop is dropped.
        let isolated = crate::anytls::Pool::default();
        let pool = if s.chained { &isolated } else { &s.node.sessions };
        pool.relay(
            client,
            crate::datagram::stream_address(s.dst, s.host, s.udp)?,
            s.node.password.as_deref().ok_or(invalid("missing password"))?,
            wire,
        )
        .await
    }
}

struct Http;
impl Outbound for Http {
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        let remote = timeout(HANDSHAKE, async {
            let mut remote = BufReader::new(wire.await?);
            crate::relay::http(&mut remote, s.node, s.dst, s.host).await?;
            remote.flush().await?;
            Ok::<_, io::Error>(remote)
        })
        .await??;
        s.ready(&client);
        proxy_tcp_copy(client, remote).await
    }
}

struct Socks5;
impl Outbound for Socks5 {
    async fn relay<W>(&self, s: &Session<'_>, client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        let remote = timeout(HANDSHAKE, async {
            let mut remote = BufReader::new(wire.await?);
            crate::relay::socks(&mut remote, s.node, 1, s.dst, s.host).await?;
            remote.flush().await?;
            Ok::<_, io::Error>(remote)
        })
        .await??;
        s.ready(&client);
        proxy_tcp_copy(client, remote).await
    }
}

async fn proxy_tcp_copy(client: Metered, remote: BufReader<BoxStream>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let (client, remote) = {
        let (mut client, mut remote) = (client, remote);
        if let Some(result) = crate::splice::relay(&mut client, &mut remote).await {
            return result;
        }
        (client, remote)
    };
    crate::relay::growing_copy(client, remote).await
}

struct Trojan;
impl Outbound for Trojan {
    async fn relay<W>(&self, s: &Session<'_>, mut client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        use sha2::{Digest, Sha224};
        let mut remote = timeout(HANDSHAKE, async {
            let mut remote = BufReader::new(wire.await?);
            let digest = Sha224::digest(
                s.node
                    .password
                    .as_deref()
                    .ok_or(invalid("missing password"))?
                    .as_bytes(),
            );
            let mut header = format!("{digest:x}\r\n").into_bytes();
            header.push(if s.udp.is_some() { 3 } else { 1 });
            header.extend(crate::datagram::socks_address(s.dst, s.host)?);
            header.extend_from_slice(b"\r\n");
            remote.write_all(&header).await?;
            remote.flush().await?;
            Ok::<_, io::Error>(remote)
        })
        .await??;
        s.ready(&client);
        if s.udp.is_some() {
            return crate::relay::growing_copy(client, remote).await;
        }
        // 缓冲按 TLS 记录大小调过：下行一次读满若干条完整记录，上行攒成大块再加密
        let download = if s.standard_trojan {
            112 * 1024
        } else if s.plain_tcp_trojan {
            128 * 1024
        } else {
            40 * 1024
        };
        let upload = if s.standard_trojan { 128 * 1024 } else { 32 * 1024 };
        tokio::io::copy_bidirectional_with_sizes(&mut client, &mut remote, upload, download).await?;
        Ok(())
    }
}

struct Vless;

async fn vless_response(input: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<()> {
    let mut header = [0; 2];
    input.read_exact(&mut header).await?;
    if header[0] != 0 {
        return Err(invalid("invalid VLESS response version"));
    }
    let mut extra = [0; 255];
    input.read_exact(&mut extra[..header[1] as usize]).await?;
    Ok(())
}

impl Outbound for Vless {
    async fn relay<W>(&self, s: &Session<'_>, mut client: Metered, wire: W) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        let uuid = s.node.uuid.ok_or(invalid("missing UUID"))?;
        let remote = timeout(HANDSHAKE, async {
            let wire = wire.await?;
            let wire = if let Some(enc) = s.node.vless_encryption.as_ref() {
                enc.connect(wire, s.switch.cloned()).await?
            } else {
                wire
            };
            let mut remote = wire;
            let mut header = vec![0];
            header.extend_from_slice(uuid.as_bytes());
            if let Some(flow) = &s.node.flow {
                header.extend_from_slice(&[(flow.len() + 2) as u8, 10, flow.len() as u8]);
                header.extend_from_slice(flow.as_bytes());
            } else {
                header.push(0);
            }
            let command = s.udp.map_or(1, Codec::v_command);
            header.push(command);
            if command != 3 {
                header.extend(crate::datagram::vmess_address(s.dst, s.host)?);
            }
            remote.write_all(&header).await?;
            remote.flush().await?;
            Ok::<_, io::Error>(remote)
        })
        .await??;
        s.ready(&client);
        let session = client.session();
        let allow_direct = s.udp.is_none();
        // The peer may wait for application data before sending its response header.
        let (mut from_app, mut to_app) = client.split();
        let remote = match crate::carrier::split_ws(remote) {
            Ok((mut from_node, mut to_node)) => {
                let upload = async {
                    tokio::io::copy(&mut from_app, &mut to_node).await?;
                    to_node.shutdown().await
                };
                let download = async {
                    vless_response(&mut from_node).await?;
                    tokio::io::copy_buf(&mut from_node, &mut to_app).await?;
                    to_app.shutdown().await
                };
                return crate::relay::join_half_closed(session, upload, download).await;
            }
            Err(remote) => remote,
        };
        let (from_node, mut to_node) = tokio::io::split(remote);
        let upload = async {
            if let Some(switch) = s.switch {
                return crate::vision::upload(from_app, to_node, uuid.as_bytes(), switch, allow_direct)
                    .await;
            }
            tokio::io::copy(&mut from_app, &mut to_node).await?;
            to_node.shutdown().await
        };
        let download = async {
            let mut from_node = BufReader::with_capacity(64 * 1024, from_node);
            vless_response(&mut from_node).await?;
            if let Some(switch) = s.switch {
                return crate::vision::download(from_node, to_app, uuid.as_bytes(), switch, allow_direct)
                    .await;
            }
            tokio::io::copy_buf(&mut from_node, &mut to_app).await?;
            to_app.shutdown().await
        };
        crate::relay::join_half_closed(session, upload, download).await
    }
}

#[cfg(test)]
mod vless_tests {
    use super::*;

    #[tokio::test]
    async fn vision_datagrams_keep_the_flow_and_use_padded_mux() {
        let raw = br#"{"proxies":[{"name":"vision","type":"vless","server":"127.0.0.1","port":443,
            "uuid":"11111111-1111-1111-1111-111111111111","tls":true,"flow":"xtls-rprx-vision",
            "udp":true}],"rules":["MATCH,vision"]}"#;
        let config = crate::config::Config::parse(raw).unwrap();
        let node = &config.proxies[0];
        assert!(Codec::for_proxy(node, 443).is_none());
        let codec = Codec::for_proxy(node, 53).unwrap();
        assert!(codec == Codec::Xudp);

        let (mut app, client) = tokio::io::duplex(4096);
        let (wire, mut peer) = tokio::io::duplex(4096);
        let switch = Arc::<Switch>::default();
        let s = Session {
            node,
            dst: "127.0.0.1:53".parse().unwrap(),
            host: None,
            udp: Some(codec),
            chained: false,
            switch: Some(&switch),
            plain_tcp_trojan: false,
            standard_trojan: false,
        };
        let expected = *node.uuid.unwrap().as_bytes();
        let relay = Vless.relay(&s, Metered::hop(client), async { Ok(Box::new(wire) as BoxStream) });
        let exchange = async {
            let flow = b"xtls-rprx-vision";
            let mut header = vec![0; 21 + flow.len()];
            peer.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[1..17], &expected);
            assert_eq!(&header[17..20], &[(flow.len() + 2) as u8, 10, flow.len() as u8]);
            assert_eq!(&header[20..20 + flow.len()], flow);
            assert_eq!(header[20 + flow.len()], 3);

            let datagram = [0, 4, 0, 0, 2, 1, 0, 3, 42, 43, 44];
            app.write_all(&datagram).await.unwrap();
            let mut id = [0; 16];
            peer.read_exact(&mut id).await.unwrap();
            assert_eq!(id, expected);
            assert_eq!(peer.read_u8().await.unwrap(), 1);
            assert_eq!(peer.read_u16().await.unwrap() as usize, datagram.len());
            let pad = peer.read_u16().await.unwrap() as usize;
            let mut body = vec![0; datagram.len() + pad];
            peer.read_exact(&mut body).await.unwrap();
            assert_eq!(&body[..datagram.len()], &datagram);

            let mut reply = vec![0, 0];
            reply.extend_from_slice(&expected);
            reply.extend_from_slice(&[1, 0, datagram.len() as u8, 0, 3]);
            reply.extend_from_slice(&datagram);
            reply.extend_from_slice(&[0; 3]);
            reply.extend_from_slice(&datagram);
            peer.write_all(&reply).await.unwrap();
            peer.shutdown().await.unwrap();
            app.shutdown().await.unwrap();
            let mut received = Vec::new();
            app.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, datagram.repeat(2));
        };
        let (result, ()) = timeout(Duration::from_secs(2), async { tokio::join!(relay, exchange) })
            .await.unwrap();
        result.unwrap();
        assert!(!switch.read.load(std::sync::atomic::Ordering::Relaxed));
        assert!(!switch.write.load(std::sync::atomic::Ordering::Relaxed));
    }
}
