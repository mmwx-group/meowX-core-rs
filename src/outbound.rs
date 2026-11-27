//! 出站协议的统一接口。
//!
//! 在拨好的线路（TCP → TLS → ws/grpc/h2 → shadow-tls / obfs）上握手并转发的协议，各自实现 [`Outbound`]；
//! [`relay`] 是唯一按 [`Kind`] 分派的地方。接一个新的流式协议：实现 `Outbound`，在 `relay` 里加一行，
//! 再在 config.rs 里解析它的字段。
//!
//! 自带传输的协议（Hysteria2 的 QUIC、WireGuard / Tailscale、Mieru 的 UDP 底层）不经这条线路，仍在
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
    /// 服务端可以代为解析域名（HTTP CONNECT、SOCKS5 域名地址、SSH direct-tcpip），不必在本地解析
    pub(crate) fn resolves_names(self) -> bool {
        matches!(self, Kind::Http | Kind::Socks5 | Kind::Ssh)
    }
    /// 自带传输（QUIC 或 WireGuard），不在 TCP 线路上握手
    pub(crate) fn owns_transport(self) -> bool {
        matches!(self, Kind::Hysteria2) || self.is_mesh()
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
        Kind::Hysteria2 | Kind::Wireguard | Kind::Tailscale => {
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
        // RAW 段要在外层 TLS 和 TCP 之间来回切。浏览器指纹 + REALITY 的外层（meow_transport）只能切进直通、切不回来，
        // 这种节点不用 RAW（握手里声明 raw=0，服务端也就不发），全程走 DATA 帧
        let raw = !s
            .node
            .transport
            .as_ref()
            .and_then(|t| t.browser.as_ref())
            .is_some_and(|b| b.config.reality.is_some());
        crate::miu::relay(
            client,
            timeout(HANDSHAKE, wire).await??,
            crate::datagram::stream_address(s.dst, s.host, s.udp)?,
            s.node.psk.as_deref().ok_or(invalid("missing Miu PSK"))?,
            s.switch
                .map(|switch| &**switch)
                .ok_or(invalid("missing Miu record transport"))?,
            raw,
        )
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
        crate::relay::growing_copy(client, remote).await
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
        crate::relay::growing_copy(client, remote).await
    }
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
            let mut remote = BufReader::new(wire);
            let mut header = vec![0];
            header.extend_from_slice(uuid.as_bytes());
            if let Some(flow) = s.node.flow.as_ref().filter(|_| s.udp.is_none()) {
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
        // The peer may wait for application data before sending its response header.
        let (mut from_app, mut to_app) = client.split();
        let (from_node, mut to_node) = tokio::io::split(remote);
        let upload = async {
            if let Some(switch) = s.switch {
                return crate::vision::upload(from_app, to_node, uuid.as_bytes(), switch).await;
            }
            tokio::io::copy(&mut from_app, &mut to_node).await?;
            to_node.shutdown().await
        };
        let download = async {
            let mut from_node = BufReader::with_capacity(64 * 1024, from_node);
            let mut header = [0; 2];
            from_node.read_exact(&mut header).await?;
            if header[0] != 0 {
                return Err(invalid("invalid VLESS response version"));
            }
            let mut extra = [0; 255];
            from_node
                .read_exact(&mut extra[..header[1] as usize])
                .await?;
            if let Some(switch) = s.switch {
                return crate::vision::download(from_node, to_app, uuid.as_bytes(), switch).await;
            }
            tokio::io::copy_buf(&mut from_node, &mut to_app).await?;
            to_app.shutdown().await
        };
        crate::relay::join_half_closed(session, upload, download).await
    }
}
