use super::Pool;
use crate::{
    config::{invalid, Proxy},
    relay::Network,
    udp::{Association, Datagram},
};
use bytes::Bytes;
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::HashMap,
    io,
    net::SocketAddrV4,
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, time::timeout};

/// 数据报开头的几个字段，后面是地址（长度加内容）和数据。xwan 的一样，只是最前面多一个字节
pub(crate) struct Head {
    pub id: [u8; 4],
    pub seq: u16,
    pub part: u8,
    pub parts: u8,
}
impl Head {
    pub fn write(&self, prefix: &[u8], address: &str) -> Vec<u8> {
        let mut wire = Vec::with_capacity(1500);
        wire.extend_from_slice(prefix);
        wire.extend_from_slice(&self.id);
        wire.extend_from_slice(&self.seq.to_be_bytes());
        wire.extend([self.part, self.parts]);
        if address.len() < 64 {
            wire.push(address.len() as u8);
        } else {
            wire.extend_from_slice(&(0x4000 | address.len() as u16).to_be_bytes());
        }
        wire.extend_from_slice(address.as_bytes());
        wire
    }
    /// 不带 `prefix`。返回地址和数据的位置
    pub fn read(wire: &[u8]) -> Option<(Self, &str, usize)> {
        let head = Self {
            id: *wire.first_chunk()?,
            seq: u16::from_be_bytes(wire.get(4..6)?.try_into().ok()?),
            part: *wire.get(6)?,
            parts: *wire.get(7)?,
        };
        let first = *wire.get(8)?;
        let width = 1usize << (first >> 6);
        let mut n = usize::from(first & 63);
        for b in wire.get(9..8 + width)? {
            n = n.checked_mul(256)?.checked_add(usize::from(*b))?;
        }
        if n > 260 {
            return None;
        }
        let offset = 8 + width + n;
        let text = std::str::from_utf8(wire.get(8 + width..offset)?).ok()?;
        Some((head, text, offset))
    }
}
struct PartialPacket {
    parts: Vec<Option<Bytes>>,
    bytes: usize,
    since: Instant,
}
#[derive(Default)]
struct Decoder {
    partial: HashMap<(u16, SocketAddrV4), PartialPacket>,
}
impl Decoder {
    fn packet(
        &mut self,
        session: [u8; 4],
        wire: Bytes,
        assoc: &Association,
    ) -> Option<(SocketAddrV4, Bytes)> {
        let (head, text, offset) = Head::read(&wire)?;
        let (seq, index, count) = (head.seq, usize::from(head.part), usize::from(head.parts));
        if head.id != session || index >= count {
            return None;
        }
        let source = text
            .parse::<SocketAddrV4>()
            .ok()
            .and_then(|ip| assoc.v4_reply(ip))
            .or_else(|| {
                if let Ok(addr) = text.parse::<std::net::SocketAddrV6>() {
                    return assoc.v6_reply(&addr.ip().octets(), addr.port());
                }
                let (host, port) = text.rsplit_once(':')?;
                assoc.domain_reply(host.as_bytes(),port.parse().ok()?)
            })?;
        let bytes = wire.slice(offset..);
        if count == 1 {
            return Some((source, bytes));
        }
        let key = (seq, source);
        let now = Instant::now();
        self.partial
            .retain(|_, p| now.duration_since(p.since) < Duration::from_secs(10));
        if self.partial.len() >= 32 && !self.partial.contains_key(&key) {
            return None;
        }
        let p = self.partial.entry(key).or_insert_with(|| PartialPacket {
            parts: vec![None; count],
            bytes: 0,
            since: now,
        });
        if p.parts.len() != count || p.bytes + bytes.len() > 65507 {
            self.partial.remove(&key);
            return None;
        }
        if p.parts[index].is_some() {
            return None;
        }
        p.bytes += bytes.len();
        p.parts[index] = Some(bytes);
        if p.parts.iter().any(Option::is_none) {
            return None;
        }
        let p = self.partial.remove(&key)?;
        let mut full = Vec::with_capacity(p.bytes);
        for piece in p.parts {
            full.extend_from_slice(&piece?);
        }
        Some((source, full.into()))
    }
}
pub(crate) async fn relay(
    cfg: &std::sync::Arc<crate::config::Config>,
    node: &Proxy,
    net: &impl Network,
    assoc: &Association,
    queue: mpsc::Receiver<Datagram>,
) -> io::Result<()> {
    let (link, udp) = timeout(
        Duration::from_secs(10),
        Pool::dial(cfg, cfg.packet_parent(node)?, node, net, true),
    )
    .await??;
    if !udp {
        return Err(invalid("Hysteria2 server has disabled UDP"));
    }
    let mut id = [0; 4];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| invalid("missing random bytes"))?;
    exchange(&link.quic, &[], id, Source::Connection, assoc, queue).await
}

/// 一个 UDP 会话的包从哪来
pub(crate) enum Source {
    /// 连接上只有这一个会话
    Connection,
    /// 别处从连接上收下来，按会话分好
    Queue(mpsc::Receiver<Bytes>),
}
impl Source {
    async fn next(&mut self, quic: &quinn::Connection) -> io::Result<Bytes> {
        match self {
            Self::Connection => quic.read_datagram().await.map_err(io::Error::other),
            Self::Queue(queue) => queue
                .recv()
                .await
                .ok_or(io::ErrorKind::ConnectionAborted.into()),
        }
    }
}

/// 在 App 和连接之间转发一个 UDP 会话的包，直到 App 那边结束或空闲太久。发出的每个数据报前面加上 `prefix`
pub(crate) async fn exchange(
    quic: &quinn::Connection,
    prefix: &[u8],
    id: [u8; 4],
    mut source: Source,
    assoc: &Association,
    mut queue: mpsc::Receiver<Datagram>,
) -> io::Result<()> {
    let mut seq = 0u16;
    let mut decoder = Decoder::default();
    let mut idle = crate::udp::Idle::new();
    loop {
        idle.touch();
        tokio::select! {
            packet = queue.recv() => {
                let Some(packet) = packet else { break };
                let address = match &assoc.remote_name {
                    Some(host) => crate::datagram::authority(packet.dst, Some(host)),
                    None => packet.dst.to_string(),
                };
                seq = seq.wrapping_add(1);
                let mut head = Head { id, seq, part: 0, parts: 1 };
                let width = if address.len() < 64 { 1 } else { 2 };
                let room = quic.max_datagram_size()
                    .and_then(|size| size.checked_sub(prefix.len() + 8 + width + address.len()))
                    .filter(|&size| size > 0)
                    .ok_or(invalid("the QUIC peer cannot carry datagrams"))?;
                let count = packet.payload.len().max(1).div_ceil(room);
                if count > 255 { continue; }
                head.parts = count as u8;
                for index in 0..count {
                    head.part = index as u8;
                    let mut wire = head.write(prefix, &address);
                    let end = ((index + 1) * room).min(packet.payload.len());
                    wire.extend_from_slice(&packet.payload[index * room..end]);
                    quic.send_datagram_wait(wire.into()).await.map_err(io::Error::other)?;
                }
                assoc.meter.count(packet.payload.len(), true);
            }
            received = source.next(quic) => {
                if let Some((source,payload)) = decoder.packet(id, received?, assoc) {
                    assoc.deliver(source, &payload).await?;
                }
            }
            _=idle.expired()=> break,
        }
    }
    Ok(())
}
