use super::Pool;
use crate::xwan::fragments::{Budget, Fragments};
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
    fn size(prefix: &[u8], address: &str) -> usize {
        prefix.len() + 8 + if address.len() < 64 { 1 } else { 2 } + address.len()
    }
    pub fn write(&self, prefix: &[u8], address: &str, data: &[u8]) -> Bytes {
        // 长度刚好的 Vec 转为 Bytes 时不用再分配共享存储的元数据。
        let mut wire = Vec::with_capacity(Self::size(prefix, address) + data.len());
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
        wire.extend_from_slice(data);
        wire.into()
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
    xwan: Option<Fragments>,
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
                assoc.domain_reply(host.as_bytes(), port.parse().ok()?)
            })?;
        let bytes = wire.slice(offset..);
        if count == 1 {
            return Some((source, bytes));
        }
        if let Some(f) = &mut self.xwan {
            let full = f.push(Instant::now(), text.as_bytes(), seq, head.part, head.parts, &bytes)?;
            return (full.len() <= 65507).then(|| (source, full.into()));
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
    Queue(mpsc::Receiver<Bytes>, std::sync::Arc<Budget>),
}
impl Source {
    async fn next(&mut self, quic: &quinn::Connection) -> io::Result<Bytes> {
        match self {
            Self::Connection => quic.read_datagram().await.map_err(io::Error::other),
            Self::Queue(queue, _) => queue
                .recv()
                .await
                .ok_or(io::ErrorKind::ConnectionAborted.into()),
        }
    }
}

/// 会话的主机名固定，但全锥形会话的目标地址和端口会变。
#[derive(Default)]
struct Destination<'a> {
    host: Option<&'a str>,
    last: Option<SocketAddrV4>,
    text: String,
}
impl Destination<'_> {
    fn address(&mut self, dst: SocketAddrV4) -> &str {
        if self.last != Some(dst) {
            self.text = crate::datagram::authority(dst, self.host);
            self.last = Some(dst);
        }
        &self.text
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
    let mut destination = Destination {
        host: assoc.remote_name.as_deref(),
        ..Default::default()
    };
    let mut seq = 0u16;
    let mut decoder = Decoder::default();
    if let Source::Queue(_, budget) = &source {
        decoder.xwan = Some(Fragments::new(budget.clone()));
    }
    let mut idle = crate::udp::Idle::new();
    idle.touch();
    loop {
        let until = decoder.xwan.as_ref().and_then(Fragments::deadline);
        if until.is_some_and(|t| t <= Instant::now()) {
            if let Some(f) = &mut decoder.xwan { f.expire(Instant::now()); }
            continue;
        }
        tokio::select! {
            _ = async {
                if let Some(t) = until { tokio::time::sleep_until(t.into()).await; }
            }, if until.is_some() => continue,
            packet = queue.recv() => {
                let Some(packet) = packet else { break };
                let address = destination.address(packet.dst);
                seq = seq.wrapping_add(1);
                let mut head = Head { id, seq, part: 0, parts: 1 };
                let room = quic.max_datagram_size()
                    .and_then(|size| size.checked_sub(Head::size(prefix, address)))
                    .filter(|&size| size > 0)
                    .ok_or_else(|| invalid("the QUIC peer cannot carry datagrams"))?;
                let count = packet.payload.len().max(1).div_ceil(room);
                if count > 255 { idle.touch(); continue; }
                head.parts = count as u8;
                for index in 0..count {
                    head.part = index as u8;
                    let end = ((index + 1) * room).min(packet.payload.len());
                    let wire = head.write(prefix, address, &packet.payload[index * room..end]);
                    quic.send_datagram_wait(wire).await.map_err(io::Error::other)?;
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
        idle.touch();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_tracks_ip_port_and_named_peers() {
        let a = "127.0.0.1:53".parse().unwrap();
        let b = "127.0.0.2:54".parse().unwrap();
        let mut dst = Destination::default();
        assert_eq!(dst.address(a), "127.0.0.1:53");
        let stored = dst.text.as_ptr();
        assert_eq!(dst.address(a).as_ptr(), stored);
        assert_eq!(dst.address(b), "127.0.0.2:54");
        for (name, expected) in [("example.test", "example.test:54"), ("::1", "[::1]:54")] {
            let mut named = Destination {
                host: Some(name),
                ..Default::default()
            };
            named.address(a);
            assert_eq!(named.address(b), expected);
        }
    }

    #[test]
    fn udp_lengths_match_both_protocols_and_varint_widths() {
        let head = Head {
            id: [1, 2, 3, 4],
            seq: 17,
            part: 1,
            parts: 2,
        };
        for prefix in [&[][..], &[0xc0][..]] {
            for len in [63, 64, 260] {
                let address = "a".repeat(len);
                let data = [42; 512];
                let wire = head.write(prefix, &address, &data);
                assert_eq!(wire.len(), Head::size(prefix, &address) + data.len());
                assert_eq!(&wire[..prefix.len()], prefix);
                let (parsed, text, offset) = Head::read(&wire[prefix.len()..]).unwrap();
                assert_eq!(parsed.part, 1);
                assert_eq!(text, address);
                assert_eq!(&wire[prefix.len() + offset..], &data);
            }
        }
    }
}
