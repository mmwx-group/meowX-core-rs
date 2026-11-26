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
        if wire.get(..4)? != session {
            return None;
        }
        let seq = u16::from_be_bytes(wire.get(4..6)?.try_into().ok()?);
        let index = *wire.get(6)? as usize;
        let count = *wire.get(7)? as usize;
        if count == 0 || index >= count {
            return None;
        }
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
    mut queue: mpsc::Receiver<Datagram>,
) -> io::Result<()> {
    let session = timeout(Duration::from_secs(10), Pool::dial(cfg,cfg.packet_parent(node)?,node,net,true)).await??;
    if !session.udp {
        return Err(invalid("Hysteria2 server has disabled UDP"));
    }
    let quic = &session.quic;
    let mut id = [0; 4];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| invalid("missing random bytes"))?;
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
                let width = if address.len() < 64 { 1 } else { 2 };
                let room = quic.max_datagram_size()
                    .and_then(|size| size.checked_sub(8 + width + address.len()))
                    .filter(|&size| size > 0)
                    .ok_or(invalid("Hysteria2 peer cannot carry datagrams"))?;
                let count = packet.payload.len().max(1).div_ceil(room);
                if count > 255 { continue; }
                seq = seq.wrapping_add(1);
                for index in 0..count {
                    let mut wire = Vec::with_capacity(8 + width + address.len() + room);
                    wire.extend_from_slice(&id);
                    wire.extend_from_slice(&seq.to_be_bytes());
                    wire.extend([index as u8, count as u8]);
                    if width == 1 {
                        wire.push(address.len() as u8);
                    } else {
                        wire.extend_from_slice(&(0x4000 | address.len() as u16).to_be_bytes());
                    }
                    wire.extend_from_slice(address.as_bytes());
                    let end = ((index + 1) * room).min(packet.payload.len());
                    wire.extend_from_slice(&packet.payload[index * room..end]);
                    quic.send_datagram_wait(wire.into()).await.map_err(io::Error::other)?;
                }
                assoc.meter.count(packet.payload.len(), true);
            }
            received = quic.read_datagram() => {
                let wire = received.map_err(io::Error::other)?;
                if let Some((source,payload)) = decoder.packet(id, wire, assoc) {
                    assoc.deliver(source, &payload).await?;
                }
            }
            _=idle.expired()=> break,
        }
    }
    Ok(())
}
