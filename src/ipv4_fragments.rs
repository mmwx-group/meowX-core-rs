//! IPv4 fragmentation at the TUN boundary. UDP codecs always see whole datagrams.
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    net::Ipv4Addr,
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant},
};

#[derive(Default)]
pub(crate) struct Reassembly {
    pending: HashMap<(Ipv4Addr, Ipv4Addr, u16, u8), Pieces>,
}
#[derive(Default)]
struct Pieces {
    header: Vec<u8>,
    parts: BTreeMap<usize, Vec<u8>>,
    end: Option<usize>,
    received: usize,
    started: Option<Instant>,
}
fn word(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
fn header(buf: &mut [u8], length: usize, flags: u16) {
    buf[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    buf[6..8].copy_from_slice(&flags.to_be_bytes());
    buf[10..12].fill(0);
    let size = usize::from(buf[0] & 15) * 4;
    let checksum = crate::udp::checksum(&buf[..size], 0);
    buf[10..12].copy_from_slice(&checksum.to_be_bytes());
}
impl Reassembly {
    pub fn sweep(&mut self, now: Instant) {
        self.pending.retain(|_, p| {
            p.started
                .is_some_and(|at| now.duration_since(at) < Duration::from_secs(15))
        });
    }
    pub fn accept<'a>(
        &mut self,
        packet: &'a [u8],
        local: Ipv4Addr,
        now: Instant,
    ) -> Option<Cow<'a, [u8]>> {
        self.reassemble(packet, local, now, 0xc000)
    }

    /// Go tsnet keeps DF set on the IPv4 fragments it sends inside WireGuard.
    /// The authenticated tunnel endpoint reassembles locally, without forwarding
    /// or further fragmenting the packet. The reserved flag is still invalid.
    pub fn accept_mesh<'a>(
        &mut self,
        packet: &'a [u8],
        peer: Ipv4Addr,
        now: Instant,
    ) -> Option<Cow<'a, [u8]>> {
        self.reassemble(packet, peer, now, 0x8000)
    }

    fn reassemble<'a>(
        &mut self,
        packet: &'a [u8],
        local: Ipv4Addr,
        now: Instant,
        forbidden_flags: u16,
    ) -> Option<Cow<'a, [u8]>> {
        if packet.len() < 20
            || packet[0] >> 4 != 4
            || !matches!(packet[9], 1 | 17)
            || word(packet, 6) & 0x3fff == 0
        {
            return Some(Cow::Borrowed(packet));
        }
        let size = usize::from(word(packet, 2));
        let ihl = usize::from(packet[0] & 15) * 4;
        let flags = word(packet, 6);
        let more = flags & 0x2000 != 0;
        let start = usize::from(flags & 0x1fff) * 8;
        if ihl < 20
            || size > packet.len()
            || size <= ihl
            || flags & forbidden_flags != 0
            || packet[12..16] != local.octets()
        {
            return None;
        }
        let payload = &packet[ihl..size];
        let end = start + payload.len();
        if end > 65515 || (more && payload.len() % 8 != 0) {
            return None;
        }
        let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        let key = (local, dst, word(packet, 4), packet[9]);
        if self.pending.get(&key).is_some_and(|p| {
            p.started
                .is_some_and(|at| now.duration_since(at) >= Duration::from_secs(15))
        }) {
            self.pending.remove(&key);
        }
        if self.pending.len() >= 64 && !self.pending.contains_key(&key) {
            return None;
        }
        let pieces = self.pending.entry(key).or_default();
        pieces.started.get_or_insert(now);
        // Discard the entire fragmented datagram on overlaps, conflicting final sizes,
        // or excessive fragmentation rather than mixing two IPv4 packets with the same ID.
        let overlap = pieces
            .parts
            .range(..end)
            .next_back()
            .is_some_and(|(offset, old)| offset + old.len() > start);
        let bad_end = pieces
            .end
            .is_some_and(|limit| if more { end >= limit } else { end != limit })
            || (!more
                && pieces
                    .parts
                    .last_key_value()
                    .is_some_and(|(offset, old)| offset + old.len() > end));
        if overlap || bad_end || pieces.parts.len() >= 1024 {
            self.pending.remove(&key);
            return None;
        }
        if start == 0 {
            pieces.header = packet[..ihl].to_vec();
        }
        if !more {
            pieces.end = Some(end);
        }
        pieces.received += payload.len();
        pieces.parts.insert(start, payload.to_vec());
        if pieces.header.is_empty() || pieces.end != Some(pieces.received) {
            return None;
        }
        let pieces = self.pending.remove(&key)?;
        let total = pieces.header.len() + pieces.received;
        if total > 65535 {
            return None;
        }
        let mut out = pieces.header;
        out.reserve(pieces.received);
        for part in pieces.parts.into_values() {
            out.extend_from_slice(&part);
        }
        header(&mut out, total, 0);
        Some(Cow::Owned(out))
    }
}
pub(crate) fn split(packet: Vec<u8>, mtu: usize) -> Vec<Vec<u8>> {
    if packet.len() <= mtu {
        return vec![packet];
    }
    // The response builder emits an IPv4 header without options.
    let block = (mtu.saturating_sub(20) / 8) * 8;
    if block == 0 {
        return Vec::new();
    }
    static ID: AtomicU16 = AtomicU16::new(1);
    let id = ID.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    let mut output = Vec::new();
    for (i, chunk) in packet[20..].chunks(block).enumerate() {
        let mut fragment = Vec::with_capacity(20 + chunk.len());
        fragment.extend_from_slice(&packet[..20]);
        fragment.extend_from_slice(chunk);
        fragment[4..6].copy_from_slice(&id);
        let start = i * block;
        let more = start + chunk.len() < packet.len() - 20;
        header(
            &mut fragment,
            20 + chunk.len(),
            (start / 8) as u16 | if more { 0x2000 } else { 0 },
        );
        output.push(fragment);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::Flow;
    #[test]
    fn mesh_reassembles_tsnet_fragments_with_df_set() {
        let client = Ipv4Addr::new(100, 64, 0, 2);
        let host = Ipv4Addr::new(100, 64, 0, 1);
        let flow = Flow {
            src: std::net::SocketAddrV4::new(host, 53),
            dst: std::net::SocketAddrV4::new(client, 43210),
        };
        let payload = vec![0x42; 2501];
        let packet = crate::udp::response(flow, &payload, 65535).unwrap();
        let now = Instant::now();
        let mut mesh = Reassembly::default();
        let mut tun = Reassembly::default();
        let mut received = None;
        for mut part in split(packet, 1280) {
            part[4..6].fill(0);
            let flags = word(&part, 6) | 0x4000;
            let len = part.len();
            header(&mut part, len, flags);
            assert!(tun.accept(&part, client, now).is_none());
            received = mesh.accept_mesh(&part, client, now).map(Cow::into_owned);
        }
        let datagram = received.unwrap();
        assert_eq!(crate::udp::parse(&datagram, client).unwrap().1, payload);
    }

    #[test]
    fn reordered_fragments_preserve_udp_and_overlap_expires() {
        let flow = Flow {
            src: "192.0.2.1:91".parse().unwrap(),
            dst: "198.51.100.2:92".parse().unwrap(),
        };
        let payload = vec![0xac; 4257];
        let now = Instant::now();
        let fragments = split(crate::udp::response(flow, &payload, 65535).unwrap(), 1280);
        let mut input = Reassembly::default();
        let push = |input: &mut Reassembly, n: usize, when| {
            input
                .accept(&fragments[n], *flow.dst.ip(), when)
                .map(Cow::into_owned)
        };
        assert_eq!(fragments.len(), 4);
        assert!(push(&mut input, 2, now).is_none());
        assert!(push(&mut input, 2, now).is_none());
        assert!(input.pending.is_empty());
        assert!(push(&mut input, 0, now).is_none());
        input.sweep(now + Duration::from_secs(20));
        assert!(input.pending.is_empty());
        for i in [3, 1, 2] {
            assert!(push(&mut input, i, now).is_none());
        }
        let reassembled = push(&mut input, 0, now).unwrap();
        let (f, body) = crate::udp::parse(&reassembled, *flow.dst.ip()).unwrap();
        assert_eq!(f.src, flow.dst);
        assert_eq!(f.dst, flow.src);
        assert_eq!(body, payload);
    }
}
