use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct Flow {
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
}
struct Entry {
    flow: Flow,
    active: bool,
    touched: Instant,
}
pub struct Nat {
    local: Ipv4Addr,
    peer: Ipv4Addr,
    listener: u16,
    forward: HashMap<Flow, u16>,
    back: HashMap<u16, Entry>,
    next: u16,
}
impl Nat {
    pub fn new(local: Ipv4Addr, listener: u16) -> Self {
        Self {
            local,
            peer: Ipv4Addr::from(u32::from(local) ^ 3),
            listener,
            forward: HashMap::new(),
            back: HashMap::new(),
            next: 10000,
        }
    }
    fn assign(&mut self, flow: Flow, syn: bool, now: Instant) -> Option<u16> {
        if let Some(&port) = self.forward.get(&flow) {
            self.back.get_mut(&port)?.touched = now;
            return Some(port);
        }
        if !syn {
            return None;
        }
        if self.back.len() >= 16384 && !self.evict_idle() {
            return None;
        }
        loop {
            let port = self.next;
            self.next = self.next.checked_add(1).unwrap_or(10000);
            if let std::collections::hash_map::Entry::Vacant(e) = self.back.entry(port) {
                e.insert(Entry {
                    flow,
                    active: false,
                    touched: now,
                });
                self.forward.insert(flow, port);
                return Some(port);
            }
        }
    }
    /// 表满时淘汰最久没动的非活跃条目（转发已结束、等 FIN 重传的，或 SYN 没被接受的），
    /// 以前直接拒绝新连接。全都在转发时才拒绝。
    fn evict_idle(&mut self) -> bool {
        let Some(port) = self
            .back
            .iter()
            .filter(|(_, e)| !e.active)
            .min_by_key(|(_, e)| e.touched)
            .map(|(port, _)| *port)
        else {
            return false;
        };
        if let Some(e) = self.back.remove(&port) {
            self.forward.remove(&e.flow);
        }
        true
    }
    pub fn accept(&mut self, remote: SocketAddrV4) -> Option<Flow> {
        if *remote.ip() != self.peer {
            return None;
        }
        let entry = self.back.get_mut(&remote.port())?;
        if entry.active {
            return None;
        }
        entry.active = true;
        Some(entry.flow)
    }
    pub fn release(&mut self, port: u16) {
        if let Some(e) = self.back.get_mut(&port) {
            e.active = false;
            e.touched = Instant::now();
        }
    }
    pub fn sweep(&mut self, now: Instant) {
        self.back.retain(|_, e| {
            let keep = e.active || now.duration_since(e.touched) < Duration::from_secs(60);
            if !keep {
                self.forward.remove(&e.flow);
            }
            keep
        });
    }

    /// Rewrite exactly one TUN IPv4 packet; leave payload and TCP options in place.
    pub fn rewrite(&mut self, p: &mut [u8], now: Instant) -> Option<usize> {
        if p.len() < 40 || p[0] >> 4 != 4 || p[9] != 6 || word(p, 6) & 0x3fff != 0 {
            return None;
        }
        let tcp = (p[0] as usize & 15) * 4;
        let len = word(p, 2) as usize;
        if tcp < 20 || len > p.len() || tcp + 20 > len {
            return None;
        }
        let th = (p[tcp + 12] >> 4) as usize * 4;
        if th < 20 || tcp + th > len {
            return None;
        }
        let src = SocketAddrV4::new(Ipv4Addr::new(p[12], p[13], p[14], p[15]), word(p, tcp));
        let dst = SocketAddrV4::new(Ipv4Addr::new(p[16], p[17], p[18], p[19]), word(p, tcp + 2));
        if *src.ip() != self.local {
            return None;
        }
        let (new_src, new_dst) = if src.port() == self.listener && *dst.ip() == self.peer {
            let entry = self.back.get_mut(&dst.port())?;
            entry.touched = now;
            (entry.flow.dst, entry.flow.src)
        } else {
            let ip = *dst.ip();
            if ip == self.peer
                || ip == self.local
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_broadcast()
            {
                return None;
            }
            let port = self.assign(Flow { src, dst }, p[tcp + 13] & 0x12 == 2, now)?;
            (
                SocketAddrV4::new(self.peer, port),
                SocketAddrV4::new(self.local, self.listener),
            )
        };
        let mut sum = (!word(p, tcp + 16)) as u32;
        for (offset, addr) in [(12, new_src), (16, new_dst)] {
            let ip = u32::from(*addr.ip());
            replace(p, offset, (ip >> 16) as u16, &mut sum);
            replace(p, offset + 2, ip as u16, &mut sum);
        }
        replace(p, tcp, new_src.port(), &mut sum);
        replace(p, tcp + 2, new_dst.port(), &mut sum);
        p[tcp + 16..tcp + 18].copy_from_slice(&checksum(sum).to_be_bytes());
        p[10..12].fill(0);
        let header_sum = (0..tcp).step_by(2).map(|i| u32::from(word(p, i))).sum();
        p[10..12].copy_from_slice(&checksum(header_sum).to_be_bytes());
        Some(len)
    }
}
pub(crate) fn word(p: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([p[off], p[off + 1]])
}
fn replace(p: &mut [u8], off: usize, new: u16, sum: &mut u32) {
    *sum += u32::from(!word(p, off)) + u32::from(new);
    p[off..off + 2].copy_from_slice(&new.to_be_bytes());
}
pub(crate) fn checksum(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod eviction_tests {
    use super::*;

    #[test]
    fn full_table_evicts_oldest_idle_entry_and_refuses_when_all_active() {
        let local = Ipv4Addr::new(10, 0, 0, 1);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let mut nat = Nat::new(local, 1);
        let flow = |i: u32| Flow {
            src: SocketAddrV4::new(local, 1024 + (i % 60000) as u16),
            dst: SocketAddrV4::new(Ipv4Addr::from(0x0101_0000 + i), 443),
        };
        let t0 = Instant::now();
        let mut ports = Vec::new();
        for i in 0..16384 {
            ports.push(nat.assign(flow(i), true, t0 + Duration::from_millis(i.into())).unwrap());
        }
        // 0 和 1 不活跃（0 最旧），其余都在转发
        for port in &ports[2..] {
            assert!(nat.accept(SocketAddrV4::new(peer, *port)).is_some());
        }
        assert!(nat.assign(flow(20000), true, t0 + Duration::from_secs(60)).is_some());
        assert!(!nat.forward.contains_key(&flow(0)));
        assert!(nat.forward.contains_key(&flow(1)));
        assert!(nat.accept(SocketAddrV4::new(peer, ports[1])).is_some());
        let newest = nat.forward[&flow(20000)];
        assert!(nat.accept(SocketAddrV4::new(peer, newest)).is_some());
        assert!(nat.assign(flow(20001), true, t0 + Duration::from_secs(61)).is_none());
    }
}
