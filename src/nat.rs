use std::{
    collections::HashMap,
    hash::Hash,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct Flow {
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
}
#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct Flow6 {
    pub src: SocketAddrV6,
    pub dst: SocketAddrV6,
}
struct Entry<F> {
    flow: F,
    active: bool,
    touched: Instant,
}
/// 连接到本机端口的映射，IPv4 与 IPv6 共用：分配、接受、释放、过期清理、表满淘汰
struct Table<F> {
    forward: HashMap<F, u16>,
    back: HashMap<u16, Entry<F>>,
    next: u16,
}
impl<F: Copy + Hash + Eq> Table<F> {
    fn new() -> Self {
        Self {
            forward: HashMap::new(),
            back: HashMap::new(),
            next: 10000,
        }
    }
    fn assign(&mut self, flow: F, syn: bool, now: Instant) -> Option<u16> {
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
    fn accept(&mut self, port: u16) -> Option<F> {
        let entry = self.back.get_mut(&port)?;
        if entry.active {
            return None;
        }
        entry.active = true;
        Some(entry.flow)
    }
    /// 回程包：查到原连接并记一次活动
    fn returning(&mut self, port: u16, now: Instant) -> Option<F> {
        let entry = self.back.get_mut(&port)?;
        entry.touched = now;
        Some(entry.flow)
    }
    fn release(&mut self, port: u16) {
        if let Some(e) = self.back.get_mut(&port) {
            e.active = false;
            e.touched = Instant::now();
        }
    }
    fn sweep(&mut self, now: Instant) {
        self.back.retain(|_, e| {
            let keep = e.active || now.duration_since(e.touched) < Duration::from_secs(60);
            if !keep {
                self.forward.remove(&e.flow);
            }
            keep
        });
    }
}
pub struct Nat {
    local: Ipv4Addr,
    peer: Ipv4Addr,
    listener: u16,
    table: Table<Flow>,
}
impl Nat {
    pub fn new(local: Ipv4Addr, listener: u16) -> Self {
        Self {
            local,
            peer: Ipv4Addr::from(u32::from(local) ^ 3),
            listener,
            table: Table::new(),
        }
    }
    pub fn accept(&mut self, remote: SocketAddrV4) -> Option<Flow> {
        if *remote.ip() != self.peer {
            return None;
        }
        self.table.accept(remote.port())
    }
    pub fn release(&mut self, port: u16) {
        self.table.release(port)
    }
    pub fn sweep(&mut self, now: Instant) {
        self.table.sweep(now)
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
            let flow = self.table.returning(dst.port(), now)?;
            (flow.dst, flow.src)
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
            let port = self.table.assign(Flow { src, dst }, p[tcp + 13] & 0x12 == 2, now)?;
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

/// IPv6 的 TCP 走同一个办法：把包改写成发给本机监听端口，由系统 TCP 栈收发（以前只有 IPv4 这样，
/// IPv6 走用户态栈）。TUN 的 IPv6 地址是 /126，对端取同一网段里的另一个地址。
pub struct Nat6 {
    local: Ipv6Addr,
    peer: Ipv6Addr,
    listener: u16,
    table: Table<Flow6>,
}
impl Nat6 {
    pub fn new(local: Ipv6Addr, listener: u16) -> Self {
        Self {
            local,
            peer: Ipv6Addr::from(u128::from(local) ^ 3),
            listener,
            table: Table::new(),
        }
    }
    pub fn accept(&mut self, remote: SocketAddrV6) -> Option<Flow6> {
        if *remote.ip() != self.peer {
            return None;
        }
        self.table.accept(remote.port())
    }
    pub fn release(&mut self, port: u16) {
        self.table.release(port)
    }
    pub fn sweep(&mut self, now: Instant) {
        self.table.sweep(now)
    }

    /// 改写一个 TUN 里读到的 IPv6 TCP 包。只处理 TCP 紧跟在固定首部之后的包；带扩展首部、分片的
    /// 返回 None，由调用方交给用户态栈。
    pub fn rewrite(&mut self, p: &mut [u8], now: Instant) -> Option<usize> {
        const TCP: usize = 40;
        if p.len() < TCP + 20 || p[0] >> 4 != 6 || p[6] != 6 {
            return None;
        }
        let len = TCP + word(p, 4) as usize;
        if len > p.len() || len < TCP + 20 {
            return None;
        }
        let th = (p[TCP + 12] >> 4) as usize * 4;
        if th < 20 || TCP + th > len {
            return None;
        }
        let address = |p: &[u8], off: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&p[off..off + 16]).unwrap());
        let src = SocketAddrV6::new(address(p, 8), word(p, TCP), 0, 0);
        let dst = SocketAddrV6::new(address(p, 24), word(p, TCP + 2), 0, 0);
        if *src.ip() != self.local {
            return None;
        }
        let (new_src, new_dst) = if src.port() == self.listener && *dst.ip() == self.peer {
            let flow = self.table.returning(dst.port(), now)?;
            (flow.dst, flow.src)
        } else {
            let ip = *dst.ip();
            if ip == self.peer || ip == self.local || ip.is_multicast() || ip.is_unspecified() {
                return None;
            }
            let port = self.table.assign(Flow6 { src, dst }, p[TCP + 13] & 0x12 == 2, now)?;
            (
                SocketAddrV6::new(self.peer, port, 0, 0),
                SocketAddrV6::new(self.local, self.listener, 0, 0),
            )
        };
        // IPv6 首部没有校验和；TCP 校验和含伪首部里的两个地址，按改动的每个 16 位字增量更新
        let mut sum = (!word(p, TCP + 16)) as u32;
        for (offset, addr) in [(8, new_src), (24, new_dst)] {
            for (i, segment) in addr.ip().segments().into_iter().enumerate() {
                replace(p, offset + 2 * i, segment, &mut sum);
            }
        }
        replace(p, TCP, new_src.port(), &mut sum);
        replace(p, TCP + 2, new_dst.port(), &mut sum);
        p[TCP + 16..TCP + 18].copy_from_slice(&checksum(sum).to_be_bytes());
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
            ports.push(nat.table.assign(flow(i), true, t0 + Duration::from_millis(i.into())).unwrap());
        }
        // 0 和 1 不活跃（0 最旧），其余都在转发
        for port in &ports[2..] {
            assert!(nat.accept(SocketAddrV4::new(peer, *port)).is_some());
        }
        assert!(nat.table.assign(flow(20000), true, t0 + Duration::from_secs(60)).is_some());
        assert!(!nat.table.forward.contains_key(&flow(0)));
        assert!(nat.table.forward.contains_key(&flow(1)));
        assert!(nat.accept(SocketAddrV4::new(peer, ports[1])).is_some());
        let newest = nat.table.forward[&flow(20000)];
        assert!(nat.accept(SocketAddrV4::new(peer, newest)).is_some());
        assert!(nat.table.assign(flow(20001), true, t0 + Duration::from_secs(61)).is_none());
    }
}

#[cfg(test)]
mod nat6_tests {
    use super::*;

    fn tcp6(src: SocketAddrV6, dst: SocketAddrV6, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40 + 20];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.ip().octets());
        p[24..40].copy_from_slice(&dst.ip().octets());
        p[40..42].copy_from_slice(&src.port().to_be_bytes());
        p[42..44].copy_from_slice(&dst.port().to_be_bytes());
        p[52] = 5 << 4;
        p[53] = flags;
        p.extend_from_slice(payload);
        let sum = full_sum(&p);
        p[56..58].copy_from_slice(&sum.to_be_bytes());
        p
    }
    /// 从头算 TCP 校验和（校验和字段按 0 计）
    fn full_sum(p: &[u8]) -> u16 {
        let len = p.len() - 40;
        let mut sum = len as u32 + 6;
        let mut add = |bytes: &[u8]| {
            for pair in bytes.chunks(2) {
                sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
            }
        };
        add(&p[8..40]);
        add(&p[40..56]);
        add(&p[58..]);
        checksum(sum)
    }
    fn valid(p: &[u8]) -> bool {
        word(p, 56) == full_sum(p)
    }

    #[test]
    fn rewrites_both_directions_with_valid_checksums() {
        let local: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let peer: Ipv6Addr = "fdfe:dcba:9876::2".parse().unwrap();
        let src = SocketAddrV6::new(local, 50123, 0, 0);
        let dst: SocketAddrV6 = "[2001:db8::17]:443".parse().unwrap();
        let mut nat = Nat6::new(local, 40000);
        let now = Instant::now();

        // 没见过 SYN 的连接不建映射
        let mut stray = tcp6(src, dst, 0x10, b"x");
        assert!(nat.rewrite(&mut stray, now).is_none());

        let mut syn = tcp6(src, dst, 0x02, b"");
        assert!(valid(&syn));
        assert_eq!(nat.rewrite(&mut syn, now), Some(60));
        assert!(valid(&syn));
        assert_eq!(syn[8..24], peer.octets());
        assert_eq!(syn[24..40], local.octets());
        assert_eq!(word(&syn, 42), 40000);
        let port = word(&syn, 40);

        let remote = SocketAddrV6::new(peer, port, 0, 0);
        assert_eq!(nat.accept(remote), Some(Flow6 { src, dst }));
        assert!(nat.accept(remote).is_none());

        // 本机监听端口回给对端的包，改回「远端 → App」
        let mut reply = tcp6(SocketAddrV6::new(local, 40000, 0, 0), remote, 0x12, b"odd");
        assert_eq!(nat.rewrite(&mut reply, now), Some(63));
        assert!(valid(&reply));
        assert_eq!(reply[8..24], dst.ip().octets());
        assert_eq!(reply[24..40], local.octets());
        assert_eq!((word(&reply, 40), word(&reply, 42)), (443, 50123));

        // 后续数据包沿用同一映射
        let mut data = tcp6(src, dst, 0x18, b"hello");
        assert_eq!(nat.rewrite(&mut data, now), Some(65));
        assert!(valid(&data));
        assert_eq!(word(&data, 40), port);

        // 非 TCP、带扩展首部、发往本网段的包不处理
        let mut udp = tcp6(src, dst, 0x02, b"");
        udp[6] = 17;
        assert!(nat.rewrite(&mut udp, now).is_none());
        let mut extension = tcp6(src, dst, 0x02, b"");
        extension[6] = 0;
        assert!(nat.rewrite(&mut extension, now).is_none());
        let mut to_peer = tcp6(src, SocketAddrV6::new(peer, 9, 0, 0), 0x02, b"");
        assert!(nat.rewrite(&mut to_peer, now).is_none());

        nat.release(port);
        nat.sweep(now + Duration::from_secs(360));
        assert!(nat.accept(remote).is_none());
    }
}
