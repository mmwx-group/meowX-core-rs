//! Authenticated Tailscale endpoint discovery on a connected peer UDP socket.
use crate::{bad, Identity, PublicKey};
use crypto_box::{aead::Aead, PublicKey as BoxKey, SalsaBox, SecretKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    io,
    net::{IpAddr, SocketAddr},
};

const MAGIC: &[u8] = b"TS\xf0\x9f\x92\xac";
/// 发往 / 来自设备中继（官方 tailscaled 的 peer relay）的 UDP 包前面的 Geneve 头（RFC 8926 的定长部分，不带选项）。
/// 协议号沿用官方的两个：disco 与 WireGuard。`control` 只用在客户端与中继之间的绑定握手（Bind / Answer / Challenge），
/// 中继不转发它；两个客户端经中继互发的 disco（ping / pong）与 WireGuard 不带 `control`，中继原样转给另一端。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geneve {
    pub control: bool,
    pub protocol: u16,
    pub vni: u32,
}
pub const GENEVE_LEN: usize = 8;
pub const GENEVE_DISCO: u16 = 0x7a11;
pub const GENEVE_WIREGUARD: u16 = 0x7a12;
impl Geneve {
    pub fn encode(&self) -> [u8; GENEVE_LEN] {
        let mut b = [0; GENEVE_LEN];
        b[1] = if self.control { 0x80 } else { 0 };
        b[2..4].copy_from_slice(&self.protocol.to_be_bytes());
        b[4..8].copy_from_slice(&((self.vni & 0xff_ffff) << 8).to_be_bytes());
        b
    }
    /// 版本不是 0、带选项（Opt Len 非 0）的一律不认：官方只发定长头
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < GENEVE_LEN || b[0] != 0 {
            return None;
        }
        Some(Self {
            control: b[1] & 0x80 != 0,
            protocol: u16::from_be_bytes([b[2], b[3]]),
            vni: u32::from_be_bytes([b[4], b[5], b[6], b[7]]) >> 8,
        })
    }
}

/// 绑定握手三条消息（Bind / Challenge / Answer）共用的 72 字节：VNI、握手代次（客户端每次握手换一个非 0 值）、
/// 经这个中继通信的另一端的 disco 公钥、中继给的挑战值（Bind 里只是填充，三条消息一样长）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindCommon {
    pub vni: u32,
    pub generation: u32,
    pub remote: [u8; 32],
    pub challenge: [u8; 32],
}
/// 中继为一对客户端分配的端点（分配应答与 CallMeMaybeVia 里带的同一份）。生存期是 Go 的 time.Duration（纳秒）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayEndpoint {
    pub server: [u8; 32],
    pub clients: [[u8; 32]; 2],
    pub lamport: u64,
    pub vni: u32,
    pub bind_lifetime: std::time::Duration,
    pub steady_lifetime: std::time::Duration,
    pub addrs: Vec<SocketAddr>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Ping { tx: [u8; 12], node: Option<[u8; 32]> },
    Pong { tx: [u8; 12], src: SocketAddr },
    CallMeMaybe(Vec<SocketAddr>),
    Bind(BindCommon),
    Challenge(BindCommon),
    Answer(BindCommon),
    CallMeMaybeVia(RelayEndpoint),
    AllocateRequest { clients: [[u8; 32]; 2], generation: u32 },
    AllocateResponse { generation: u32, endpoint: RelayEndpoint },
}
const ENDPOINT_FIXED: usize = 32 * 3 + 8 + 4 + 8 + 8;
fn put_addr(out: &mut Vec<u8>, a: &SocketAddr) {
    let ip = match a.ip() {
        IpAddr::V4(v) => v.to_ipv6_mapped(),
        IpAddr::V6(v) => v,
    };
    out.extend(ip.octets());
    out.extend(a.port().to_be_bytes());
}
fn get_addr(b: &[u8]) -> SocketAddr {
    let raw = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).unwrap());
    let ip = raw.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(raw));
    SocketAddr::new(ip, u16::from_be_bytes([b[16], b[17]]))
}
fn key32(b: &[u8]) -> [u8; 32] {
    <[u8; 32]>::try_from(&b[..32]).unwrap()
}
impl BindCommon {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.vni.to_be_bytes());
        out.extend(self.generation.to_be_bytes());
        out.extend(self.remote);
        out.extend(self.challenge);
    }
    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 72 {
            return None;
        }
        Some(Self {
            vni: u32::from_be_bytes(b[0..4].try_into().unwrap()),
            generation: u32::from_be_bytes(b[4..8].try_into().unwrap()),
            remote: key32(&b[8..]),
            challenge: key32(&b[40..]),
        })
    }
}
impl RelayEndpoint {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.server);
        out.extend(self.clients[0]);
        out.extend(self.clients[1]);
        out.extend(self.lamport.to_be_bytes());
        out.extend(self.vni.to_be_bytes());
        for d in [self.bind_lifetime, self.steady_lifetime] {
            out.extend(u64::try_from(d.as_nanos()).unwrap_or(u64::MAX).to_be_bytes());
        }
        for a in &self.addrs {
            put_addr(out, a);
        }
    }
    /// 至少要有一个地址，地址段要整除 18 字节
    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < ENDPOINT_FIXED + 18 || (b.len() - ENDPOINT_FIXED) % 18 != 0 {
            return None;
        }
        let u64_at = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().unwrap());
        Some(Self {
            server: key32(b),
            clients: [key32(&b[32..]), key32(&b[64..])],
            lamport: u64_at(96),
            vni: u32::from_be_bytes(b[104..108].try_into().unwrap()),
            bind_lifetime: std::time::Duration::from_nanos(u64_at(108)),
            steady_lifetime: std::time::Duration::from_nanos(u64_at(116)),
            addrs: b[ENDPOINT_FIXED..].chunks(18).map(get_addr).collect(),
        })
    }
}
impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        match self {
            Self::Ping { tx, node } => {
                out.extend([1, 0]);
                out.extend(tx);
                if let Some(k) = node {
                    out.extend(k);
                }
            }
            Self::Pong { tx, src } => {
                out.extend([2, 0]);
                out.extend(tx);
                put_addr(&mut out, src);
            }
            Self::CallMeMaybe(addrs) => {
                out.extend([3, 0]);
                for a in addrs {
                    put_addr(&mut out, a);
                }
            }
            Self::Bind(c) | Self::Challenge(c) | Self::Answer(c) => {
                out.push(match self {
                    Self::Bind(_) => 4,
                    Self::Challenge(_) => 5,
                    _ => 6,
                });
                out.push(0);
                c.encode(&mut out);
            }
            Self::CallMeMaybeVia(e) => {
                out.extend([7, 0]);
                e.encode(&mut out);
            }
            Self::AllocateRequest { clients, generation } => {
                out.extend([8, 0]);
                out.extend(clients[0]);
                out.extend(clients[1]);
                out.extend(generation.to_be_bytes());
            }
            Self::AllocateResponse { generation, endpoint } => {
                out.extend([9, 0]);
                out.extend(generation.to_be_bytes());
                endpoint.encode(&mut out);
            }
        }
        out
    }
    /// 解开 nacl box 之后的明文。认不出的类型、版本不是 0、长度不够的都返回 None（末尾多出的字节照官方忽略）
    pub fn parse(p: &[u8]) -> Option<Self> {
        let (&kind, rest) = p.split_first()?;
        let (&version, b) = rest.split_first()?;
        if version != 0 {
            return None;
        }
        Some(match kind {
            1 if b.len() >= 12 => Self::Ping {
                tx: b[..12].try_into().unwrap(),
                node: (b.len() >= 44).then(|| key32(&b[12..])).filter(|k| *k != [0; 32]),
            },
            2 if b.len() >= 30 => Self::Pong { tx: b[..12].try_into().unwrap(), src: get_addr(&b[12..]) },
            3 if b.len() % 18 == 0 => Self::CallMeMaybe(b.chunks(18).map(get_addr).collect()),
            4 => Self::Bind(BindCommon::decode(b)?),
            5 => Self::Challenge(BindCommon::decode(b)?),
            6 => Self::Answer(BindCommon::decode(b)?),
            7 => Self::CallMeMaybeVia(RelayEndpoint::decode(b)?),
            8 if b.len() >= 68 => Self::AllocateRequest {
                clients: [key32(b), key32(&b[32..])],
                generation: u32::from_be_bytes(b[64..68].try_into().unwrap()),
            },
            9 if b.len() >= 4 => Self::AllocateResponse {
                generation: u32::from_be_bytes(b[..4].try_into().unwrap()),
                endpoint: RelayEndpoint::decode(&b[4..])?,
            },
            _ => return None,
        })
    }
}
pub struct Disco {
    cipher: SalsaBox,
    local: PublicKey,
    node: PublicKey,
    peer: PublicKey,
    transaction: Option<[u8; 12]>,
}
pub enum Received {
    Reply(Vec<u8>),
    Confirmed(SocketAddr),
    Ignore,
}
impl Disco {
    pub fn new(keys: &Identity, peer: PublicKey) -> io::Result<Self> {
        if !keys.disco.diffie_hellman(&peer).was_contributory() {
            return Err(bad("invalid disco peer key"));
        }
        Ok(Self {
            cipher: SalsaBox::new(
                &BoxKey::from(peer.to_bytes()),
                &SecretKey::from(keys.disco.to_bytes()),
            ),
            local: PublicKey::from(&keys.disco),
            node: PublicKey::from(&keys.node),
            peer,
            transaction: None,
        })
    }
    fn seal(&self, msg: &[u8]) -> io::Result<Vec<u8>> {
        let mut nonce = [0; 24];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| bad("disco nonce unavailable"))?;
        let mut packet = MAGIC.to_vec();
        packet.extend(self.local.as_bytes());
        packet.extend(nonce);
        packet.extend(
            self.cipher
                .encrypt((&nonce).into(), msg)
                .map_err(|_| bad("invalid disco packet"))?,
        );
        Ok(packet)
    }
    pub fn ping(&mut self) -> io::Result<Vec<u8>> {
        let mut id = [0; 12];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| bad("disco challenge unavailable"))?;
        let mut msg = vec![1, 0];
        msg.extend(id);
        msg.extend(self.node.as_bytes());
        self.transaction = Some(id);
        self.seal(&msg)
    }
    /// Tell this same peer which source address it just observed in its authenticated Pong.
    pub fn call_me_maybe(&self, observed: SocketAddr) -> io::Result<Vec<u8>> {
        let mut msg = vec![3, 0];
        let ip = match observed.ip() {
            IpAddr::V4(v) => v.to_ipv6_mapped(),
            IpAddr::V6(v) => v,
        };
        msg.extend(ip.octets());
        msg.extend(observed.port().to_be_bytes());
        self.seal(&msg)
    }
    pub fn is_message(packet: &[u8]) -> bool {
        packet.starts_with(MAGIC)
    }
    /// 包里写的发送方 disco 公钥（还没验证，要靠 [Self::open] 解得开才算）
    pub fn sender(packet: &[u8]) -> Option<[u8; 32]> {
        (packet.len() >= 62 && packet.starts_with(MAGIC)).then(|| key32(&packet[6..]))
    }
    pub fn peer(&self) -> PublicKey {
        self.peer
    }
    /// 封一条发给 [Self::peer] 的 disco 消息
    pub fn seal_message(&self, m: &Message) -> io::Result<Vec<u8>> {
        self.seal(&m.encode())
    }
    /// 解开 [Self::peer] 发来的一条 disco 消息（发送方不是它、解不开、认不出都返回 None）
    pub fn open(&self, p: &[u8]) -> Option<Message> {
        if p.len() < 62 + 16 + 2 || !p.starts_with(MAGIC) || p[6..38] != *self.peer.as_bytes() {
            return None;
        }
        Message::parse(&self.cipher.decrypt((&p[38..62]).into(), &p[62..]).ok()?)
    }
    pub fn receive(&mut self, p: &[u8], src: SocketAddr) -> Received {
        if p.len() < 78 || !p.starts_with(MAGIC) || p[6..38] != *self.peer.as_bytes() {
            return Received::Ignore;
        }
        let Ok(msg) = self.cipher.decrypt((&p[38..62]).into(), &p[62..]) else {
            return Received::Ignore;
        };
        if msg.len() < 14 || msg[1] != 0 {
            return Received::Ignore;
        }
        match msg[0] {
            1 => {
                let mut pong = vec![2, 0];
                pong.extend_from_slice(&msg[2..14]);
                let ip = match src.ip() {
                    IpAddr::V4(v) => v.to_ipv6_mapped(),
                    IpAddr::V6(v) => v,
                };
                pong.extend(ip.octets());
                pong.extend(src.port().to_be_bytes());
                self.seal(&pong)
                    .map(Received::Reply)
                    .unwrap_or(Received::Ignore)
            }
            2 if msg.len() == 32 && self.transaction.is_some_and(|id| id[..] == msg[2..14]) => {
                self.transaction = None;
                let raw = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&msg[14..30]).unwrap());
                let ip = raw
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(raw));
                let port = u16::from_be_bytes([msg[30], msg[31]]);
                if port == 0 || ip.is_unspecified() || ip.is_multicast() {
                    return Received::Ignore;
                }
                Received::Confirmed(SocketAddr::new(ip, port))
            }
            _ => Received::Ignore,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn geneve_header_matches_the_rfc8926_fixed_layout() {
        let h = Geneve { control: true, protocol: GENEVE_DISCO, vni: 0x12_3456 };
        assert_eq!(h.encode(), [0x00, 0x80, 0x7a, 0x11, 0x12, 0x34, 0x56, 0x00]);
        assert_eq!(Geneve::decode(&h.encode()), Some(h));
        let data = Geneve { control: false, protocol: GENEVE_WIREGUARD, vni: 1 };
        assert_eq!(data.encode(), [0, 0, 0x7a, 0x12, 0, 0, 1, 0]);
        // 版本 1、带选项、太短的都不认
        assert_eq!(Geneve::decode(&[0x40, 0, 0x7a, 0x12, 0, 0, 1, 0]), None);
        assert_eq!(Geneve::decode(&[0x01, 0, 0x7a, 0x12, 0, 0, 1, 0]), None);
        assert_eq!(Geneve::decode(&[0; 7]), None);
    }
    #[test]
    fn relay_messages_use_the_tailscale_wire_layout() {
        let common = BindCommon { vni: 7, generation: 9, remote: [0xbb; 32], challenge: [0xcc; 32] };
        let bind = Message::Bind(common).encode();
        assert_eq!(bind.len(), 2 + 72);
        assert_eq!(&bind[..10], &[4, 0, 0, 0, 0, 7, 0, 0, 0, 9]);
        assert_eq!(&bind[10..42], &[0xbb; 32]);
        assert_eq!(&bind[42..], &[0xcc; 32]);
        assert_eq!(Message::Answer(common).encode()[0], 6);
        let endpoint = RelayEndpoint {
            server: [1; 32],
            clients: [[2; 32], [3; 32]],
            lamport: 0x0102_0304_0506_0708,
            vni: 0x00ab_cdef,
            bind_lifetime: std::time::Duration::from_secs(30),
            steady_lifetime: std::time::Duration::from_secs(300),
            addrs: vec!["203.0.113.7:40000".parse().unwrap(), "[2001:db8::7]:40000".parse().unwrap()],
        };
        let response = Message::AllocateResponse { generation: 5, endpoint: endpoint.clone() }.encode();
        assert_eq!(response.len(), 2 + 4 + 124 + 2 * 18);
        assert_eq!(&response[..6], &[9, 0, 0, 0, 0, 5]);
        assert_eq!(&response[6..38], &[1; 32]);
        assert_eq!(&response[102..110], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&response[110..114], &[0, 0xab, 0xcd, 0xef]);
        assert_eq!(&response[114..122], &30_000_000_000u64.to_be_bytes());
        // IPv4 写成 v4-mapped 的 16 字节
        assert_eq!(&response[130..148], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 7, 0x9c, 0x40]);
        let request = Message::AllocateRequest { clients: [[2; 32], [3; 32]], generation: 0x0a0b_0c0d }.encode();
        assert_eq!(request.len(), 2 + 68);
        assert_eq!(&request[66..], &[0x0a, 0x0b, 0x0c, 0x0d]);
        for m in [
            Message::Bind(common),
            Message::Challenge(common),
            Message::Answer(common),
            Message::CallMeMaybeVia(endpoint.clone()),
            Message::AllocateResponse { generation: 5, endpoint },
            Message::AllocateRequest { clients: [[2; 32], [3; 32]], generation: 1 },
            Message::Ping { tx: [4; 12], node: Some([5; 32]) },
            Message::Pong { tx: [4; 12], src: "[2001:db8::1]:9".parse().unwrap() },
            Message::CallMeMaybe(vec!["192.0.2.1:41641".parse().unwrap()]),
        ] {
            assert_eq!(Message::parse(&m.encode()).as_ref(), Some(&m));
        }
        // 没有地址的端点、截断的握手、非 0 版本、未知类型
        let mut empty = Message::CallMeMaybeVia(RelayEndpoint { addrs: vec![], ..RelayEndpointFixture::one() }).encode();
        assert_eq!(Message::parse(&empty), None);
        empty.truncate(10);
        assert_eq!(Message::parse(&empty), None);
        assert_eq!(Message::parse(&bind[..73]), None);
        assert_eq!(Message::parse(&[4, 1]), None);
        assert_eq!(Message::parse(&[0x0a, 0]), None);
    }
    struct RelayEndpointFixture;
    impl RelayEndpointFixture {
        fn one() -> RelayEndpoint {
            RelayEndpoint {
                server: [1; 32],
                clients: [[2; 32], [3; 32]],
                lamport: 1,
                vni: 1,
                bind_lifetime: Default::default(),
                steady_lifetime: Default::default(),
                addrs: vec!["127.0.0.1:1".parse().unwrap()],
            }
        }
    }
    #[test]
    fn sealed_messages_only_open_for_the_named_sender() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let c = Identity::generate().unwrap();
        let ab = Disco::new(&a, PublicKey::from(&b.disco)).unwrap();
        let ba = Disco::new(&b, PublicKey::from(&a.disco)).unwrap();
        let bc = Disco::new(&b, PublicKey::from(&c.disco)).unwrap();
        let m = Message::AllocateRequest { clients: [[2; 32], [3; 32]], generation: 3 };
        let packet = ab.seal_message(&m).unwrap();
        assert_eq!(Disco::sender(&packet), Some(*PublicKey::from(&a.disco).as_bytes()));
        assert_eq!(ba.open(&packet), Some(m));
        assert_eq!(bc.open(&packet), None);
        let mut broken = packet.clone();
        *broken.last_mut().unwrap() ^= 1;
        assert_eq!(ba.open(&broken), None);
        // 现有的 ping 与新解析器一致（带本机节点公钥）
        let mut ab = ab;
        let ping = ab.ping().unwrap();
        assert!(matches!(ba.open(&ping), Some(Message::Ping { node: Some(k), .. }) if k == *PublicKey::from(&a.node).as_bytes()));
    }
    #[test]
    fn only_the_expected_peer_and_live_transaction_validate_the_path() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        let mut x = Disco::new(&a, PublicKey::from(&b.disco)).unwrap();
        let mut y = Disco::new(&b, PublicKey::from(&a.disco)).unwrap();
        let addr = "[2001:db8::7]:999".parse().unwrap();
        let p = x.ping().unwrap();
        let Received::Reply(pong) = y.receive(&p, addr) else {
            panic!("missing pong")
        };
        assert!(
            matches!(x.receive(&pong, addr), Received::Confirmed(observed) if observed == addr)
        );
        let announcement = x.call_me_maybe(addr).unwrap();
        let plain = y
            .cipher
            .decrypt((&announcement[38..62]).into(), &announcement[62..])
            .unwrap();
        assert_eq!(&plain[..2], &[3, 0]);
        assert_eq!(
            &plain[2..18],
            &"2001:db8::7"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(&plain[18..], &999u16.to_be_bytes());
        assert!(matches!(x.receive(&pong, addr), Received::Ignore));
        let mut p = x.ping().unwrap();
        *p.last_mut().unwrap() ^= 1;
        assert!(matches!(y.receive(&p, addr), Received::Ignore));
    }
}
