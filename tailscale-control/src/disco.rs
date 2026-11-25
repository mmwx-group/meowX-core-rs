//! Authenticated Tailscale endpoint discovery on a connected peer UDP socket.
use crate::{bad, Identity, PublicKey};
use crypto_box::{aead::Aead, PublicKey as BoxKey, SalsaBox, SecretKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    io,
    net::{IpAddr, SocketAddr},
};

const MAGIC: &[u8] = b"TS\xf0\x9f\x92\xac";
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
