//! Original inbound tuple and platform facts used by rules and connection history.
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, LazyLock, Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub struct Key {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub udp: bool,
}
#[derive(Default, Clone)]
pub struct Owner {
    pub uid: Option<u32>,
    pub name: String,
    pub path: String,
}
pub struct Facts {
    pub key: Key,
    pub inbound: &'static str,
    pub port: u16,
    pub user: String,
    owner: OnceLock<Owner>,
    pub(crate) dns: crate::dns_trace::Trace,
}
tokio::task_local! { pub static INBOUND: Facts; }
impl Facts {
    pub fn new(src: SocketAddr, dst: SocketAddr, udp: bool, inbound: &'static str) -> Self {
        Self {
            key: Key { src, dst, udp },
            inbound,
            port: 0,
            user: String::new(),
            owner: OnceLock::new(),
            dns: Default::default(),
        }
    }
    pub fn scope<T>(self, task: impl Future<Output = T>) -> impl Future<Output = T> {
        INBOUND.scope(self, task)
    }
    pub fn owner(&self) -> &Owner {
        self.owner.get_or_init(|| owner(self.key))
    }
    pub fn name(&self) -> &'static str {
        if self.inbound == "Tun" {
            "DEFAULT-TUN"
        } else {
            "DEFAULT-MIXED"
        }
    }
}
type Cache<T> = LazyLock<Mutex<crate::bounded_map::BoundedMap<Key, (Instant, T), 8192>>>;
static OWNERS: Cache<Arc<Owner>> = LazyLock::new(Default::default);
static MARKS: Cache<u8> = LazyLock::new(Default::default);
fn store<T>(cache: &Cache<T>, key: Key, value: T) {
    cache.lock().unwrap().insert(key, (Instant::now(), value));
}
/// IPv4 relay bookkeeping can carry only a port for a native IPv6 mixed-port client.
pub(crate) fn source(addr:SocketAddr)->SocketAddr{
    if !matches!(addr,SocketAddr::V4(v) if v.ip().is_unspecified()){return addr;}
    INBOUND.try_with(|f|match (f.inbound, f.key.src){
        ("HTTP"|"Socks5", SocketAddr::V6(mut v))=>{v.set_port(addr.port());SocketAddr::V6(v)}
        _=>addr,
    }).unwrap_or(addr)
}
pub fn clear() {
    OWNERS.lock().unwrap().clear();
    MARKS.lock().unwrap().clear();
}
fn owner(key: Key) -> Owner {
    if let Some((_, o)) = OWNERS
        .lock()
        .unwrap()
        .get(&key)
        .filter(|(at, _)| at.elapsed() < Duration::from_secs(10))
    {
        return o.as_ref().clone();
    }
    #[cfg(target_os = "android")]
    let found = crate::android::flow_owner(key);
    #[cfg(target_os = "linux")]
    let found = linux::lookup(key);
    #[cfg(windows)]
    let found = windows::executable(key.src, (!key.udp).then_some(key.dst))
        .map(|path| Owner {
            uid: None,
            name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            path: path.to_string_lossy().into_owned(),
        })
        .unwrap_or_default();
    #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
    let found = Owner::default();
    store(&OWNERS, key, Arc::new(found.clone()));
    found
}
pub fn dscp(key: Key) -> Option<u8> {
    MARKS.lock().unwrap().get(&key).map(|(_, v)| *v)
}
// The stack strips IP headers. Keep the code point from the opening TCP segment or UDP packet.
pub fn observe_packet(p: &[u8]) {
    let Some(&first) = p.first() else { return };
    let (src, dst, protocol, offset, dscp): (IpAddr, IpAddr, u8, usize, u8) = match first >> 4 {
        4 if p.len() >= 20 => (
            Ipv4Addr::new(p[12], p[13], p[14], p[15]).into(),
            Ipv4Addr::new(p[16], p[17], p[18], p[19]).into(),
            p[9],
            usize::from(first & 15) * 4,
            p[1] >> 2,
        ),
        6 if p.len() >= 40 => (
            Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).unwrap()).into(),
            Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).unwrap()).into(),
            p[6],
            40,
            (first & 15) << 2 | p[1] >> 6,
        ),
        _ => return,
    };
    let Some(body) = p.get(offset..) else { return };
    if body.len() < 4
        || !(protocol == 17 || protocol == 6 && body.get(13).is_some_and(|f| f & 2 != 0))
    {
        return;
    }
    let key = Key {
        src: SocketAddr::new(src, u16::from_be_bytes([body[0], body[1]])),
        dst: SocketAddr::new(dst, u16::from_be_bytes([body[2], body[3]])),
        udp: protocol == 17,
    };
    store(&MARKS, key, dscp);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dscp_and_authenticated_inbound_match_only_the_original_tuple() {
        let src: SocketAddr = "192.0.2.9:2333".parse().unwrap();
        let dst: SocketAddr = "198.51.100.7:8080".parse().unwrap();
        let mut packet = [0u8; 28];
        packet[0] = 0x45;
        packet[1] = 46 << 2;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 9]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 7]);
        packet[20..22].copy_from_slice(&src.port().to_be_bytes());
        packet[22..24].copy_from_slice(&dst.port().to_be_bytes());
        observe_packet(&packet);
        let mut facts = Facts::new(src, dst, true, "Socks5");
        facts.port = 7890;
        facts.user = "alice".into();
        let flow = crate::ruleset::Flow {
            src,
            dst,
            host: "",
            udp: true,
            http: None,
            original_ip: true,
        };
        INBOUND.sync_scope(facts, || {
            for text in [
                "DSCP,46",
                "IN-PORT,7890",
                "IN-USER,alice",
                "IN-NAME,DEFAULT-MIXED",
                "IN-TYPE,Socks5",
            ] {
                assert!(
                    crate::ruleset::Test::parse(text).unwrap().matches(&flow),
                    "{text}"
                );
            }
            assert!(!crate::ruleset::Test::parse("DSCP,0")
                .unwrap()
                .matches(&flow));
        });
        assert!(dscp(Key {
            src: dst,
            dst: src,
            udp: true
        })
        .is_none());
    }
}
