//! Terminate authenticated mesh TCP/UDP on the host. No OS listening socket or IP forwarding.
use crate::{mesh_socket, wireguard::Ends};
use netstack_smoltcp::smoltcp::wire::{TcpPacket, UdpPacket};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpSocket, UdpSocket},
    sync::{mpsc, Semaphore},
    task::JoinSet,
};

#[derive(Default)]
pub(crate) struct Host {
    ports: HashSet<u16>,
    interface: Option<String>,
}
impl Host {
    pub fn from_profile(raw: &Value) -> Self {
        Self {
            ports: reserved_ports(raw),
            interface: raw["interface-name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
        }
    }
}

fn reserved_ports(raw: &Value) -> HashSet<u16> {
    fn port(v: &Value) -> Option<u16> {
        if let Some(n) = v.as_u64() {
            return n.try_into().ok();
        }
        let text = v.as_str()?;
        text.parse()
            .ok()
            .or_else(|| text.rsplit_once(':')?.1.parse().ok())
    }
    let mut ports: HashSet<_> = [
        "port",
        "socks-port",
        "mixed-port",
        "redir-port",
        "tproxy-port",
        "external-controller",
        "external-controller-tls",
        "android-dns-port",
    ]
    .iter()
    .filter_map(|&k| port(&raw[k]))
    .collect();
    ports.extend(port(&raw["dns"]["listen"]));
    ports.extend(
        raw["listeners"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| port(&l["port"])),
    );
    ports
}

// A listener can be rebound before its new profile is published. Keep the actual
// port reserved for the lifetime of each listening socket, including rollback.
static LIVE_PORTS: LazyLock<Mutex<HashMap<u16, usize>>> = LazyLock::new(Default::default);
pub(crate) struct ListenerPort(u16);
impl ListenerPort {
    pub fn reserve(port: u16) -> Self {
        *LIVE_PORTS.lock().unwrap().entry(port).or_default() += 1;
        Self(port)
    }
}
impl Drop for ListenerPort {
    fn drop(&mut self) {
        let mut ports = LIVE_PORTS.lock().unwrap();
        if let Some(n) = ports.get_mut(&self.0) {
            *n -= 1;
            if *n == 0 {
                ports.remove(&self.0);
            }
        }
    }
}

struct Grant {
    src: IpAddr,
    dst: IpAddr,
    udp: bool,
    ports: RangeInclusive<u16>,
}
#[derive(Clone, Default)]
pub(crate) struct Policy(Arc<Vec<Grant>>);

fn matches_ip(spec: &Value, bits: Option<&Value>, ip: IpAddr) -> bool {
    let Some(spec) = spec.as_str() else {
        return false;
    };
    if let Some(bits) = bits.filter(|b| !b.is_null() && spec != "*") {
        let (Ok(addr), Some(len)) = (
            spec.parse(),
            bits.as_u64().and_then(|n| u8::try_from(n).ok()),
        ) else {
            return false;
        };
        return ipnet::IpNet::new(addr, len).is_ok_and(|net| net.contains(&ip));
    }
    crate::tailscale::ip_spec_matches(spec, ip)
}

impl Policy {
    pub fn from_map(
        map: &Value,
        sources: impl Iterator<Item = IpAddr>,
        local: [Option<IpAddr>; 2],
    ) -> Self {
        let sources: Vec<_> = sources.collect();
        let named = map["PacketFilters"].as_object();
        let legacy = (!named
            .is_some_and(|f| f.contains_key("base") || f.get("*") == Some(&Value::Null)))
        .then_some(&map["PacketFilter"]);
        let lists = legacy
            .into_iter()
            .chain(named.into_iter().flat_map(|f| f.values()));
        let mut grants = Vec::new();
        for rule in lists.flat_map(|l| l.as_array().into_iter().flatten()) {
            let Some(src_ips) = rule["SrcIPs"].as_array() else {
                continue;
            };
            if !rule["SrcBits"].is_null() && !rule["SrcBits"].is_array() {
                continue;
            }
            for &src in &sources {
                if !src_ips
                    .iter()
                    .enumerate()
                    .any(|(i, s)| matches_ip(s, rule["SrcBits"].get(i), src))
                {
                    continue;
                }
                let Some(dst) = local[usize::from(src.is_ipv6())] else {
                    continue;
                };
                for d in rule["DstPorts"].as_array().into_iter().flatten() {
                    if !matches_ip(&d["IP"], d.get("Bits"), dst) {
                        continue;
                    }
                    let number = |k: &str| u16::try_from(d["Ports"][k].as_u64()?).ok();
                    let (Some(first), Some(last)) = (number("First"), number("Last")) else {
                        continue;
                    };
                    for (udp, proto) in [(false, 6), (true, 17)] {
                        let protocols = &rule["IPProto"];
                        if protocols.is_null()
                            || protocols.as_array().is_some_and(|p| {
                                p.is_empty() || p.iter().any(|n| n.as_u64() == Some(proto))
                            })
                        {
                            grants.push(Grant {
                                src,
                                dst,
                                udp,
                                ports: first..=last,
                            });
                        }
                    }
                }
            }
        }
        Self(Arc::new(grants))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    fn permits(&self, f: Ends, udp: bool) -> bool {
        f.dst.port() != 0
            && self.0.iter().any(|g| {
                g.src == f.src.ip()
                    && g.dst == f.dst.ip()
                    && g.udp == udp
                    && g.ports.contains(&f.dst.port())
            })
    }
}

#[cfg(any(target_os = "linux", windows, test))]
fn usable(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && match ip {
            IpAddr::V4(v) => v.octets()[0] != 0 && !v.is_link_local() && !v.is_broadcast(),
            IpAddr::V6(v) => !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none(),
        }
}

#[cfg(any(target_os = "linux", windows, test))]
fn physical_addresses(preferred: Option<&str>) -> [Option<IpAddr>; 2] {
    use getifaddrs::{AddressFamily, InterfaceFlags as Flags, Interfaces};
    let Ok(iter) = getifaddrs::getifaddrs() else {
        return [None, None];
    };
    let interfaces: Interfaces = iter.collect();
    let hint = std::net::UdpSocket::bind("0.0.0.0:0").ok().and_then(|s| {
        s.connect("192.0.2.1:9").ok()?;
        Some(s.local_addr().ok()?.ip())
    });
    #[cfg(any(windows, target_os = "linux"))]
    let index = crate::desktop::physical_index();
    #[cfg(not(any(windows, target_os = "linux")))]
    let index = None;
    let nic = interfaces
        .values()
        .filter(|n| {
            n.flags.contains(Flags::UP)
                && !n.flags.contains(Flags::LOOPBACK)
                && n.address
                    .iter()
                    .flatten()
                    .filter_map(|a| a.ip_addr())
                    .any(usable)
        })
        .filter_map(|n| {
            let hinted = n
                .address
                .iter()
                .flatten()
                .filter_map(|a| a.ip_addr())
                .any(|ip| Some(ip) == hint);
            let hardware = n
                .address
                .get(AddressFamily::Mac)
                .and_then(|a| a.mac_addr())
                .is_some_and(|mac| mac != [0; 6])
                && !n.flags.contains(Flags::POINTTOPOINT);
            let rank = if preferred == Some(n.name.as_str()) {
                0
            } else if index.is_some() && n.index == index {
                1
            } else if hardware && hinted {
                2
            } else if hardware {
                3
            } else if hinted {
                4
            } else {
                return None;
            };
            Some((rank, n))
        })
        .min_by_key(|(rank, n)| (*rank, n.index));
    let mut addresses = [None, None];
    if let Some((_, nic)) = nic {
        for ip in nic
            .address
            .iter()
            .flatten()
            .filter_map(|a| a.ip_addr())
            .filter(|ip| usable(*ip))
        {
            let slot = &mut addresses[usize::from(ip.is_ipv6())];
            if slot.is_none() || Some(ip) == hint {
                *slot = Some(ip);
            }
        }
    }
    addresses
}
#[cfg(not(any(target_os = "linux", windows, test)))]
fn physical_addresses(_: Option<&str>) -> [Option<IpAddr>; 2] {
    [None, None]
}

static TCP_LIMIT: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(256)));
static UDP_LIMIT: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(256)));

pub(crate) struct Peer {
    policy: Policy,
    host: Arc<Host>,
    mtu: usize,
    targets: Option<(Instant, [Option<IpAddr>; 2])>,
    flows: HashMap<(Ends, bool), mpsc::Sender<Vec<u8>>>,
    jobs: JoinSet<()>,
    back: mpsc::Sender<Vec<u8>>,
    pub replies: mpsc::Receiver<Vec<u8>>,
}

impl Peer {
    pub fn new(policy: Policy, host: Arc<Host>, mtu: u16) -> Self {
        let (back, replies) = mpsc::channel(128);
        Self {
            policy,
            host,
            mtu: usize::from(mtu),
            targets: None,
            flows: Default::default(),
            jobs: JoinSet::new(),
            back,
            replies,
        }
    }
    pub fn active(&mut self) -> bool {
        while self.jobs.try_join_next().is_some() {}
        self.flows.retain(|_, tx| !tx.is_closed());
        !self.flows.is_empty()
    }
    pub fn accept(&mut self, f: Ends, udp: bool, h: usize, p: &[u8]) {
        if crate::icmp::protocol(p) || !self.policy.permits(f, udp) {
            return;
        }
        let src = f.src.ip().into();
        let dst = f.dst.ip().into();
        if udp
            && !UdpPacket::new_checked(&p[h..]).is_ok_and(|u| {
                (f.src.is_ipv4() && u.checksum() == 0)
                    || (u.checksum() != 0 && u.verify_checksum(&src, &dst))
            })
        {
            return;
        }
        let data = if udp { &p[h + 8..] } else { p };
        if let Some(tx) = self.flows.get(&(f, udp)).filter(|tx| !tx.is_closed()) {
            let _ = tx.try_send(data.to_vec());
            return;
        }
        if !udp
            && !TcpPacket::new_checked(&p[h..]).is_ok_and(|t| {
                t.syn() && !t.ack() && !t.rst() && !t.fin() && t.verify_checksum(&src, &dst)
            })
        {
            return;
        }
        self.active();
        let back = self.back.clone();
        let mtu = self.mtu;
        let refuse = || {
            if !udp {
                if let Some(rst) = mesh_socket::refuse_tcp(p.to_vec(), f.dst.ip(), mtu) {
                    let _ = back.try_send(rst);
                }
            }
        };
        if self.host.ports.contains(&f.dst.port())
            || LIVE_PORTS.lock().unwrap().contains_key(&f.dst.port())
        {
            refuse();
            return;
        }
        let Ok(permit) = (if udp { &*UDP_LIMIT } else { &*TCP_LIMIT })
            .clone()
            .try_acquire_owned()
        else {
            refuse();
            return;
        };
        if self
            .targets
            .as_ref()
            .is_none_or(|(t, _)| t.elapsed() >= Duration::from_secs(1))
        {
            self.targets = Some((
                Instant::now(),
                physical_addresses(self.host.interface.as_deref()),
            ));
        }
        let Some(ip) = self
            .targets
            .as_ref()
            .and_then(|(_, a)| a[usize::from(f.dst.is_ipv6())])
            .filter(|&a| a != f.dst.ip() && a != f.src.ip())
        else {
            refuse();
            return;
        };
        let target = SocketAddr::new(ip, f.dst.port());
        let (tx, mut rx) = mpsc::channel(16);
        let _ = tx.try_send(data.to_vec());
        self.flows.insert((f, udp), tx);
        self.jobs.spawn(async move {
            let _permit = permit;
            if udp {
                let _ = relay_udp(target, f, rx, back, mtu).await;
                return;
            }
            let dial = async {
                let socket = if target.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                socket.bind(SocketAddr::new(ip, 0))?;
                let stream = socket.connect(target).await?;
                if stream.local_addr()? == target {
                    return Err(io::Error::other("mesh TCP self-connect"));
                }
                Ok(stream)
            };
            match tokio::time::timeout(Duration::from_millis(200), dial).await {
                Ok(Ok(stream)) => {
                    let _ = mesh_socket::accept_tcp(stream, f.dst, rx, &back, mtu).await;
                }
                _ => {
                    if let Ok(syn) = rx.try_recv() {
                        if let Some(rst) = mesh_socket::refuse_tcp(syn, f.dst.ip(), mtu) {
                            let _ = back.send(rst).await;
                        }
                    }
                }
            }
        });
    }
}

async fn relay_udp(
    target: SocketAddr,
    f: Ends,
    mut rx: mpsc::Receiver<Vec<u8>>,
    back: mpsc::Sender<Vec<u8>>,
    mtu: usize,
) -> io::Result<()> {
    let socket = UdpSocket::bind(SocketAddr::new(target.ip(), 0)).await?;
    if socket.local_addr()? == target {
        return Ok(());
    }
    socket.connect(target).await?;
    let mut buffer = vec![0; 65535];
    loop {
        tokio::select! {
            packet=rx.recv()=>{let Some(packet)=packet else{return Ok(())};socket.send(&packet).await?;}
            n=socket.recv(&mut buffer)=>{
                let data=&buffer[..n?];
                let packets=match (f.src,f.dst) {
                    (SocketAddr::V4(src),SocketAddr::V4(dst))=>crate::udp::response(crate::nat::Flow{src,dst},data,65535)
                        .map(|p|crate::ipv4_fragments::split(p,mtu)).unwrap_or_default(),
                    (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
                        // tsnet validates the IPv6 UDP checksum before reassembly. As on
                        // outbound flows, a large whole packet uses the DERP path.
                        let size = 48 + data.len();
                        let limit = if size <= crate::wireguard::MAX_WHOLE_MESH_PACKET {
                            mtu.max(size)
                        } else {
                            mtu
                        };
                        crate::ip_stack::udp6_reply(dst, src, data, limit)
                    }
                    _=>return Ok(()),
                };
                for p in packets {back.send(p).await.map_err(io::Error::other)?;}
            }
            _=tokio::time::sleep(Duration::from_secs(60))=>return Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
