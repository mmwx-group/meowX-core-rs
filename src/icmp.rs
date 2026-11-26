use crate::{relay::Network, udp::checksum};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

/// The TUN boundary has already normalized IPv6 extension headers and fragments.
pub fn protocol(p: &[u8]) -> bool {
    match p.first().map(|v| v >> 4) {
        Some(4) => p.get(9) == Some(&1),
        Some(6) => p.get(6) == Some(&58),
        _ => false,
    }
}
pub fn local(dst: IpAddr, local4: Ipv4Addr) -> bool {
    match dst {
        IpAddr::V4(v) => {
            (u32::from(v) >> 2 == u32::from(local4) >> 2)
                || v == Ipv4Addr::new(192, 0, 0, 53)
                || !matches!(crate::fake_ip::resolve(v), Ok(None))
        }
        IpAddr::V6(v) => {
            v == crate::wireguard::LOCAL6 || !matches!(crate::fake_ip::resolve6(v), Ok(None))
        }
    }
}
fn pseudo(p: &[u8], h: usize) -> u32 {
    if p[0] >> 4 == 4 {
        0
    } else {
        u32::from(!checksum(&p[8..40], 0)) + 58 + (p.len() - h) as u32
    }
}
pub fn valid(p: &[u8], h: usize) -> bool {
    checksum(&p[h..], pseudo(p, h)) == 0
}
pub fn reply(packet: &[u8], h: usize) -> Vec<u8> {
    let mut p = packet.to_vec();
    if p[0] >> 4 == 4 {
        let (a, b) = p[12..20].split_at_mut(4);
        a.swap_with_slice(b);
        p[8] = 64;
        p[10..12].fill(0);
        let c = checksum(&p[..h], 0);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p[h] = 0;
    } else {
        let (a, b) = p[8..40].split_at_mut(16);
        a.swap_with_slice(b);
        p[7] = 64;
        p[h] = 129;
    }
    p[h + 2..h + 4].fill(0);
    let c = checksum(&p[h..], pseudo(&p, h));
    p[h + 2..h + 4].copy_from_slice(&c.to_be_bytes());
    p
}

#[cfg(not(windows))]
pub async fn forward(request: &[u8], dst: IpAddr, net: &impl Network) -> io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::time::Duration;
    let dest = SocketAddr::new(dst, 0);
    let proto = if dst.is_ipv4() {
        Protocol::ICMPV4
    } else {
        Protocol::ICMPV6
    };
    let socket = Socket::new(Domain::for_address(dest), Type::DGRAM, Some(proto))?;
    net.protect_to(crate::socket::handle(&socket), dst)?;
    socket.connect(&dest.into())?;
    socket.set_nonblocking(true)?;
    let socket = tokio::net::UdpSocket::from_std(socket.into())?;
    socket.send(request).await?;
    let mut buf = vec![0; request.len() + 60];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = socket.recv(&mut buf).await?;
            let mut body = &buf[..n];
            // Darwin includes the IPv4 header on ping datagram sockets.
            if dst.is_ipv4() && body.first().is_some_and(|v| v >> 4 == 4) {
                let off = usize::from(body[0] & 15) * 4;
                if off < 20 || off > n {
                    continue;
                }
                body = &body[off..];
            }
            // A connected ping socket identifies the peer. Linux assigns its own echo ID.
            if body.len() == request.len()
                && body[0] == if dst.is_ipv4() { 0 } else { 129 }
                && body[1] == 0
                && body[6..] == request[6..]
            {
                return Ok(());
            }
        }
    })
    .await?
}

#[cfg(windows)]
pub async fn forward(request: &[u8], dst: IpAddr, net: &impl Network) -> io::Result<()> {
    use socket2::{Domain, Socket, Type};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE, NetworkManagement::IpHelper::*};
    let dest = SocketAddr::new(dst, 7);
    let route = Socket::new(Domain::for_address(dest), Type::DGRAM, None)?;
    net.protect_to(crate::socket::handle(&route), dst)?;
    route.connect(&dest.into())?;
    let src = route
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("no physical ICMP source"))?;
    let data = request[8..].to_vec();
    tokio::task::spawn_blocking(move || {
        let size = data.len() as u16;
        let bytes = 128 + data.len();
        let mut buffer = vec![0u64; bytes.div_ceil(8)];
        let ptr = buffer.as_mut_ptr().cast();
        unsafe {
            let handle = if dst.is_ipv4() {
                IcmpCreateFile()
            } else {
                Icmp6CreateFile()
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let count = match (src.ip(), dst) {
                (IpAddr::V4(a), IpAddr::V4(b)) => IcmpSendEcho2Ex(
                    handle,
                    null_mut(),
                    None,
                    null(),
                    u32::from_ne_bytes(a.octets()),
                    u32::from_ne_bytes(b.octets()),
                    data.as_ptr().cast(),
                    size,
                    null(),
                    ptr,
                    bytes as u32,
                    3000,
                ),
                _ => {
                    let source = socket2::SockAddr::from(SocketAddr::new(src.ip(), 0));
                    let target = socket2::SockAddr::from(SocketAddr::new(dst, 0));
                    Icmp6SendEcho2(
                        handle,
                        null_mut(),
                        None,
                        null(),
                        source.as_ptr().cast(),
                        target.as_ptr().cast(),
                        data.as_ptr().cast(),
                        size,
                        null(),
                        ptr,
                        bytes as u32,
                        3000,
                    )
                }
            };
            let err = io::Error::last_os_error();
            IcmpCloseHandle(handle);
            if count == 0 {
                return Err(err);
            }
            let status = if dst.is_ipv4() {
                (*ptr.cast::<ICMP_ECHO_REPLY>()).Status
            } else {
                (*ptr.cast::<ICMPV6_ECHO_REPLY_LH>()).Status
            };
            if status == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(status as i32))
            }
        }
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        ingress::SystemNet,
        wireguard::{Hub, LOCAL6},
    };
    use std::{net::Ipv6Addr, sync::Arc, time::Duration};

    fn echo(dst: IpAddr, local: Ipv4Addr) -> (Vec<u8>, usize) {
        let mut p = match dst {
            IpAddr::V4(v) => {
                let mut p = vec![0u8; 20];
                p[0] = 0x45;
                p[9] = 1;
                p[8] = 63;
                p[12..16].copy_from_slice(&local.octets());
                p[16..20].copy_from_slice(&v.octets());
                p
            }
            IpAddr::V6(v) => {
                let mut p = vec![0u8; 40];
                p[0] = 0x60;
                p[6] = 58;
                p[7] = 63;
                p[8..24].copy_from_slice(&LOCAL6.octets());
                p[24..40].copy_from_slice(&v.octets());
                p
            }
        };
        let h = p.len();
        p.extend_from_slice(&[
            if dst.is_ipv4() { 8 } else { 128 },
            0,
            0,
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
        ]);
        if dst.is_ipv4() {
            p[3] = p.len() as u8;
            let sum = checksum(&p[..h], 0);
            p[10..12].copy_from_slice(&sum.to_be_bytes());
        } else {
            p[5] = 11;
        }
        let c = checksum(&p[h..], pseudo(&p, h));
        p[h + 2..h + 4].copy_from_slice(&c.to_be_bytes());
        (p, h)
    }

    #[tokio::test]
    async fn tun_echo_switch_handles_both_families_and_preserves_payload() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let local = Ipv4Addr::new(198, 51, 100, 1);
        let (mut hub, mut rx) = Hub::new();
        for disabled in [true, false] {
            let cfg = Arc::new(
                Config::parse(
                    format!(
                        "tun: {{disable-icmp-forwarding: {disabled}}}\nrules: ['MATCH,DIRECT']"
                    )
                    .as_bytes(),
                )
                .unwrap(),
            );
            let peers = if disabled {
                [
                    "192.0.2.90".parse().unwrap(),
                    "2001:db8::90".parse().unwrap(),
                ]
            } else {
                [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
            };
            for dst in peers {
                let (p, h) = echo(dst, local);
                assert!(hub.accept(&p, local, &cfg, &Arc::new(SystemNet)));
                let answer = tokio::time::timeout(Duration::from_secs(4), rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(answer[h], if dst.is_ipv4() { 0 } else { 129 });
                assert!(valid(&answer, h));
                assert_eq!(&answer[h + 4..], &p[h + 4..]);
            }
        }
        let cfg = Arc::new(
            Config::parse(b"tun: {disable-icmp-forwarding: false}\nrules: ['MATCH,REJECT']")
                .unwrap(),
        );
        let (p, _) = echo(Ipv4Addr::LOCALHOST.into(), local);
        assert!(hub.accept(&p, local, &cfg, &Arc::new(SystemNet)));
        assert!(rx.try_recv().is_err());
    }
}
