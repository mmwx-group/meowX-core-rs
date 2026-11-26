//! UDP sessions carried over stream outbounds. Each codec preserves application
//! datagram boundaries independently of TCP reads and TLS record boundaries.
use crate::{
    config::{invalid, Kind, Proxy},
    nat::Flow,
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Codec {
    Uot,
    Singmux,
    Trojan,
    Length,
    Xudp,
    Mieru,
    Snell,
}

impl Codec {
    pub(crate) fn for_proxy(proxy: &Proxy, port: u16) -> Option<Self> {
        if proxy.smux.as_ref().is_some_and(|m| !m.only_tcp) {
            return Some(Self::Singmux);
        }
        match proxy.kind {
            Kind::Miu | Kind::Anytls => Some(Self::Uot),
            Kind::Mieru => Some(Self::Mieru),
            Kind::Trojan if proxy.udp => Some(Self::Trojan),
            Kind::Snell if proxy.udp => Some(Self::Snell),
            Kind::Vless if proxy.flow.is_some() && port == 443 => None,
            Kind::Vmess | Kind::Vless if proxy.udp => {
                if proxy.packet_encoding.as_deref() == Some("xudp") && proxy.flow.is_none() {
                    Some(Self::Xudp)
                } else {
                    Some(Self::Length)
                }
            }
            _ => None,
        }
    }
    pub(crate) fn v_command(self) -> u8 {
        if self == Self::Xudp {
            3
        } else {
            2
        }
    }
}

pub(crate) fn authority(dst: SocketAddrV4, host: Option<&str>) -> String {
    match host {
        Some(host) => match host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => std::net::SocketAddr::from((ip, dst.port())).to_string(),
            Err(_) => format!("{host}:{}", dst.port()),
        },
        None => dst.to_string(),
    }
}

pub(crate) fn socks_address(dst: SocketAddrV4, host: Option<&str>) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    if let Some(ip) = host.and_then(|s| s.parse::<std::net::Ipv6Addr>().ok()) {
        bytes.push(4);
        bytes.extend_from_slice(&ip.octets());
    } else if let Some(host) = host {
        bytes.push(3);
        bytes.push(u8::try_from(host.len()).map_err(|_| invalid("destination name too long"))?);
        bytes.extend_from_slice(host.as_bytes());
    } else {
        bytes.push(1);
        bytes.extend_from_slice(&dst.ip().octets());
    }
    bytes.extend_from_slice(&dst.port().to_be_bytes());
    Ok(bytes)
}
pub(crate) fn vmess_address(dst: SocketAddrV4, host: Option<&str>) -> io::Result<Vec<u8>> {
    let mut out = socks_address(dst, host)?;
    out[0] = match out[0] { 4 => 3, 3 => 2, v => v };
    out.rotate_right(2);
    Ok(out)
}
pub(crate) fn stream_address(
    dst: SocketAddrV4,
    host: Option<&str>,
    codec: Option<Codec>,
) -> io::Result<Vec<u8>> {
    if codec == Some(Codec::Uot) {
        return socks_address(
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            Some("sp.v2.udp-over-tcp.arpa"),
        );
    }
    socks_address(dst, host)
}
fn ipv4(bytes: &[u8]) -> SocketAddrV4 {
    SocketAddrV4::new(
        Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]),
        u16::from_be_bytes([bytes[4], bytes[5]]),
    )
}

impl Codec {
    fn encode(
        self,
        buf: &mut Vec<u8>,
        first: bool,
        dst: SocketAddrV4,
        host: Option<&str>,
        data: &[u8],
    ) -> io::Result<()> {
        let size = u16::try_from(data.len()).map_err(|_| invalid("oversized datagram"))?;
        let address = socks_address(dst, host)?;
        buf.clear();
        match self {
            Self::Uot => {
                if first {
                    buf.push(0);
                    buf.extend_from_slice(&address);
                }
                buf.push(match address[0] { 4 => 1, 3 => 2, _ => 0 });
                buf.extend_from_slice(&address[1..]);
            }
            Self::Trojan | Self::Singmux => buf.extend_from_slice(&address),
            Self::Length => {}
            Self::Xudp => {
                let address = vmess_address(dst, host)?;
                buf.extend_from_slice(&((5 + address.len()) as u16).to_be_bytes());
                buf.extend_from_slice(&[0, 0, if first { 1 } else { 2 }, 1, 2]);
                buf.extend(address);
            }
            Self::Mieru => {
                let n = size
                    .checked_add((3 + address.len()) as u16)
                    .ok_or(invalid("oversized Mieru datagram"))?;
                buf.push(0);
                buf.extend_from_slice(&n.to_be_bytes());
                buf.extend_from_slice(&[0, 0, 0]);
                buf.extend_from_slice(&address);
                buf.extend_from_slice(data);
                buf.push(255);
                return Ok(());
            }
            Self::Snell => {
                // Local length delimits one plaintext record for the Snell record writer.
                let n = size
                    .checked_add((2 + address.len()) as u16)
                    .ok_or(invalid("oversized Snell datagram"))?;
                buf.extend_from_slice(&n.to_be_bytes());
                buf.extend_from_slice(&[1, 0, if address[0] == 4 { 6 } else { 4 }]);
                buf.extend_from_slice(&address[1..]);
                buf.extend_from_slice(data);
                return Ok(());
            }
        }
        buf.extend_from_slice(&size.to_be_bytes());
        if self == Self::Trojan {
            buf.extend_from_slice(b"\r\n");
        }
        buf.extend_from_slice(data);
        Ok(())
    }

    async fn receive(
        self,
        input: &mut (impl AsyncRead + Unpin),
        buf: &mut Vec<u8>,
        assoc: &crate::udp::Association,
    ) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut source = Some(assoc.endpoint);
        match self {
            Self::Uot | Self::Trojan | Self::Singmux => {
                let family = input.read_u8().await?;
                source = match (self, family) {
                    (Self::Uot, 0) | (Self::Trojan | Self::Singmux, 1) => {
                        let mut addr = [0; 6];
                        input.read_exact(&mut addr).await?;
                        assoc.v4_reply(ipv4(&addr))
                    }
                    (Self::Uot, 1) | (Self::Trojan | Self::Singmux, 4) => {
                        let mut v6 = [0; 18];
                        input.read_exact(&mut v6).await?;
                        assoc.v6_reply(&v6[..16], u16::from_be_bytes([v6[16], v6[17]]))
                    }
                    (Self::Uot, 2) | (Self::Trojan | Self::Singmux, 3) => {
                        let n = input.read_u8().await? as usize;
                        let mut name = [0; 257];
                        input.read_exact(&mut name[..n + 2]).await?;
                        assoc.domain_reply(&name[..n],u16::from_be_bytes([name[n], name[n + 1]]))
                    }
                    _ => return Err(invalid("unknown UDP source address family")),
                };
            }
            Self::Length => {}
            Self::Xudp => {
                let n = input.read_u16().await? as usize;
                if !(4..=512).contains(&n) {
                    return Err(invalid("invalid XUDP metadata length"));
                }
                let mut meta = [0; 512];
                input.read_exact(&mut meta[..n]).await?;
                if meta[..2] != [0, 0] || !matches!(meta[2], 2 | 4) || meta[3] & 2 != 0 {
                    return Err(invalid("XUDP session closed"));
                }
                if meta[3] & 1 == 0 {
                    return Ok(None);
                }
                if meta[2] == 4 {
                    source = None
                } else if n > 4 {
                    source = if n >= 12 && meta[4] == 2 && meta[7] == 1 {
                        assoc.v4_reply(SocketAddrV4::new(
                            Ipv4Addr::new(meta[8], meta[9], meta[10], meta[11]),
                            u16::from_be_bytes([meta[5], meta[6]]),
                        ))
                    } else if n >= 24 && meta[4] == 2 && meta[7] == 3 {
                        assoc.v6_reply(&meta[8..24], u16::from_be_bytes([meta[5], meta[6]]))
                    } else if n >= 9 && meta[4] == 2 && meta[7] == 2 && n >= 9 + meta[8] as usize {
                        assoc.domain_reply(&meta[9..9+meta[8] as usize],u16::from_be_bytes([meta[5], meta[6]]))
                    } else {
                        None
                    };
                }
            }
            Self::Mieru | Self::Snell => {
                if self == Self::Mieru && input.read_u8().await? != 0 {
                    return Err(invalid("invalid Mieru UDP frame"));
                }
                let n = input.read_u16().await? as usize;
                buf.resize(n, 0);
                input.read_exact(buf).await?;
                if self == Self::Mieru {
                    if input.read_u8().await? != 255 {
                        return Err(invalid("invalid Mieru UDP trailer"));
                    }
                    return Ok(buf
                        .strip_prefix(&[0, 0, 0][..])
                        .and_then(|addr| assoc.socks_source(addr))
                        .map(|(addr, n)| (addr, n + 3)));
                }
                return Ok(match buf.first() {
                    Some(4) if n >= 7 => assoc.v4_reply(ipv4(&buf[1..])).map(|ip| (ip, 7)),
                    Some(6) if n >= 19 => assoc
                        .v6_reply(&buf[1..17], u16::from_be_bytes([buf[17], buf[18]]))
                        .map(|a| (a, 19)),
                    _ => None,
                });
            }
        }
        let n = input.read_u16().await? as usize;
        if self == Self::Trojan && input.read_u16().await? != 0x0d0a {
            return Err(invalid("invalid Trojan UDP delimiter"));
        }
        buf.resize(n, 0);
        input.read_exact(buf).await?;
        Ok(source.map(|addr| (addr, 0)))
    }
}

pub(crate) async fn run<N: crate::relay::Network>(
    cfg: &std::sync::Arc<crate::config::Config>,
    net: &N,
    index: usize,
    codec: Codec,
    association: &crate::udp::Association,
    mut outbound: tokio::sync::mpsc::Receiver<crate::udp::Datagram>,
) -> io::Result<()> {
    use tokio::{
        io::{duplex, split, BufReader},
        sync::watch,
        time::{timeout, Duration},
    };
    let endpoint = association.endpoint;
    let (client, inner) = duplex(65536);
    let (r, mut w) = split(client);
    let mut r = BufReader::new(r);
    let (touched, mut activity) = watch::channel(());
    let proxy = &cfg.proxies[index];
    let max_payload = match (codec, proxy.kind, proxy.version) {
        (Codec::Snell, _, Some(4 | 5)) => 16383 - 9,
        (Codec::Snell, _, _) => 65535 - 9,
        (Codec::Mieru, _, _) => {
            65535 - 3 - socks_address(endpoint, association.remote_name.as_deref())?.len()
        }
        (Codec::Length, Kind::Vmess, _) => 65535 - 16,
        _ => 65507,
    };
    let upload = async {
        let mut buf = Vec::new();
        let mut first = true;
        while let Some(packet) = outbound.recv().await {
            let data = packet.payload;
            if data.len() > max_payload {
                continue;
            }
            codec.encode(
                &mut buf,
                first,
                packet.dst,
                association.remote_name.as_deref(),
                &data,
            )?;
            first = false;
            w.write_all(&buf).await?;
            w.flush().await?;
            association.meter.count(data.len(), true);
            touched.send_replace(());
        }
        Ok(())
    };
    let download = async {
        let mut buf = Vec::new();
        loop {
            if let Some((source, offset)) = codec.receive(&mut r, &mut buf, association).await? {
                association.deliver(source, &buf[offset..]).await?;
                touched.send_replace(());
            }
        }
    };
    let idle = async {
        while matches!(
            timeout(Duration::from_secs(60), activity.changed()).await,
            Ok(Ok(()))
        ) {}
    };
    tokio::select! {
        result=crate::relay::forward(crate::observe::Metered::hop(inner),Flow{src:association.flow.src,dst:endpoint},cfg,net,crate::config::Target::Proxy(index),crate::relay::Command::Udp(codec, association.remote_name.as_deref()),Vec::new())=>result,
        result=upload=>result,result=download=>result,_=idle=>Ok(()),
    }
}
