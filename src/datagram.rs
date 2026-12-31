//! UDP sessions carried over stream outbounds. Each codec preserves application
//! datagram boundaries independently of TCP reads and TLS record boundaries.
use crate::{
    config::{invalid, Kind, Proxy},
    nat::Flow,
};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Codec {
    Uot,
    /// UDP over TCP v1：没有请求头，每个包自带地址（mihomo naive 的默认版本）
    UotLegacy,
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
            Kind::Naive => proxy.naive.as_ref().and_then(|n| n.udp),
            Kind::Trojan if proxy.udp => Some(Self::Trojan),
            Kind::Snell if proxy.udp => Some(Self::Snell),
            Kind::Vless if proxy.flow.is_some() && port == 443 => None,
            Kind::Vmess | Kind::Vless if proxy.udp => {
                // Vision requires mux framing (XUDP) for UDP, even when
                // packet-encoding was omitted on the node.
                if proxy.flow.is_some() || proxy.packet_encoding.as_deref() == Some("xudp") {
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
    pub(crate) fn encode(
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
            Self::Uot | Self::UotLegacy => {
                if first && self == Self::Uot {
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

    pub(crate) async fn receive(
        self,
        input: &mut (impl AsyncRead + Unpin),
        buf: &mut Vec<u8>,
        assoc: &crate::udp::Association,
    ) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut source = Some(assoc.endpoint);
        match self {
            Self::Uot | Self::UotLegacy | Self::Trojan | Self::Singmux => {
                let family = input.read_u8().await?;
                source = match (self, family) {
                    (Self::Uot | Self::UotLegacy, 0) | (Self::Trojan | Self::Singmux, 1) => {
                        let mut addr = [0; 6];
                        input.read_exact(&mut addr).await?;
                        assoc.v4_reply(ipv4(&addr))
                    }
                    (Self::Uot | Self::UotLegacy, 1) | (Self::Trojan | Self::Singmux, 4) => {
                        let mut v6 = [0; 18];
                        input.read_exact(&mut v6).await?;
                        assoc.v6_reply(&v6[..16], u16::from_be_bytes([v6[16], v6[17]]))
                    }
                    (Self::Uot | Self::UotLegacy, 2) | (Self::Trojan | Self::Singmux, 3) => {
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
                    Some(6) if n >= 19 => {
                        let ip = <[u8; 16]>::try_from(&buf[1..17]).unwrap();
                        let port = u16::from_be_bytes([buf[17], buf[18]]);
                        // Snell can return an IPv4 source in its IPv6 address format.
                        Ipv6Addr::from(ip)
                            .to_ipv4_mapped()
                            .and_then(|ip| assoc.v4_reply(SocketAddrV4::new(ip, port)))
                            .or_else(|| assoc.v6_reply(&ip, port))
                            .map(|source| (source, 19))
                    }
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
    let proxy = &cfg.proxies[index];
    if proxy.kind == Kind::Miu && codec == Codec::Uot {
        if crate::miu::native_udp::Native::eligible(proxy) {
            return crate::miu::native_udp::Native::run(cfg, net, proxy, association, outbound).await;
        }
    }
    let endpoint = association.endpoint;
    let (client, inner) = duplex(65536);
    let (r, mut w) = split(client);
    let mut r = BufReader::new(r);
    let (touched, mut activity) = watch::channel(());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, ingress::SystemNet, udp};
    use std::{sync::Arc, time::Duration};
    use tokio::{net::TcpListener, time::timeout};

    #[tokio::test]
    async fn snell_v6_delivers_ipv4_mapped_udp_replies() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let flow = Flow {
            src: "10.0.0.2:2345".parse().unwrap(),
            dst: "192.0.2.67:4321".parse().unwrap(),
        };
        let cfg = serde_json::json!({
            "proxies": [{"name":"snell", "type":"snell", "server":"127.0.0.1", "port":port,
                         "psk":"synthetic-fixture", "version":6, "mode":"unsafe-raw", "udp":true}],
            "rules": ["MATCH,snell"]
        });
        let cfg = Arc::new(Config::parse(&serde_json::to_vec(&cfg).unwrap()).unwrap());
        let peer = tokio::spawn(async move {
            let (mut wire, _) = listener.accept().await.unwrap();
            let mut opening = [0; 10];
            wire.read_exact(&mut opening).await.unwrap();
            assert_eq!(opening, [4, 0, 0, 0, 0, 0, 3, 1, 6, 0]);
            wire.write_all(&[4, 0, 0, 0, 0, 0, 1, 0]).await.unwrap();

            let mut header = [0; 7];
            wire.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[5], header[6]]);
            let mut request = vec![0; usize::from(len)];
            wire.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[9..], b"request");

            let mut reply = vec![4, 0, 0, 0, 0, 0, 25, 6];
            reply.extend_from_slice(&flow.dst.ip().to_ipv6_mapped().octets());
            reply.extend_from_slice(&flow.dst.port().to_be_bytes());
            reply.extend_from_slice(b"mapped");
            wire.write_all(&reply).await.unwrap();
            let _ = wire.read_u8().await;
        });

        let (mut hub, mut replies) = udp::Hub::new(1500);
        hub.send(flow, b"request", &cfg, Arc::new(SystemNet));
        let reply = timeout(Duration::from_secs(2), replies.recv())
            .await
            .unwrap()
            .unwrap();
        let (source, payload) = udp::parse(&reply, *flow.dst.ip()).unwrap();
        assert_eq!(source.src, flow.dst);
        assert_eq!(source.dst, flow.src);
        assert_eq!(payload, b"mapped");
        peer.abort();
    }
}
