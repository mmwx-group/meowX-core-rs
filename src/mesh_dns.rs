//! Authoritative dual-stack MagicDNS answers from the authenticated control map. Other
//! questions use the application's configured DNS listener over the same VPN.
use crate::{
    config::{invalid, Config},
    relay::Network,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddrV4},
    sync::RwLock,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
    time::timeout,
};

#[derive(Default)]
pub struct Directory(RwLock<Option<Records>>);
struct Records {
    names: HashMap<String, Vec<(IpAddr, i64)>>,
    ips: HashMap<IpAddr, Vec<(String, i64)>>,
}

impl Directory {
    pub fn publish(&self, entries: Option<HashMap<String, Vec<(IpAddr, i64)>>>) {
        *self.0.write().unwrap_or_else(|p| p.into_inner()) = entries.map(|names| {
            let mut ips = HashMap::<_, Vec<_>>::new();
            for (name, addresses) in &names {
                for (ip, expiry) in addresses {
                    ips.entry(*ip).or_default().push((name.clone(), *expiry));
                }
            }
            Records { names, ips }
        });
    }
    pub fn matches(&self, ip: &IpAddr, zone: &Zone) -> bool {
        let state = self.0.read().unwrap_or_else(|p| p.into_inner());
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        state
            .as_ref()
            .and_then(|r| r.ips.get(ip))
            .is_some_and(|names| names.iter().any(|(n, t)| *t > now && zone.contains(n)))
    }
    fn resolve(&self, name: &str) -> Result<Option<Vec<IpAddr>>, ()> {
        let state = self.0.read().unwrap_or_else(|p| p.into_inner());
        let entries = state.as_ref().ok_or(())?;
        Ok(entries
            .names
            .get(name)
            .map(|records| {
                records
                    .iter()
                    .filter(|(_, t)| *t > time::OffsetDateTime::now_utc().unix_timestamp())
                    .map(|(ip, _)| *ip)
                    .collect::<Vec<_>>()
            })
            .filter(|ips| !ips.is_empty()))
    }
}

pub struct Zone {
    pub suffix: String,
    pub proxy: usize,
}
impl Zone {
    fn contains(&self, domain: &str) -> bool {
        domain == self.suffix
            || domain
                .strip_suffix(&self.suffix)
                .is_some_and(|s| s.ends_with('.'))
    }
}

pub fn question(query: &[u8]) -> Option<(String, usize, u16)> {
    if query.len() < 12 || query[2] & 0xf8 != 0 || query[4..10] != [0, 1, 0, 0, 0, 0] {
        return None;
    }
    let mut cursor = 12;
    let mut name = String::new();
    loop {
        let len = *query.get(cursor)? as usize;
        cursor += 1;
        if len == 0 {
            break;
        }
        // A compressed first question has no preceding label to refer to.
        if len > 63 || cursor + len - 12 > 254 {
            return None;
        }
        let label = query.get(cursor..cursor + len)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.')
        }
        name.push_str(&std::str::from_utf8(label).ok()?.to_ascii_lowercase());
        cursor += len;
    }
    let tail = query.get(cursor..cursor + 4)?;
    if tail[2..] != [0, 1] {
        return None;
    }
    Some((name, cursor + 4, u16::from_be_bytes([tail[0], tail[1]])))
}

pub fn answer(cfg: &Config, query: &[u8]) -> Option<Vec<u8>> {
    if cfg.mesh_zones.is_empty() {
        return None;
    }
    let (name, end, kind) = question(query)?;
    let zone = cfg.mesh_zones.iter().find(|z| z.contains(&name))?;
    let lookup = cfg.proxies[zone.proxy]
        .tailscale
        .as_ref()?
        .directory
        .resolve(&name);
    let mut reply = query[..end].to_vec();
    reply[2] = 0x84 | (query[2] & 1);
    reply[3] = match lookup {
        Err(()) => 2,
        Ok(None) => 3,
        Ok(Some(_)) => 0,
    };
    reply[6..12].fill(0);
    if let Ok(Some(ips)) = lookup {
        for ip in ips {
            let ty = if ip.is_ipv6() { 28 } else { 1 };
            if (kind != 255 && kind != ty) || (ty == 28 && !cfg.dns_ipv6) {
                continue;
            }
            let data = match ip {
                IpAddr::V4(v) => v.octets().to_vec(),
                IpAddr::V6(v) => v.octets().to_vec(),
            };
            if reply[7] == 255 || reply.len() + 12 + data.len() > 512 {
                reply[2] |= 2;
                break;
            }
            reply[7] += 1;
            reply.extend([
                0xc0,
                0x0c,
                0,
                ty as u8,
                0,
                1,
                0,
                0,
                0,
                0,
                0,
                data.len() as u8,
            ]);
            reply.extend(data);
        }
    }
    Some(reply)
}

pub async fn serve_tcp(
    mut client: crate::observe::Metered,
    cfg: &Config,
    backend: SocketAddrV4,
    net: &impl Network,
) -> io::Result<()> {
    let mut upstream = None;
    loop {
        let length = match timeout(Duration::from_secs(30), client.read_u16()).await? {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        if length < 12 {
            return Err(invalid("short DNS request"));
        }
        let mut query = vec![0; usize::from(length)];
        timeout(Duration::from_secs(10), client.read_exact(&mut query)).await??;
        let reply = match answer(cfg, &query) {
            Some(local) => local,
            None => {
                timeout(Duration::from_secs(10), async {
                    if upstream.is_none() {
                        let sock = TcpSocket::new_v4()?;
                        net.protect(crate::socket::handle(&sock))?;
                        upstream = Some(sock.connect(backend.into()).await?);
                    }
                    let sock = upstream.as_mut().unwrap();
                    sock.write_u16(length).await?;
                    sock.write_all(&query).await?;
                    let mut reply = vec![0; usize::from(sock.read_u16().await?)];
                    sock.read_exact(&mut reply).await?;
                    Ok::<_, io::Error>(reply)
                })
                .await??
            }
        };
        timeout(Duration::from_secs(10), async {
            client.write_u16(reply.len() as u16).await?;
            client.write_all(&reply).await
        })
        .await??;
    }
}
