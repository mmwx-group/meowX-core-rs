use crate::{
    config::{invalid, Config, Kind, Target},
    ingress::{self, SystemNet},
    nat::Flow,
    observe::Metered,
    relay::{self, Command},
    transport::{BoxStream, Tls},
};
use bytes::Bytes;
use http::{HeaderMap, Request};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::rt::TokioIo;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
};
use url::{Host, Url};

pub fn user_agent() -> String {
    let version = include_str!("../../../pubspec.yaml")
        .lines()
        .find_map(|s| s.strip_prefix("version:"))
        .map(str::trim)
        .unwrap_or("0")
        .split('+')
        .next()
        .unwrap_or("0");
    let platform = match std::env::consts::OS {
        "android" => "Android",
        "windows" => "Windows",
        other => other,
    };
    format!("mihomo/1.19.0 MeowX/{version} ({platform})")
}

pub(crate) async fn socket(cfg: Arc<Config>, target: Target, url: &Url) -> io::Result<BoxStream> {
    socket_path(cfg,target,url,None).await
}
pub(crate) async fn socket_path(cfg:Arc<Config>,target:Target,url:&Url,probe:Option<crate::chain_health::Probe>)->io::Result<BoxStream>{
    let port = url
        .port_or_known_default()
        .ok_or(invalid("provider port missing"))?;
    let (ip, name) = match url.host().ok_or(invalid("provider host missing"))? {
        Host::Ipv4(ip) => (Some(ip), None),
        Host::Domain(host) => match cfg.hosts.ipv4(host).and_then(|ips| ips.first().copied()) {
            Some(ip) => (Some(ip), None),
            None => (None, Some(host.to_owned())),
        },
        Host::Ipv6(ip) if cfg.ipv6 => (None,Some(ip.to_string())),
        Host::Ipv6(_) =>return Err(invalid("IPv6 disabled")),
    };
    let overlay = matches!(target, Target::Proxy(i) if matches!(cfg.proxies[i].kind, Kind::Wireguard | Kind::Tailscale));
    let dst = match (ip, &name) {
        (Some(ip), _) => SocketAddrV4::new(ip, port),
        (None, Some(host)) if overlay => {
            ingress::endpoint(host, port).await?
        }
        _ => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port),
    };
    let stream: BoxStream = if matches!(target, Target::Direct) {
        Box::new(relay::dial_host(&cfg,&SystemNet,url.host_str().ok_or(invalid("missing host"))?,port).await?)
    } else if let Target::Proxy(i) = target {
        if overlay {
            let (mut stream, guard) = relay::overlay(&cfg,i,dst).await?;
            crate::carrier::pipe(move |mut local| async move {
                let _guard = guard;
                tokio::io::copy_bidirectional(&mut local, &mut stream)
                    .await
                    .map(|_| ())
            })
        } else {
            crate::carrier::pipe(move |local| async move {
                let flow = Flow {
                    src: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                    dst,
                };
                let mut client=Metered::hop(local);
                client.probe=probe;
                relay::forward(
                    client,
                    flow,
                    &cfg,
                    &SystemNet,
                    target,
                    Command::Tcp(name.as_deref()),
                    Vec::new(),
                )
                .await
            })
        }
    } else {
        return Err(invalid("provider outbound rejected"));
    };
    if url.scheme() == "https" {
        Tls::new(
            url.host_str().unwrap_or_default().trim_start_matches('[').trim_end_matches(']').to_owned(),
            &[],
            &["http/1.1".into()],
        )?
        .connect(stream)
        .await
    } else {
        Ok(stream)
    }
}

pub async fn download(
    cfg: Arc<Config>,
    target: Target,
    address: &str,
    mut headers: HeaderMap,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut url = Url::parse(address).map_err(|_| invalid("invalid provider URL"))?;
    for _ in 0..=5 {
        if !matches!(url.scheme(), "https" | "http") || url.host().is_none() {
            return Err(invalid("invalid provider redirect"));
        }
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(
            socket(cfg.clone(), target, &url).await?,
        ))
        .await
        .map_err(io::Error::other)?;
        tokio::spawn(conn);
        let mut req = Request::get(&url[url::Position::BeforePath..url::Position::AfterQuery])
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)?;
        *req.headers_mut() = headers.clone();
        req.headers_mut().entry(http::header::HOST).or_insert(
            http::HeaderValue::from_str(&url[url::Position::BeforeHost..url::Position::AfterPort])
                .map_err(io::Error::other)?,
        );
        let res = sender
            .send_request(req)
            .await
            .map_err(|_| invalid("provider request failed"))?;
        if matches!(res.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            let dest = res
                .headers()
                .get(http::header::LOCATION)
                .and_then(|h| h.to_str().ok())
                .ok_or(invalid("missing provider redirect"))?;
            let next = url
                .join(dest)
                .map_err(|_| invalid("invalid provider redirect"))?;
            if next.origin() != url.origin() {
                headers.remove(http::header::AUTHORIZATION);
                headers.remove(http::header::PROXY_AUTHORIZATION);
                headers.remove(http::header::COOKIE);
                headers.remove(http::header::HOST);
            }
            url = next;
            continue;
        }
        if !res.status().is_success() {
            return Err(io::Error::other(format!(
                "provider HTTP {}",
                res.status().as_u16()
            )));
        }
        let gzip = res
            .headers()
            .get(http::header::CONTENT_ENCODING)
            .is_some_and(|h| h.as_bytes().eq_ignore_ascii_case(b"gzip"));
        let bytes = Limited::new(res.into_body(), limit)
            .collect()
            .await
            .map_err(|_| invalid("invalid or oversized provider response"))?
            .to_bytes();
        if gzip {
            use std::io::Read;
            let mut decoded = Vec::new();
            flate2::read::MultiGzDecoder::new(&bytes[..])
                .take(limit as u64 + 1)
                .read_to_end(&mut decoded)?;
            if decoded.len() > limit {
                return Err(invalid("provider exceeds size limit"));
            }
            return Ok(decoded);
        }
        return Ok(bytes.to_vec());
    }
    Err(invalid("too many provider redirects"))
}
