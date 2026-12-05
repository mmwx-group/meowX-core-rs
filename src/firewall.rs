use crate::{
    config::invalid,
    ingress::SystemNet,
    relay::Network,
    transport::{BoxStream, Tls},
};
use bytes::Bytes;
use futures_util::{stream, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{net::TcpSocket, time::timeout};
use url::{Host, Url};

pub(crate) async fn request(
    url: &Url,
    method: http::Method,
    headers: &[(&str, &str)],
    data: Vec<u8>,
    allow_self_signed: bool,
    limit: usize,
    duration: Duration,
) -> io::Result<(u16, Vec<u8>)> {
    request_full(
        url,
        method,
        headers,
        data,
        allow_self_signed,
        limit,
        duration,
    )
    .await
    .map(|(status, _, body)| (status, body))
}

/// 同 [request]，另外回应答头（拉订阅要用 subscription-userinfo 这类头）。
pub(crate) async fn request_full(
    url: &Url,
    method: http::Method,
    headers: &[(&str, &str)],
    data: Vec<u8>,
    allow_self_signed: bool,
    limit: usize,
    duration: Duration,
) -> io::Result<(u16, http::HeaderMap, Vec<u8>)> {
    request_full_on(
        url,
        method,
        headers,
        data,
        allow_self_signed,
        limit,
        duration,
        None,
    )
    .await
}

#[derive(Clone, Copy)]
enum Family {
    V4,
    V6,
}

async fn request_full_on(
    url: &Url,
    method: http::Method,
    headers: &[(&str, &str)],
    data: Vec<u8>,
    allow_self_signed: bool,
    limit: usize,
    duration: Duration,
    family: Option<Family>,
) -> io::Result<(u16, http::HeaderMap, Vec<u8>)> {
    timeout(duration, async {
        if !matches!(url.scheme(), "https" | "http") {
            return Err(invalid("无效的服务地址"));
        }
        let host = url.host().ok_or(invalid("服务地址缺少主机名"))?;
        let port = url
            .port_or_known_default()
            .ok_or(invalid("无效的服务端口"))?;
        let ips: Vec<IpAddr> = match (host, family) {
            (Host::Ipv4(ip), None | Some(Family::V4)) => vec![ip.into()],
            (Host::Ipv6(ip), None | Some(Family::V6)) => vec![ip.into()],
            (Host::Domain(name), Some(Family::V6)) => SystemNet
                .resolve6(name)
                .await?
                .into_iter()
                .map(IpAddr::from)
                .collect(),
            (Host::Domain(name), _) => SystemNet
                .resolve(name)
                .await?
                .into_iter()
                .map(IpAddr::from)
                .collect(),
            _ => return Err(invalid("地址与请求的 IP 协议族不匹配")),
        };
        let mut wire = None;
        for ip in ips {
            let socket = if ip.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            SystemNet.protect(crate::socket::handle(&socket))?;
            if let Ok(s) = socket.connect(SocketAddr::new(ip, port)).await {
                wire = Some(s);
                break;
            }
        }
        let mut wire: BoxStream = Box::new(wire.ok_or(invalid("直连服务失败"))?);
        if url.scheme() == "https" {
            let name = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
            wire = Tls::with_trust(
                name.to_owned(),
                &[],
                &["http/1.1".into()],
                None,
                allow_self_signed,
            )?
            .connect(wire)
            .await?;
        }
        let mut req = http::Request::builder()
            .method(method)
            .uri(&url[url::Position::BeforePath..url::Position::AfterQuery])
            .header(
                "host",
                &url[url::Position::BeforeHost..url::Position::AfterPort],
            );
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let req = req
            .body(Full::new(Bytes::from(data)))
            .map_err(|_| invalid("请求参数无效"))?;
        let (mut client, driver) = hyper::client::conn::http1::handshake(TokioIo::new(wire))
            .await
            .map_err(|_| invalid("连接失败"))?;
        tokio::spawn(driver);
        let res = client
            .send_request(req)
            .await
            .map_err(|_| invalid("服务应答失败"))?;
        let status = res.status().as_u16();
        let reply_headers = res.headers().clone();
        if limit == 0 {
            return Ok((status, reply_headers, Vec::new()));
        }
        let mut body = res.into_body();
        let mut out = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(|_| invalid("读取服务应答失败"))?.into_data() {
                let n = data.len().min(limit - out.len());
                out.extend_from_slice(&data[..n]);
                if out.len() == limit {
                    break;
                }
            }
        }
        Ok((status, reply_headers, out))
    })
    .await
    .map_err(|_| invalid("直连超时"))?
}

pub async fn report(arg: &Value) -> Value {
    let ggy = arg["kind"] == "ggy";
    let urls = arg["urls"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    let results: Vec<_> = stream::iter(urls)
        .map(|address| async move {
            let response = async {
                let url = Url::parse(address).map_err(|_| invalid("无效的服务地址"))?;
                // Only po0's self-hosted firewall endpoint uses a self-signed certificate.
                let po0 = !ggy
                    && url.path().starts_with("/api/firewall/")
                    && url.path().ends_with("/add");
                let headers: &[(&str, &str)] = if ggy {
                    &[("accept", "application/json")]
                } else {
                    &[
                        ("content-type", "application/json"),
                        ("user-agent", "MeowX"),
                    ]
                };
                request(
                    &url,
                    if ggy {
                        http::Method::GET
                    } else {
                        http::Method::POST
                    },
                    headers,
                    vec![],
                    po0,
                    4096,
                    Duration::from_secs(10),
                )
                .await
            }
            .await;
            match response {
                Ok((code, body)) => {
                    json!({"url":address,"status":code,"body":String::from_utf8_lossy(&body)})
                }
                Err(e) => json!({"url":address,"status":0,"error":e.to_string()}),
            }
        })
        .buffered(20)
        .collect()
        .await;
    json!(results)
}

pub(crate) async fn report_panel(address: &str) -> Value {
    let Ok(url) = Url::parse(address) else {
        return json!([]);
    };

    // The path carries the reporting token. Return only status codes.
    let url = &url;
    let report = |family| async move {
        request_full_on(
            url,
            http::Method::POST,
            &[("user-agent", "MeowX")],
            Vec::new(),
            false,
            0,
            Duration::from_secs(10),
            Some(family),
        )
        .await
        .map(|(status, _, _)| status)
        .unwrap_or_default()
    };
    let (v4, v6) = tokio::join!(report(Family::V4), report(Family::V6));
    json!([v4, v6])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn panel_report_posts_once_and_returns_only_status_codes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!(
            "http://{}/api/fw/fixture/add",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                request.extend_from_slice(&buf[..n]);
            }
            assert!(request.starts_with(b"POST /api/fw/fixture/add HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            assert!(timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err());
        });
        let status = report_panel(&address).await;
        assert_eq!(status, json!([307, 0]));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn panel_report_selects_ipv6_for_an_ipv6_address() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return; // IPv6 is unavailable in some test environments.
        };
        let address = format!(
            "http://{}/api/fw/fixture/add",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            let (mut stream, peer) = listener.accept().await.unwrap();
            assert!(peer.is_ipv6());
            let mut buf = [0u8; 256];
            assert!(stream.read(&mut buf).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let status = report_panel(&address).await;
        assert_eq!(status, json!([0, 204]));
        server.await.unwrap();
    }
}
