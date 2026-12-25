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
pub(crate) enum Family {
    V4,
    V6,
}

/// 直连发一个请求，应答头到了就返回，正文由调用方读
pub(crate) async fn open(
    url: &Url,
    method: http::Method,
    headers: &[(&str, &str)],
    data: Vec<u8>,
    allow_self_signed: bool,
    family: Option<Family>,
) -> io::Result<http::Response<hyper::body::Incoming>> {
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
    client.send_request(req).await.map_err(|_| invalid("服务应答失败"))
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
        let res = open(url, method, headers, data, allow_self_signed, family).await?;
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

/// po0 的接口有两版，版本写在上报地址里、按形状认（规格 miaomiaowuC Design/po0-v2-clients.md §1）：
/// 路径以 `/firewall.php` 结尾、查询串里有 serviceId 与 token = v2，其余 = v1（同 Dart 端 po0IsV2Url）。
fn po0_v2(url: &Url) -> bool {
    url.path().ends_with("/firewall.php")
        && ["serviceId", "token"]
            .iter()
            .all(|k| url.query_pairs().any(|(name, _)| name == *k))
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
                // v2 是 GET，证书照常校验；只打地址写的那一版，失败不换另一版
                let v2 = !ggy && po0_v2(&url);
                // Only po0's self-hosted firewall endpoint uses a self-signed certificate.
                let po0 = !ggy
                    && url.path().starts_with("/api/firewall/")
                    && url.path().ends_with("/add");
                let headers: &[(&str, &str)] = if ggy {
                    &[("accept", "application/json")]
                } else if v2 {
                    &[("accept", "application/json"), ("user-agent", "MeowX")]
                } else {
                    &[
                        ("content-type", "application/json"),
                        ("user-agent", "MeowX"),
                    ]
                };
                request(
                    &url,
                    if ggy || v2 {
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

    // 只用假 token
    const V1: &str = "/api/firewall/pgnfw_TESTtoken00001234/add?slot=2";
    fn v2(id: u32) -> String {
        format!("/modules/servers/penguin/api/firewall.php?action=add&serviceId={id}&token=pgnfw_TESTtoken00001234&slot=0")
    }

    #[test]
    fn po0_version_is_recognised_by_shape() {
        for (address, want) in [
            (format!("https://console.example{}", v2(4321)), true),
            (
                "https://console.example/x/firewall.php?token=x&slot=0&serviceId=1".into(),
                true,
            ),
            (
                "https://console.example/x/firewall.php?action=add&token=x".into(),
                false,
            ),
            (
                "https://console.example/x/firewall.php?action=add&serviceId=1".into(),
                false,
            ),
            (format!("https://1.2.3.4{V1}"), false),
            (format!("https://1.2.3.4{V1}&serviceId=1&token=x"), false),
            ("https://1.2.3.4/api/firewall/serviceId/add".into(), false),
        ] {
            assert_eq!(po0_v2(&Url::parse(&address).unwrap()), want, "{address}");
        }
    }

    /// 回固定应答的假服务器，记下每个请求的请求头原文
    async fn fake(
        status: &'static str,
        body: &'static str,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&buf[..n]);
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8(request).unwrap().to_lowercase());
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        (base, seen)
    }

    /// v2 是没有正文的 GET，每台只来一次（含 400），同主机不同 serviceId 各来一次；v1 仍是 POST，v2 失败时收不到请求
    #[tokio::test]
    async fn po0_report_uses_only_the_version_in_the_address() {
        let (console, seen2) = fake(
            "400 Bad Request",
            r#"{"code":400,"message":"serviceId is required"}"#,
        )
        .await;
        let (old, seen1) = fake("200 OK", "{}").await;
        let res =
            report(&json!({"urls":[format!("{console}{}", v2(1)), format!("{console}{}", v2(2))]}))
                .await;
        assert_eq!(
            (&res[0]["status"], &res[1]["status"]),
            (&json!(400), &json!(400))
        );
        assert_eq!(
            res[0]["body"],
            r#"{"code":400,"message":"serviceId is required"}"#
        );
        let mut lines = seen2.lock().unwrap().clone();
        lines.sort();
        assert_eq!(lines.len(), 2);
        for (i, request) in lines.iter().enumerate() {
            let target = v2(i as u32 + 1).to_lowercase();
            assert!(
                request.starts_with(&format!("get {target} http/1.1\r\n")),
                "{request}"
            );
            assert!(
                request.contains("accept: application/json") && !request.contains("content-type")
            );
            assert!(
                !request.contains("transfer-encoding") && !request.contains("content-length: 1")
            );
        }
        assert!(seen1.lock().unwrap().is_empty());

        let res = report(&json!({"urls":[format!("{old}{V1}")]})).await;
        assert_eq!(res[0]["status"], 200);
        let requests = seen1.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with(&format!("post {} http/1.1\r\n", V1.to_lowercase())));
        assert!(requests[0].contains("content-type: application/json"));
        assert_eq!(seen2.lock().unwrap().len(), 2);
    }

    /// 证书不受信任：v2 失败（错误里不带地址），v1 照旧成功
    #[tokio::test]
    async fn po0_v2_checks_the_certificate() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(
            std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
                cert.signing_key.serialize_der(),
            )
            .into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                });
            }
        });
        let res =
            report(&json!({"urls":[format!("{base}{V1}"), format!("{base}{}", v2(1))]})).await;
        assert_eq!(
            (&res[0]["status"], &res[0]["body"]),
            (&json!(200), &json!("{}"))
        );
        assert_eq!(res[1]["status"], 0);
        assert!(
            !res[1]["error"].as_str().unwrap().contains("pgnfw_"),
            "{res}"
        );
    }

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
