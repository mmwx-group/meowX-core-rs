//! 拉订阅「直连」那一路由内核发：套接字照内核自己的出站一样不进虚拟网卡（桌面绑物理网卡，见 desktop::protect；
//! Android 走 VPN 底下的网络）。App 自己的直连会被虚拟网卡收进内核、按规则送进代理节点：节点全连不上时主控也跟着断，
//! 关掉「白名单节点经喵窝连线」后再打开就拉不回喵窝版节点。
use crate::{config::invalid, firewall::request_full};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::{io, time::Duration};
use url::Url;

/// 订阅正文上限；到了上限当作出错（截断的订阅比拉不到更糟）
const LIMIT: usize = 64 << 20;
const MAX_REDIRECTS: usize = 5;

/// 参数 `{url, headers: {名: 值}, insecure, timeout_ms}`；成功回 `{status, url, headers: {小写名: [值]}, body: base64}`，
/// 连接层失败回 `{error}`。
pub async fn fetch(arg: &Value) -> Value {
    match run(arg).await {
        Ok(v) => v,
        Err(e) => json!({ "error": e.to_string() }),
    }
}

async fn run(arg: &Value) -> io::Result<Value> {
    let mut url = Url::parse(arg["url"].as_str().unwrap_or_default()).map_err(|_| invalid("无效的订阅地址"))?;
    let mut headers: Vec<(String, String)> = arg["headers"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
        .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
        .collect();
    let insecure = arg["insecure"].as_bool().unwrap_or(false);
    let duration = Duration::from_millis(arg["timeout_ms"].as_u64().unwrap_or(40_000));
    for _ in 0..=MAX_REDIRECTS {
        let pairs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let (status, reply, body) =
            request_full(&url, http::Method::GET, &pairs, vec![], insecure, LIMIT, duration).await?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(next) = reply
                .get(http::header::LOCATION)
                .and_then(|h| h.to_str().ok())
                .and_then(|loc| url.join(loc).ok())
            {
                // 跳到别的站点时不带订阅地址里的账号密码
                if next.origin() != url.origin() {
                    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("cookie"));
                }
                url = next;
                continue;
            }
        }
        if body.len() >= LIMIT {
            return Err(invalid("订阅内容过大"));
        }
        let mut out = Map::new();
        for (name, value) in &reply {
            if let Ok(v) = value.to_str() {
                let entry = out.entry(name.as_str().to_owned()).or_insert_with(|| json!([]));
                if let Some(list) = entry.as_array_mut() {
                    list.push(json!(v));
                }
            }
        }
        return Ok(json!({
            "status": status,
            "url": url.as_str(),
            "headers": out,
            "body": base64::engine::general_purpose::STANDARD.encode(body),
        }));
    }
    Err(invalid("跳转次数过多"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    /// 本机假主控：/old 302 到 /x/TOKEN，/x/TOKEN 回订阅与 subscription-userinfo，记下收到的请求头
    async fn panel() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap();
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let reply = if req.starts_with("GET /old ") {
                        "HTTP/1.1 302 Found\r\nLocation: /x/TOKEN\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                    } else if req.starts_with("GET /missing ") {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno".to_owned()
                    } else {
                        "HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=1; download=2\r\nContent-Length: 12\r\nConnection: close\r\n\r\nproxies: []\n".to_owned()
                    };
                    let _ = tx.send(req);
                    s.write_all(reply.as_bytes()).await.unwrap();
                });
            }
        });
        (base, rx)
    }

    #[tokio::test]
    async fn follows_redirect_and_returns_headers() {
        let (base, mut seen) = panel().await;
        let v = fetch(&json!({"url": format!("{base}/old"), "headers": {"User-Agent": "MeowX/0.6.2 (Linux)", "X-MeowX-Mesh": "on", "Host": "evil"}})).await;
        assert_eq!(v["status"], 200, "{v}");
        assert_eq!(v["url"], format!("{base}/x/TOKEN"));
        assert_eq!(v["headers"]["subscription-userinfo"][0], "upload=1; download=2");
        let body = base64::engine::general_purpose::STANDARD.decode(v["body"].as_str().unwrap()).unwrap();
        assert_eq!(body, b"proxies: []\n");
        let first = seen.recv().await.unwrap().to_lowercase();
        assert!(first.contains("x-meowx-mesh: on") && first.contains("user-agent: meowx/0.6.2 (linux)"), "{first}");
        assert!(!first.contains("host: evil"), "{first}");
    }

    #[tokio::test]
    async fn non_success_status_is_returned_and_connect_failure_is_error() {
        let (base, _seen) = panel().await;
        let v = fetch(&json!({"url": format!("{base}/missing")})).await;
        assert_eq!(v["status"], 404);
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let v = fetch(&json!({"url": format!("http://{addr}/x/T"), "timeout_ms": 3000})).await;
        assert!(v["error"].is_string(), "{v}");
    }
}
