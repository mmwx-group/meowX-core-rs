//! Device-only Mkcloud whitelist. Never follow a user-provided endpoint or a redirect.
use crate::{akile::exit_ip, firewall::request};
use http::Method;
use serde_json::{json, Value};
use std::{net::Ipv4Addr, time::Duration};
use url::Url;

const BASE: &str = "https://www.mkcloud.net/index.php";
const EXITS: &[&str] = &["https://api4.ipify.org/", "https://ipv4.icanhazip.com/"];

pub(crate) async fn action(input: &Value) -> Value {
    run(input, BASE, EXITS)
        .await
        .unwrap_or_else(|error| json!({"ok":false, "error":error}))
}

async fn run(input: &Value, base: &str, exits: &[&str]) -> Result<Value, &'static str> {
    let id = input["hosting_id"].as_str().unwrap_or("").trim();
    let key = input["key"].as_str().unwrap_or("").trim();
    if id.len() > 18 || !id.bytes().all(|v| v.is_ascii_digit()) || !id.bytes().any(|v| v != b'0') {
        return Err("请填写有效的产品 hosting_id");
    }
    if !key.starts_with("pwl_")
        || !(12..=260).contains(&key.len())
        || !key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err("请填写有效的 Mkcloud API Key");
    }
    let ip = exit_ip(exits)
        .await
        .filter(|ip| {
            !ip.is_documentation() && !matches!(ip.octets(), [192, 0, 0, _] | [192, 88, 99, _])
        })
        .ok_or("无法获取直连公网 IPv4")?;
    if input["skip_ip"].as_str() == Some(ip.to_string().as_str()) {
        return Ok(json!({"ok":true,"ip":ip,"skipped":true}));
    }
    let endpoint = Url::parse(&format!("{base}?m=provincewhitelist&hosting_id={id}"))
        .map_err(|_| "地址无效")?;
    let payload = json!({"api":1,"api_action":"add_whitelist","ip":ip});
    let (status, body) = request(
        &endpoint,
        Method::POST,
        &[("X-API-Key", key), ("Content-Type", "application/json")],
        payload.to_string().into_bytes(),
        false,
        65536,
        Duration::from_secs(12),
    )
    .await
    .map_err(|_| "无法直连 Mkcloud")?;
    parse_reply(status, &body, ip)
}

// Response messages can echo credentials. Only expose a validated previous CIDR.
fn parse_reply(status: u16, body: &[u8], ip: Ipv4Addr) -> Result<Value, &'static str> {
    match status {
        200 => (),
        401 | 403 => return Err("请检查 API Key 和产品编号"),
        429 => return Err("请求过于频繁，请稍后重试"),
        _ => return Err("Mkcloud 请求失败"),
    }
    let reply: Value = serde_json::from_slice(body).map_err(|_| "Mkcloud 响应无效")?;
    if reply["code"] != 0 && reply["code"] != "0" {
        return Err("添加失败，请检查产品编号、API 开关和密钥");
    }
    let removed = reply["removed_ip"]
        .as_str()
        .or_else(|| reply["data"]["removed_ip"].as_str())
        .filter(|v| {
            let (addr, mask) = v.split_once('/').unwrap_or((v, "32"));
            addr.parse::<Ipv4Addr>().is_ok() && mask.parse::<u8>().is_ok_and(|prefix| prefix <= 32)
        });
    Ok(json!({"ok":true,"ip":ip,"removed_ip":removed}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[tokio::test]
    async fn mkcloud_only_talks_to_product_with_key() {
        let mock = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let base = format!("http://{}", mock.local_addr().unwrap());
        let worker = tokio::spawn(async move {
            for step in 0..2 {
                let mut input = BufReader::new(mock.accept().await.unwrap().0);
                let mut line = String::new();
                input.read_line(&mut line).await.unwrap();
                let mut len = 0;
                let mut headers = String::new();
                loop {
                    let mut h = String::new();
                    input.read_line(&mut h).await.unwrap();
                    if h.trim().is_empty() {
                        break;
                    }
                    let h = h.to_ascii_lowercase();
                    if let Some(n) = h.strip_prefix("content-length:") {
                        len = n.trim().parse::<usize>().unwrap();
                    }
                    headers.push_str(&h);
                }
                let response = if step == 0 {
                    assert!(line.starts_with("GET /exit "));
                    assert!(!headers.contains("api-key"));
                    "8.8.8.8"
                } else {
                    assert!(line.starts_with("POST /index.php?m=provincewhitelist&hosting_id=123 "));
                    assert!(headers.contains("x-api-key: pwl_test1234"));
                    let mut b = vec![0; len];
                    input.read_exact(&mut b).await.unwrap();
                    assert_eq!(
                        serde_json::from_slice::<Value>(&b).unwrap(),
                        json!({"api":1,"api_action":"add_whitelist","ip":"8.8.8.8"})
                    );
                    r#"{"code":0,"data":{"removed_ip":"1.1.1.1/32"}}"#
                };
                input
                    .into_inner()
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            response.len(),
                            response
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        let reply = run(
            &json!({"hosting_id":"123","key":"pwl_test1234"}),
            &format!("{base}/index.php"),
            &[&format!("{base}/exit")],
        )
        .await
        .unwrap();
        assert_eq!(
            reply,
            json!({"ok":true,"ip":"8.8.8.8","removed_ip":"1.1.1.1/32"})
        );
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn mkcloud_rejects_bad_input_redirects_and_untrusted_bodies() {
        for (id, key) in [
            ("2&x=9", "pwl_test1234"),
            ("0", "pwl_test1234"),
            ("1", "pwl_test1234\r\nHeader: bad"),
        ] {
            assert_eq!(
                action(&json!({"hosting_id":id,"key":key})).await["ok"],
                false
            );
        }
        let ip = Ipv4Addr::new(8, 8, 8, 8);
        for (status, body) in [
            (302, "{\"code\":0}"),
            (401, "{}"),
            (200, "{}"),
            (200, "{\"code\":1,\"msg\":\"pwl_test1234\"}"),
        ] {
            assert!(!parse_reply(status, body.as_bytes(), ip)
                .unwrap_err()
                .contains("pwl_"));
        }
    }
}
