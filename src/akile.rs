use crate::{config::invalid, firewall::request};
use futures_util::{stream, StreamExt};
use http::Method;
use regex::Regex;
use serde_json::{json, Value};
use std::{io, net::Ipv4Addr, sync::LazyLock, time::Duration};
use url::Url;
const API: &str = "https://cdnapi.akile.ai/api/open";
#[cfg(test)]
#[path = "akile_tests.rs"]
mod tests;
const EXIT: [&str; 2] = ["http://ip.3322.net/", "http://myip.ipip.net/"];
static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"ak_[A-Za-z0-9_-]{8,200}").unwrap());
static IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}").unwrap());
fn clean(s: &str) -> String {
    KEY.replace_all(s, |cap: &regex::Captures<'_>| {
        let s = &cap[0];
        format!("ak_••••{}", &s[s.len() - 4..])
    })
    .chars()
    .take(200)
    .collect()
}
fn integer(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.parse().ok())
}
fn public(s: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = s.parse().ok()?;
    let [a, b, _, _] = ip.octets();
    if a == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
    {
        None
    } else {
        Some(ip)
    }
}
pub(crate) async fn exit_ip(endpoints: &[&str]) -> Option<Ipv4Addr> {
    let probes = stream::iter(endpoints.iter().enumerate())
        .map(|(i, raw)| async move {
            let url = Url::parse(raw).ok()?;
            let (s, b) = request(
                &url,
                Method::GET,
                &[],
                vec![],
                false,
                4096,
                Duration::from_secs(5),
            )
            .await
            .ok()?;
            if !(200..300).contains(&s) {
                return None;
            }
            let body = std::str::from_utf8(&b).ok()?.trim();
            public(if i == 0 {
                body
            } else {
                IPV4.find(body)?.as_str()
            })
        })
        .buffer_unordered(2);
    tokio::pin!(probes);
    while let Some(ip) = probes.next().await {
        if ip.is_some() {
            return ip;
        }
    }
    None
}
fn rule_list(top: &Value) -> Option<&[Value]> {
    if let Some(data) = top.get("data") {
        if data.is_null() {
            return Some(&[]);
        }
    }
    [
        top,
        &top["data"],
        &top["data"]["items"],
        &top["data"]["list"],
        &top["data"]["rules"],
        &top["rules"],
        &top["items"],
    ]
    .into_iter()
    .find_map(|v| v.as_array().map(Vec::as_slice))
}
async fn api(base: &str, path: &str, key: &str, payload: Option<Value>) -> Result<Value, Value> {
    let url = Url::parse(&format!("{base}/{path}"))
        .map_err(|_| json!({"kind":"failed","error":"无效的服务地址"}))?;
    let (method, data) = payload.map_or((Method::GET, vec![]), |v| {
        (Method::PUT, v.to_string().into_bytes())
    });
    let (status, body) = request(
        &url,
        method,
        &[
            ("x-api-key", key),
            ("accept", "application/json"),
            ("user-agent", "MeowX"),
            ("content-type", "application/json"),
        ],
        data,
        false,
        256 << 10,
        Duration::from_secs(10),
    )
    .await
    .map_err(|e| json!({"kind":"failed","error":clean(&e.to_string())}))?;
    let doc: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if (200..300).contains(&status) {
        return Ok(doc);
    }
    let (kind, msg) = match status {
        401 | 403 => ("invalid_key", "API Key 无效或已删除".to_owned()),
        404 => ("not_found", "规则不存在".to_owned()),
        429 => ("rate_limited", "请求太频繁，稍后自动重试".to_owned()),
        _ => (
            "failed",
            [
                &doc["error"],
                &doc["error"]["message"],
                &doc["message"],
                &doc["msg"],
                &doc["detail"],
            ]
            .into_iter()
            .filter_map(Value::as_str)
            .find(|s| !s.trim().is_empty())
            .map(clean)
            .unwrap_or_else(|| format!("HTTP {status}")),
        ),
    };
    Err(json!({"kind":kind,"error":msg}))
}
async fn rules(base: &str, key: &str, port: u16) -> Value {
    let doc = match api(base, &format!("rules?listen_port={port}"), key, None).await {
        Ok(doc) => doc,
        Err(mut e) => {
            e["rules"] = json!([]);
            return e;
        }
    };
    let Some(rows) = rule_list(&doc) else {
        return json!({"rules":[],"kind":"failed","error":"应答无法解析"});
    };
    let out:Vec<_>=rows.iter().filter_map(|r|{
        let id=integer(&r["id"])?;
        if !r["listen_port"].is_null()&&integer(&r["listen_port"])!=Some(i64::from(port)){return None;}
        let summary=["name","remark","note","description","node_name","target"].into_iter().filter_map(|k|r[k].as_str()).map(str::trim).find(|s|!s.is_empty()).unwrap_or("");
        let node=r["node_id"].as_str().map(str::to_owned).or_else(||integer(&r["node_id"]).map(|v|v.to_string())).unwrap_or_default();
        Some(json!({"id":id,"entry_whitelist":clean(r["entry_whitelist"].as_str().unwrap_or("").trim()),"summary":clean(summary),"node_id":clean(&node),"listen_port":integer(&r["listen_port"])}))
    }).collect();
    json!({"rules":out})
}
fn applied(doc: Value, id: i64, ip: &str) -> Result<Value, Value> {
    let data = &doc["data"];
    if integer(&data["id"]) != Some(id) {
        return Err(json!({"kind":"failed","error":"应答无法解析"}));
    }
    let current = data["entry_whitelist"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(ip)
        .trim()
        .trim_end_matches("/32");
    let previous = data["previous"]
        .as_str()
        .unwrap_or("")
        .trim()
        .trim_end_matches("/32");
    let changed = data["changed"].as_bool().unwrap_or(current != previous);
    Ok(
        json!({"kind":if changed{"updated"}else{"unchanged"},"ok":true,"ip":clean(current),"previous":clean(previous)}),
    )
}
pub async fn action(arg: &Value) -> io::Result<Value> {
    run(arg, API, &EXIT).await
}
async fn run(arg: &Value, base: &str, exits: &[&str]) -> io::Result<Value> {
    let op = arg["op"].as_str().unwrap_or("");
    if !matches!(op, "rules" | "report") {
        return Err(invalid("未知的 Akile 操作"));
    }
    let key = arg["key"].as_str().unwrap_or("");
    if !KEY.find(key).is_some_and(|m| m.as_str() == key) {
        return Ok(if op == "rules" {
            json!({"rules":[],"kind":"failed","error":"API Key 格式无效"})
        } else {
            json!({"results":[],"error":"API Key 格式无效"})
        });
    }
    if op == "rules" {
        let port = integer(&arg["port"])
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0);
        return Ok(match port {
            Some(p) => rules(base, key, p).await,
            None => json!({"rules":[],"kind":"failed","error":"端口无效"}),
        });
    }
    let nodes: Vec<_> = arg["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .take(20)
        .collect();
    if nodes.is_empty() {
        return Ok(json!({"results":[]}));
    }
    let Some(ip) = exit_ip(exits).await else {
        let rows:Vec<_>=nodes.iter().map(|n|json!({"rule_id":n["rule_id"],"ok":false,"kind":"failed","error":"查不到本机直连出口 IPv4"})).collect();
        return Ok(json!({"results":rows,"ip_error":"查不到本机直连出口 IPv4"}));
    };
    let ip = ip.to_string();
    let mut results = Vec::new();
    let mut abort: Option<Value> = None;
    for node in nodes {
        let id = integer(&node["rule_id"]).unwrap_or(0);
        let mut result = if arg["timer"] == true && node["skip_ip"].as_str() == Some(&ip) {
            json!({"ok":true,"kind":"skipped","ip":ip})
        } else if let Some(e) = &abort {
            e.clone()
        } else if id <= 0 {
            json!({"ok":false,"kind":"failed","error":"规则 ID 无效"})
        } else {
            match api(
                base,
                &format!("rules/{id}/entry-whitelist"),
                key,
                Some(json!({"entry_whitelist":ip})),
            )
            .await
            .and_then(|doc| applied(doc, id, &ip))
            {
                Ok(v) => v,
                Err(mut e) => {
                    e["ok"] = json!(false);
                    e["ip"] = json!(ip);
                    if matches!(e["kind"].as_str(), Some("invalid_key" | "rate_limited")) {
                        abort = Some(e.clone());
                    }
                    e
                }
            }
        };
        result["rule_id"] = json!(id);
        results.push(result);
    }
    Ok(json!({"ip":ip,"results":results}))
}
