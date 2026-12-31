//! Mihomo-compatible controller subset. Replies are built from public fields,
//! never the raw profile, provider URLs or proxy credentials.
use super::{Live, State};
use crate::{control, observe};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, server::conn::http1, service::service_fn, Request, Response, StatusCode as Code,
};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value as V};
use std::{convert::Infallible, io, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};

pub(super) type Reply = Response<Full<Bytes>>;
type Result<T> = std::result::Result<T, Code>;

fn json_reply(code: Code, v: V) -> Reply {
    let data = if code == Code::NO_CONTENT {
        Bytes::new()
    } else {
        Bytes::from(v.to_string())
    };
    Response::builder()
        .status(code)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("Cache-Control", "no-store")
        .body(Full::new(data))
        .unwrap()
}
fn error(code: Code) -> Reply {
    json_reply(
        code,
        json!({"message":code.canonical_reason().unwrap_or("error")}),
    )
}
fn public(live: &Live) -> V {
    let mut out = json!({"mode":"rule","log-level":"warning","allow-lan":false,
        "mixed-port":live.settings.mixed,"tproxy-port":live.settings.tproxy,"routing-mark":live.settings.mark,
        "port":0,"socks-port":0,"redir-port":0,"bind-address":"*","tun":{"enable":false},
        "dns":{"enable":live.settings.dns.is_some(),"listen":live.settings.dns.map(|a|a.to_string())}});
    for k in [
        "port",
        "socks-port",
        "mode",
        "log-level",
        "allow-lan",
        "bind-address",
        "ipv6",
        "tcp-concurrent",
        "unified-delay",
    ] {
        if let Some(v) = live.raw.get(k) {
            out[k] = v.clone()
        }
    }
    out
}
fn authorized(headers: &http::HeaderMap, secret: &str) -> bool {
    if secret.is_empty() {
        return true;
    }
    headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|s| bool::from(s.as_bytes().ct_eq(secret.as_bytes())))
}
pub(super) fn connections() -> V {
    let mut v = observe::connections();
    let traffic = observe::traffic(false, false);
    v["uploadTotal"] = traffic["up"].clone();
    v["downloadTotal"] = traffic["down"].clone();
    v["memory"] = memory()["inuse"].clone();
    v
}
pub(super) fn memory() -> V {
    let used = control::dispatch("getMemory", &V::Null)
        .ok()
        .and_then(|s| s.as_str()?.parse::<u64>().ok())
        .unwrap_or(0);
    json!({"inuse":used,"oslimit":0})
}
fn proxies() -> Result<V> {
    let mut nodes =
        control::dispatch("getProxies", &V::Null).map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    if let Some(map) = nodes.as_object_mut() {
        for (_, node) in map.iter_mut() {
            node["alive"] = json!(node["type"] != "Unavailable");
            node["history"] = json!([]);
        }
    }
    Ok(nodes)
}
fn rules(raw: &V) -> V {
    let mut rules = Vec::new();
    for s in raw["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(V::as_str)
    {
        let mut parts: Vec<_> = s.split(',').map(str::trim).collect();
        if parts.last() == Some(&"no-resolve") {
            parts.pop();
        }
        if parts.len() < 2 {
            continue;
        }
        let proxy = parts.pop().unwrap();
        rules.push(json!({"type":parts[0],"payload":parts[1..].join(","),"proxy":proxy}));
    }
    json!({"rules":rules})
}
fn providers(kind: &str) -> Result<V> {
    let data =
        control::dispatch("getExternalProviders", &V::Null).map_err(|_| Code::BAD_REQUEST)?;
    let items: Vec<V> = serde_json::from_str(data.as_str().unwrap_or(""))
        .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    let mut map = json!({});
    for item in items {
        if item["type"] != kind {
            continue;
        }
        let name = item["name"].as_str().ok_or(Code::INTERNAL_SERVER_ERROR)?;
        let mut entry = json!({"name":name,"type":kind,"vehicleType":item["vehicle-type"],"updatedAt":item["update-at"],"ruleCount":item["count"]});
        if kind == "Proxy" {
            let names: Vec<_> = item["proxies"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().or_else(|| v["name"].as_str()))
                .map(|name| json!({"name":name}))
                .collect();
            entry["proxies"] = json!(names);
        }
        map[name] = entry;
    }
    Ok(map)
}
fn route(state: &State, method: &str, parts: &[&str], body: V) -> Result<V> {
    let bad = |_: io::Error| Code::BAD_REQUEST;
    let lock = || state.lock().map_err(|_| Code::INTERNAL_SERVER_ERROR);
    Ok(match (method, parts) {
        ("GET", []) => json!({"hello":"meowx-core"}),
        ("GET", ["version"]) => {
            json!({"version":env!("CARGO_PKG_VERSION"),"meta":true,"premium":false,"name":"meowx-core"})
        }
        ("GET", ["configs"]) => public(&*lock()?),
        ("PATCH", ["configs"]) => {
            lock()?.reload(Some(body)).map_err(bad)?;
            V::Null
        }
        ("PUT", ["configs"]) => {
            let mut live = lock()?;
            if let Some(p) = body.get("path") {
                if !p.is_string()
                    || (p != ""
                        && p.as_str().map(std::path::Path::new) != Some(live.args.path.as_path()))
                {
                    return Err(Code::FORBIDDEN);
                }
            }
            if body.get("payload").is_some() {
                return Err(Code::BAD_REQUEST);
            }
            live.reload(None).map_err(bad)?;
            V::Null
        }
        ("GET", ["group"]) => {
            let groups: Vec<_> = proxies()?
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .filter(|n| n["all"].is_array())
                .cloned()
                .collect();
            json!({"proxies":groups})
        }
        ("GET", ["group", name]) => proxies()?
            .get(*name)
            .filter(|n| n["all"].is_array())
            .cloned()
            .ok_or(Code::NOT_FOUND)?,
        ("GET", ["proxies"]) => json!({"proxies":proxies()?}),
        ("GET", ["proxies", name]) => proxies()?.get(*name).cloned().ok_or(Code::NOT_FOUND)?,
        ("PUT", ["proxies", name]) => {
            let member = body["name"].as_str().ok_or(Code::BAD_REQUEST)?;
            lock()?.select(name, member).map_err(bad)?;
            V::Null
        }
        ("DELETE", ["proxies", name]) => {
            lock()?.select(name, "").map_err(bad)?;
            V::Null
        }
        ("GET", ["rules"]) => rules(&lock()?.raw),
        ("GET", ["connections"]) => connections(),
        ("DELETE", ["connections"]) => {
            observe::close(None);
            V::Null
        }
        ("DELETE", ["connections", id]) => {
            if !observe::close(Some(id.parse().map_err(|_| Code::BAD_REQUEST)?)) {
                return Err(Code::NOT_FOUND);
            }
            V::Null
        }
        ("GET", ["memory"]) => memory(),
        ("GET", ["traffic"]) => observe::traffic(false, true),
        ("POST", ["cache", val, "flush"]) if matches!(*val, "dns" | "fakeip") => {
            control::dispatch(
                if *val == "dns" {
                    "flushDnsCache"
                } else {
                    "flushFakeIP"
                },
                &V::Null,
            )
            .map_err(bad)?;
            V::Null
        }
        (_, ["providers", family, rest @ ..]) => {
            let kind = match *family {
                "proxies" => "Proxy",
                "rules" => "Rule",
                _ => return Err(Code::NOT_FOUND),
            };
            match (method, rest) {
                ("GET", []) => json!({"providers":providers(kind)?}),
                ("GET", [name]) => providers(kind)?
                    .get(*name)
                    .cloned()
                    .ok_or(Code::NOT_FOUND)?,
                ("PUT", [name]) => {
                    control::dispatch("updateExternalProvider", &json!({"name":name,"type":kind}))
                        .map_err(bad)?;
                    V::Null
                }
                _ => return Err(Code::NOT_FOUND),
            }
        }
        _ => return Err(Code::NOT_FOUND),
    })
}

async fn query(uri: &http::Uri) -> Result<Reply> {
    let args = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .collect::<std::collections::HashMap<_, _>>();
    let name = args
        .get("name")
        .filter(|v| v.len() <= 253)
        .ok_or(Code::BAD_REQUEST)?;
    let kind = args.get("type").map_or("A", |v| v.as_ref()).to_uppercase();
    let record = kind
        .parse::<hickory_proto::rr::RecordType>()
        .map_err(|_| Code::BAD_REQUEST)?;
    let q = crate::dns::build_query(name, record.into()).ok_or(Code::BAD_REQUEST)?;
    let cfg = control::config().ok_or(Code::SERVICE_UNAVAILABLE)?;
    let bytes = timeout(
        Duration::from_secs(10),
        crate::dns::lookup(&cfg, &q, &super::SystemNet),
    )
    .await
    .map_err(|_| Code::GATEWAY_TIMEOUT)?
    .map_err(|_| Code::BAD_GATEWAY)?;
    let msg = hickory_proto::op::Message::from_vec(&bytes).map_err(|_| Code::BAD_GATEWAY)?;
    let answers:Vec<_>=msg.answers.iter().map(|r|json!({"name":r.name.to_string(),"type":u16::from(r.record_type()),"TTL":r.ttl,"data":r.data.to_string()})).collect();
    Ok(json_reply(
        Code::OK,
        json!({"Status":bytes[3]&15,"Question":[{"name":name,"type":u16::from(record)}],"Answer":answers}),
    ))
}

async fn request(
    req: Request<Incoming>,
    state: State,
    secret: Arc<str>,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Reply> {
    let upgrade = req
        .headers()
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if !authorized(req.headers(), &secret)
        && !(upgrade
            && url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
                .any(|(k, v)| k == "token" && bool::from(v.as_bytes().ct_eq(secret.as_bytes()))))
    {
        return Err(Code::UNAUTHORIZED);
    }
    if upgrade {
        return super::feed::upgrade(req, permit);
    }
    if req.method() == http::Method::GET && req.uri().path() == "/dns/query" {
        return query(req.uri()).await;
    }
    let (head, body) = req.into_parts();
    let parts = head
        .uri
        .path()
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8()
                .map(|v| v.into_owned())
                .map_err(|_| Code::BAD_REQUEST)
        })
        .collect::<Result<Vec<_>>>()?;
    if head.method == http::Method::GET
        && parts.len() == 3
        && parts[0] == "proxies"
        && parts[2] == "delay"
    {
        let params = url::form_urlencoded::parse(head.uri.query().unwrap_or("").as_bytes())
            .collect::<std::collections::HashMap<_, _>>();
        let url = params.get("url").ok_or(Code::BAD_REQUEST)?;
        let ms = params
            .get("timeout")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(5000)
            .clamp(100, 30000);
        let cfg = control::config().ok_or(Code::SERVICE_UNAVAILABLE)?;
        let target = cfg.target(&parts[1]).ok_or(Code::NOT_FOUND)?;
        let delay = control::test_delay(
            cfg,
            target,
            &parts[1],
            url,
            "url",
            Duration::from_millis(ms),
        )
        .await;
        if delay < 0 {
            return Err(Code::GATEWAY_TIMEOUT);
        }
        return Ok(json_reply(Code::OK, json!({"delay":delay})));
    }
    let bytes = Limited::new(body, 65536)
        .collect()
        .await
        .map_err(|_| Code::PAYLOAD_TOO_LARGE)?
        .to_bytes();
    let body = if bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&bytes).map_err(|_| Code::BAD_REQUEST)?
    };
    let value = tokio::task::spawn_blocking(move || {
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        route(&state, head.method.as_str(), &parts, body)
    })
    .await
    .map_err(|_| Code::INTERNAL_SERVER_ERROR)??;
    Ok(json_reply(
        if value.is_null() {
            Code::NO_CONTENT
        } else {
            Code::OK
        },
        value,
    ))
}

pub(super) async fn serve(listener: TcpListener, state: State, secret: String) -> io::Result<()> {
    let secret: Arc<str> = secret.into();
    let limit = Arc::new(Semaphore::new(64));
    loop {
        let permit = limit.clone().acquire_owned().await.unwrap();
        let (stream, peer) = super::accept(&listener).await?;
        if secret.trim().is_empty() && !peer.ip().to_canonical().is_loopback() {
            continue;
        }
        let (state, secret) = (state.clone(), secret.clone());
        tokio::spawn(async move {
            let permit = Arc::new(permit);
            let service = service_fn(move |req| {
                let (state, secret, permit) = (state.clone(), secret.clone(), permit.clone());
                async move {
                    Ok::<_, Infallible>(
                        request(req, state, secret, permit)
                            .await
                            .unwrap_or_else(error),
                    )
                }
            });
            let _ = timeout(
                Duration::from_secs(60),
                http1::Builder::new()
                    .max_buf_size(32768)
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades(),
            )
            .await;
        });
    }
}
