use crate::config::invalid;
use base64::{engine::general_purpose as b64, Engine};
use regex::{Regex, RegexSet};
use serde_json::{json, Value as V};
use std::io;
fn base64_text(v: &str) -> Option<String> {
    let clean = v.split_whitespace().collect::<String>();
    [
        &b64::STANDARD,
        &b64::STANDARD_NO_PAD,
        &b64::URL_SAFE,
        &b64::URL_SAFE_NO_PAD,
    ]
    .iter()
    .find_map(|e| String::from_utf8(e.decode(&clean).ok()?).ok())
}
fn unescape(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}
fn alpn(s: &str) -> V {
    json!(s
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>())
}
fn share_transport(
    n: &mut V,
    net: &str,
    path: Option<&str>,
    host: Option<&str>,
    service: Option<&str>,
    mode: Option<&str>,
) {
    let net = net.to_ascii_lowercase();
    let name = match net.as_str() {
        "splithttp" => "xhttp",
        s => s,
    };
    n["network"] = json!(name);
    match name {
        "ws" | "httpupgrade" => {
            if let Some(v) = path {
                n["ws-opts"]["path"] = json!(v)
            }
            if let Some(v) = host {
                n["ws-opts"]["headers"]["Host"] = json!(v)
            }
        }
        "grpc" => {
            if let Some(v) = service.or(path) {
                n["grpc-opts"]["grpc-service-name"] = json!(v)
            }
        }
        "xhttp" => {
            for (k, v) in [("path", path), ("host", host), ("mode", mode)] {
                if let Some(v) = v {
                    n["xhttp-opts"][k] = json!(v)
                }
            }
        }
        _ => {}
    }
}
/// hysteria2 / xwan 链接的端口可以写成「443,20000-30000」（端口跳跃），标准的 URL 不行：取出整个列表，链接里只留第一个
fn take_ports(link: &mut String) -> Option<String> {
    let (scheme, rest) = link.split_once("://")?;
    if !matches!(scheme, "hy2" | "hysteria2" | "xwan") {
        return None;
    }
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let (host, ports) = authority.rsplit_once(':')?;
    if !ports
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b',' | b'-'))
    {
        return None;
    }
    let first = ports.find([',', '-']).filter(|n| *n > 0)?;
    let start = scheme.len() + 3 + host.len() + 1;
    let ports = ports.to_owned();
    link.replace_range(start + first..start + ports.len(), "");
    Some(ports)
}
fn share_link(line: &str) -> Option<V> {
    if let Some(text) = line.strip_prefix("vmess://") {
        let v: V = serde_json::from_str(&base64_text(text)?).ok()?;
        let mut n = json!({"type":"vmess","name":v["ps"],"server":v["add"],"port":v["port"].as_u64().or_else(||v["port"].as_str()?.parse().ok())?,"uuid":v["id"],"cipher":v["scy"].as_str().unwrap_or("auto")});
        if n["name"].as_str().is_none_or(str::is_empty) {
            n["name"] = json!(format!("{}:{}", n["server"].as_str()?, n["port"]));
        }
        if let Some(aid) = v.get("aid") {
            n["alterId"] = aid
                .as_str()
                .and_then(|s| s.parse::<u16>().ok())
                .map(V::from)
                .unwrap_or_else(|| aid.clone());
        }
        if let Some(net) = v["net"].as_str().filter(|s| !s.is_empty()) {
            share_transport(
                &mut n,
                net,
                v["path"].as_str(),
                v["host"].as_str(),
                None,
                v["mode"].as_str(),
            );
        }
        if let Some(list) = v["alpn"].as_str() {
            n["alpn"] = alpn(list);
        }
        if v["allowInsecure"] == true
            || v["allowInsecure"] == 1
            || v["allowInsecure"]
                .as_str()
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        {
            n["skip-cert-verify"] = json!(true);
        }
        if v["tls"]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case("tls"))
        {
            n["tls"] = json!(true);
            if let Some(sni) = v["sni"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| v["host"].as_str().filter(|s| !s.is_empty()))
            {
                n["servername"] = json!(sni)
            }
        }
        if let Some(fp) = v["fp"].as_str().filter(|v| !v.is_empty()) {
            n["client-fingerprint"] = json!(fp);
        }
        return Some(n);
    }
    let mut input = line.to_owned();
    if let Some(rest) = line.strip_prefix("ss://") {
        let (authority, name) = rest.split_once('#').unwrap_or((rest, ""));
        if !authority.contains('@') {
            let decoded = base64_text(authority.trim_end_matches('/'))?;
            let (auth, host) = decoded.rsplit_once('@')?;
            let enc = b64::URL_SAFE_NO_PAD.encode(auth);
            input = format!("ss://{enc}@{host}#{name}")
        }
    }
    let ports = take_ports(&mut input);
    let u = url::Url::parse(&input).ok()?;
    let kind = match u.scheme() {
        "hy2" => "hysteria2",
        "https" => "http",
        "socks" => "socks5",
        k => k,
    };
    // 这两种的选项一样
    let quic = matches!(kind, "hysteria2" | "xwan");
    let port = u.port_or_known_default().or(match kind {
        "trojan" | "anytls" | "vless" | "hysteria2" | "xwan" => Some(443),
        "socks5" => Some(1080),
        _ => None,
    })?;
    let host = u.host_str()?.trim_matches(['[', ']']);
    let mut n = json!({"type":kind,"server":host,"port":port,"name":u.fragment().map(unescape).filter(|v|!v.is_empty()).unwrap_or_else(||format!("{host}:{port}"))});
    let user = unescape(u.username());
    let password = u.password().map(unescape);
    match kind {
        "ss" => {
            let cred = if let Some(pass) = password {
                format!("{user}:{pass}")
            } else {
                base64_text(&user)?
            };
            let (cipher, p) = cred.split_once(':')?;
            n["cipher"] = json!(cipher);
            n["password"] = json!(p)
        }
        "vless" => n["uuid"] = json!(user),
        "hysteria2" | "xwan" | "trojan" | "anytls" => {
            n["password"] = json!(if let Some(p) = password {
                format!("{user}:{p}")
            } else {
                user
            })
        }
        "http" | "socks5" => {
            if !user.is_empty() {
                n["username"] = json!(user);
                n["password"] = json!(password.unwrap_or_default())
            }
            if u.scheme() == "https" {
                n["tls"] = json!(true)
            }
        }
        _ => return None,
    }
    if let Some(ports) = ports {
        n["ports"] = json!(ports);
    }
    for (key, value) in u.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "sni" | "peer" | "servername" => n["servername"] = json!(value),
            "fp" if matches!(kind, "vless" | "trojan" | "anytls") && !value.is_empty() => {
                n["client-fingerprint"] = json!(value)
            }
            "type" if matches!(kind, "vless" | "trojan") && !value.is_empty() => {
                n["network"] = json!(value.to_ascii_lowercase())
            }
            "security" if value.eq_ignore_ascii_case("reality") => {
                n["tls"] = json!(true);
                if n["reality-opts"].is_null() {
                    n["reality-opts"] = json!({});
                }
            }
            "security" if value.eq_ignore_ascii_case("tls") => n["tls"] = json!(true),
            "security" if !value.is_empty() && !value.eq_ignore_ascii_case("none") => {
                n["security"] = json!(value)
            }
            "flow" if kind == "vless" && !value.is_empty() => n["flow"] = json!(value),
            "encryption"
                if kind == "vless" && !value.eq_ignore_ascii_case("none") && !value.is_empty() =>
            {
                n["encryption"] = json!(value)
            }
            "packetencoding" | "packet-encoding" if kind == "vless" && !value.is_empty() => {
                n["packet-encoding"] = json!(value)
            }
            "pinsha256" | "fingerprint" | "tls-fingerprint" if !value.is_empty() => {
                n["fingerprint"] = json!(value)
            }
            "obfs" if quic && !value.eq_ignore_ascii_case("none") && !value.is_empty() => {
                n["obfs"] = json!(value)
            }
            "obfs-password" if quic && !value.is_empty() => n["obfs-password"] = json!(value),
            "mport" if quic => {
                if let Ok(port) = value.parse::<u16>() {
                    n["port"] = json!(port);
                } else {
                    n["ports"] = json!(value);
                }
            }
            "up" | "upmbps" if quic && !value.is_empty() => n["up"] = json!(value),
            "down" | "downmbps" if quic && !value.is_empty() => n["down"] = json!(value),
            "support-x25519mlkem768"
                if u.query_pairs()
                    .any(|(key, value)| key == "pbk" && !value.is_empty()) =>
            {
                match value.to_ascii_lowercase().as_str() {
                    "1" | "true" => n["reality-opts"]["support-x25519mlkem768"] = json!(true),
                    "0" | "false" => n["reality-opts"]["support-x25519mlkem768"] = json!(false),
                    _ => {}
                }
            }
            "pbk" => n["reality-opts"]["public-key"] = json!(value),
            "sid" => n["reality-opts"]["short-id"] = json!(value),
            "alpn" => n["alpn"] = alpn(&value),
            "allowinsecure" | "insecure" | "skip-cert-verify"
                if value == "1" || value.eq_ignore_ascii_case("true") =>
            {
                n["skip-cert-verify"] = json!(true)
            }
            "plugin" if !value.is_empty() => n["plugin"] = json!(value),
            _ => {}
        }
    }
    if let Some(net) = n["network"].as_str().map(str::to_owned) {
        let q: std::collections::HashMap<_, _> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| q.get(k).map(String::as_str).filter(|s| !s.is_empty());
        share_transport(
            &mut n,
            &net,
            get("path"),
            get("host"),
            get("servicename"),
            get("mode"),
        );
        if net.eq_ignore_ascii_case("httpupgrade") && get("ed").is_some_and(|v| v == "true" || v.parse::<usize>().is_ok_and(|n| n>0)) {
            n["ws-opts"]["v2ray-http-upgrade-fast-open"] = json!(true);
        }
    }
    Some(n)
}
pub struct Nodes {
    pub declared: Vec<V>,
    pub usable: Vec<String>,
}
pub fn decode(cfg: &V, data: Option<&[u8]>) -> io::Result<Nodes> {
    let from_file = data.is_some();
    let nodes = if let Some(bytes) = data {
        let body = std::str::from_utf8(bytes)
            .map_err(|_| invalid("invalid node provider text"))?
            .trim_start_matches('\u{feff}')
            .trim();
        if let Some(list) = crate::control::yaml(body.as_bytes())
            .ok()
            .and_then(|v| v["proxies"].as_array().cloned())
        {
            list
        } else {
            let plain = if body.contains("://") {
                body.to_owned()
            } else {
                base64_text(body).unwrap_or_default()
            };
            plain.lines().filter_map(|l| share_link(l.trim())).collect()
        }
    } else {
        cfg["payload"]
            .as_array()
            .cloned()
            .ok_or(invalid("inline node provider requires payload"))?
    };
    let mut declared = Vec::new();
    let mut usable = Vec::new();
    for mut node in nodes {
        crate::config::Proxy::normalize(&mut node);
        let Some(name) = node["name"].as_str().filter(|n| !n.is_empty()) else {
            continue;
        };
        if crate::config::Proxy::decode(&node, &[]).is_ok() {
            usable.push(name.to_owned());
        }
        // Overrides and profile trust roots are applied during expansion. Keep names
        // so rules pointing at an incompatible provider node can still reject it.
        declared.push(node);
    }
    if from_file && usable.is_empty() {
        return Err(invalid("provider contains no usable nodes"));
    }
    Ok(Nodes { declared, usable })
}
pub struct Filter {
    include: Option<RegexSet>,
    exclude: Option<RegexSet>,
    types: Vec<String>,
}
impl Filter {
    pub fn new(cfg: &V) -> io::Result<Self> {
        fn build(v: &V) -> io::Result<Option<RegexSet>> {
            let Some(s) = v.as_str().filter(|s| !s.is_empty()) else {
                return Ok(None);
            };
            Ok(Some(
                RegexSet::new(s.split(char::from(96)))
                    .map_err(|_| invalid("invalid provider filter"))?,
            ))
        }
        Ok(Self {
            include: build(&cfg["filter"])?,
            exclude: build(&cfg["exclude-filter"])?,
            types: cfg["exclude-type"]
                .as_str()
                .unwrap_or("")
                .split('|')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        })
    }
    pub fn accepts(&self, name: &str, kind: &V) -> bool {
        let k = match kind.as_str().unwrap_or("") {
            "ss" => "shadowsocks",
            v => v,
        };
        self.include.as_ref().is_none_or(|r| r.is_match(name))
            && !self.exclude.as_ref().is_some_and(|r| r.is_match(name))
            && !self.types.iter().any(|s| s.eq_ignore_ascii_case(k))
    }
}
pub fn apply_override(node: &mut V, cfg: &V) -> io::Result<()> {
    let mut name = node["name"].as_str().unwrap_or("").to_owned();
    for item in cfg["proxy-name"].as_array().into_iter().flatten() {
        if let (Some(pattern), Some(value)) = (item["pattern"].as_str(), item["target"].as_str()) {
            name = Regex::new(pattern)
                .map_err(|_| invalid("invalid node rename pattern"))?
                .replace_all(&name, value)
                .into_owned()
        }
    }
    node["name"] = json!(format!(
        "{}{}{}",
        cfg["additional-prefix"].as_str().unwrap_or(""),
        name,
        cfg["additional-suffix"].as_str().unwrap_or("")
    ));
    if let Some(dialer) = cfg["dialer-proxy"].as_str() {
        node["dialer-proxy"] = json!(dialer);
    }
    for key in ["skip-cert-verify", "udp"] {
        if let Some(v) = cfg[key].as_bool() {
            node[key] = json!(v)
        }
    }
    Ok(())
}
