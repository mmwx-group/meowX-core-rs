use crate::transport::Tls;
use crate::{
    providers::{Catalog, Load},
    ruleset::{Flow, Test},
};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use std::{
    collections::HashMap,
    io,
    net::{SocketAddr, SocketAddrV4},
};

/// mihomo 节点上只调本机 socket 的选项：不改变流量走哪个节点，也不涉及服务端身份校验。
/// 内核没实现它们，解析时去掉并告警，不因此禁用整个节点（同 concord）。
pub const IGNORED_NODE_KEYS: &[&str] = &["tfo", "fast-open", "mptcp", "ip-version", "interface-name", "routing-mark"];

/// 隧道当前使用的配置快照。换配置时整体替换，正在转发的连接继续用各自拿到的旧快照。
pub type Live = tokio::sync::watch::Receiver<Arc<Config>>;

#[derive(Debug)]
pub struct Diagnostic(std::borrow::Cow<'static, str>);
impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Diagnostic {}
/// 模型里没有、又不能安全忽略的节点键：涉及证书与凭据的，或会改变线路格式的。带这些键的节点仍然禁用。
/// 另外，名字以 -opts / -option / -options 结尾的未建模选项块也不忽略（它们整块改写传输方式）。
const STRICT_NODE_KEYS: &[&str] = &[
    "ca", "ca-str", "certificate", "auth", "auth-str", "token",
    // SSH 的主机密钥校验写在了别的类型的节点上
    "host-key", "host-key-algorithms",
    "protocol", "protocol-param", "obfs-param", "obfs-protocol",
];
/// 选项块里出现未建模的键时，可以到这些块里去掉它（reality-opts、ech-opts 涉及服务端身份，不在其列）
const LENIENT_BLOCKS: &[&str] = &["ws-opts", "grpc-opts", "h2-opts", "http-opts", "smux"];
/// serde 的「unknown field `x`」里的 x（只接受形如键名的内容，报错文本可能带用户数据）
fn field_in<'a>(message: &'a str, prefix: &str) -> Option<&'a str> {
    let (name, _) = message.strip_prefix(prefix)?.split_once('`')?;
    (name.len() <= 48 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        .then_some(name)
}
/// 去掉一个可以忽略的未知键；不可忽略或找不到时返回 false
fn drop_unknown_key(fields: &mut Value, key: &str) -> bool {
    if STRICT_NODE_KEYS.contains(&key) || ["-opts", "-option", "-options"].iter().any(|s| key.ends_with(s)) {
        return false;
    }
    let Some(map) = fields.as_object_mut() else { return false };
    if map.remove(key).is_some() {
        return true;
    }
    LENIENT_BLOCKS
        .iter()
        .any(|block| map.get_mut(*block).and_then(Value::as_object_mut).is_some_and(|m| m.remove(key).is_some()))
}
/// 带一条可以展示给用户的固定说明
pub(crate) fn diagnostic(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Diagnostic(msg.into()))
}
pub fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Diagnostic(msg.into()))
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Http,
    Socks5,
    Trojan,
    Anytls,
    Ss,
    Snell,
    Mieru,
    Miu,
    Naive,
    Wireguard,
    Tailscale,
    #[serde(alias = "hy2")]
    Hysteria2,
    Xwan,
    Vless,
    Vmess,
    Ssh,
}

impl Kind {
    /// 配置里的写法（type 字段），记事件、日志用
    pub fn name(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Socks5 => "socks5",
            Kind::Trojan => "trojan",
            Kind::Anytls => "anytls",
            Kind::Ss => "ss",
            Kind::Snell => "snell",
            Kind::Mieru => "mieru",
            Kind::Miu => "miu",
            Kind::Naive => "naive",
            Kind::Wireguard => "wireguard",
            Kind::Tailscale => "tailscale",
            Kind::Hysteria2 => "hysteria2",
            Kind::Xwan => "xwan",
            Kind::Vless => "vless",
            Kind::Vmess => "vmess",
            Kind::Ssh => "ssh",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    pub name: String,
    #[serde(skip)]
    pub provider_activity: Option<Arc<crate::providers_health::Activity>>,
    #[serde(rename = "type")]
    pub kind: Kind,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: u16,
    #[serde(rename = "client-fingerprint")]
    client_fingerprint: Option<String>,
    #[serde(rename = "dialer-proxy")]
    pub dialer: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    tls: Option<bool>,
    sni: Option<String>,
    servername: Option<String>,
    network: Option<String>,
    pub flow: Option<String>,
    encryption: Option<String>,
    #[serde(skip)]
    pub vless_encryption: Option<Arc<crate::vless_encryption::Plan>>,
    #[serde(rename = "smux")]
    smux_opts: Option<crate::smux::Options>,
    #[serde(skip)]
    pub smux: Option<Arc<crate::smux::Plan>>,
    #[serde(rename = "packet-encoding")]
    pub packet_encoding: Option<String>,
    #[serde(default, rename = "udp-remote-dns")]
    pub udp_remote_dns: bool,
    #[serde(rename = "ws-opts")]
    ws: Option<crate::carrier::WsOptions>,
    #[serde(rename = "http-opts")]
    http: Option<crate::http_carrier::HttpOptions>,
    #[serde(rename = "h2-opts")]
    h2: Option<crate::http_carrier::H2Options>,
    #[serde(rename = "port-range")]
    range_text: Option<String>,
    #[serde(skip)]
    port_range: Option<(u16, u16)>,
    #[serde(rename = "grpc-opts")]
    grpc: Option<crate::carrier::GrpcOptions>,
    #[serde(skip)]
    pub carrier: crate::carrier::Carrier,
    #[serde(rename = "xhttp-opts")]
    xhttp_opts: Option<Value>,
    #[serde(skip)]
    pub xhttp: Option<Arc<crate::xhttp::Plan>>,
    #[serde(rename = "fingerprint", alias = "tls-fingerprint")]
    pub(crate) pin: Option<String>,
    #[serde(rename = "transport")]
    mieru_transport: Option<String>,
    #[serde(default, rename = "skip-cert-verify")]
    pub(crate) insecure: bool,
    #[serde(default)]
    alpn: Vec<String>,
    #[serde(default, deserialize_with = "proxy_uuid")]
    pub uuid: Option<uuid::Uuid>,
    #[serde(skip)]
    pub transport: Option<Tls>,
    #[serde(rename = "reality-opts")]
    reality: Option<crate::reality::Options>,
    #[serde(rename = "ech-opts")]
    pub(crate) ech_opts: Option<crate::ech::Options>,
    #[serde(skip)]
    pub sessions: crate::anytls::Pool,
    #[serde(skip)]
    pub miu_pool: crate::miu::Pool,
    #[serde(skip)]
    pub quic: crate::hysteria2::Pool,
    #[serde(skip)]
    pub xwan: crate::xwan::Pool,
    #[serde(skip)]
    pub hy_options: crate::hysteria2::Options,
    pub cipher: Option<String>,
    pub psk: Option<String>,
    pub version: Option<u8>,
    pub mode: Option<String>,
    #[serde(skip)]
    pub snell_profile: Option<Arc<crate::snell::Profile>>,
    #[serde(default)]
    pub reuse: bool,
    #[serde(skip)]
    pub snell_pool: crate::snell::Pool,
    #[serde(rename = "alterId", default)]
    alter_id: u16,
    #[serde(skip)]
    pub ss: Option<crate::shadowsocks::Method>,
    #[serde(skip)]
    pub obfs: Option<Arc<crate::obfs::Plan>>,
    #[serde(skip)]
    pub shadow_tls: Option<Arc<crate::shadow_tls::Plan>>,
    #[serde(default)]
    pub udp: bool,
    #[serde(rename = "auth-key")]
    auth_key: Option<String>,
    #[serde(rename = "control-url")]
    control_url: Option<String>,
    hostname: Option<String>,
    ephemeral: Option<bool>,
    #[serde(rename = "state-dir")]
    state_dir: Option<String>,
    #[serde(rename = "accept-routes")]
    accept_routes: Option<bool>,
    #[serde(rename = "accept-inbound")]
    accept_inbound: Option<bool>,
    #[serde(rename = "exit-node")]
    exit_node: Option<String>,
    #[serde(rename = "exit-node-allow-lan-access")]
    allow_exit_lan: Option<bool>,
    #[serde(skip)]
    pub tailscale: Option<crate::tailscale::Node>,
    #[serde(flatten)]
    wg_opts: crate::wireguard::Options,
    #[serde(skip)]
    pub wg: Option<crate::wireguard::Peer>,
    #[serde(skip)]
    pub ssh: Option<crate::ssh::Plan>,
    #[serde(skip)]
    pub naive: Option<crate::naive::Plan>,
}
fn proxy_uuid<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<uuid::Uuid>, D::Error> {
    let Some(id) = Option::<String>::deserialize(de)? else {
        return Ok(None);
    };
    if (1..=30).contains(&id.len()) {
        // Xray maps short UTF-8 names to UUIDv5 in the nil namespace.
        let mut hash = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
        hash.update(&[0; 16]);
        hash.update(id.as_bytes());
        let digest = hash.finish();
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&digest.as_ref()[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x50;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        return Ok(Some(uuid::Uuid::from_bytes(bytes)));
    }
    let uuid = uuid::Uuid::parse_str(&id)
        .or_else(|e| {
            if (32..=36).contains(&id.len()) {
                uuid::Uuid::parse_str(&id.replace('-', ""))
            } else {
                Err(e)
            }
        })
        .map_err(|_| serde::de::Error::custom("invalid proxy UUID"))?;
    Ok(Some(uuid))
}

impl Proxy {
    /// 协议与外层，如「miu · tls · 浏览器指纹」「vless · reality」，记连接失败用
    pub fn describe(&self) -> String {
        let mut out = self.kind.name().to_owned();
        if let Some(t) = &self.transport {
            out.push_str(if t.reality.is_some() { " · reality" } else { " · tls" });
            if t.browser.is_some() {
                out.push_str(" · 浏览器指纹");
            }
        }
        out
    }
    pub fn dial_port(&self) -> io::Result<u16> {
        if let Some((lo, hi)) = self.port_range {
            return Ok(lo + crate::http_carrier::random_index(usize::from(hi - lo) + 1)? as u16);
        }
        Ok(self.port)
    }
    pub fn normalize(node: &mut Value) {
        if let Some(kind) = node["type"].as_str() {
            node["type"] = Value::String(kind.trim().to_ascii_lowercase());
        }
        if let Some(dialer) = node["dialer-proxy"].as_str() {
            node["dialer-proxy"] = if dialer.trim().is_empty() {
                Value::Null
            } else {
                Value::String(dialer.trim().into())
            };
        }
        match node["type"].as_str() {
            Some("miu") => {
                // Legacy Miu v1 metadata; v2 negotiates RAW automatically.
                let fields = node.as_object_mut().unwrap();
                fields.remove("vision");
                fields.remove("id");
            }
            Some("vless") => {
                for (key, neutral) in [("encryption", "none"), ("flow", "")] {
                    if node[key]
                        .as_str()
                        .is_some_and(|s| s.is_empty() || s == neutral)
                    {
                        node.as_object_mut().unwrap().remove(key);
                    }
                }
            }
            Some("snell") => {
                if let Some(version) = node["version"]
                    .as_str()
                    .and_then(|s| s.trim().parse::<u8>().ok())
                {
                    node["version"] = version.into();
                }
            }
            _ => {}
        }
    }

    pub fn mieru_udp(&self) -> bool {
        self.kind == Kind::Mieru
            && self
                .mieru_transport
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("UDP"))
    }
    pub fn decode(node: &Value, roots: &[String]) -> io::Result<Self> {
        Self::decode_lenient(node, roots).map(|(proxy, _)| proxy)
    }
    /// 同 decode，另外返回被忽略的键。模型里没有的键只要不涉及证书、凭据、不改变线路格式，就去掉并告警，
    /// 不再因此禁用整个节点（同 concord / meow-rs）；mihomo 新增一个调优键时不必跟着改代码。
    pub fn decode_lenient(node: &Value, roots: &[String]) -> io::Result<(Self, Vec<String>)> {
        let mut ignored = Vec::new();
        let mut fields = node.clone();
        // 妙妙屋X 主控给 AnyTLS 等节点同时下发 fingerprint 与 tls-fingerprint（同一个证书指纹）；后者是前者的别名，
        // 两个都在时 serde 报重复字段、整个节点被丢掉。有 fingerprint 时以它为准
        if let Some(map) = fields.as_object_mut() {
            if map.contains_key("fingerprint") {
                map.remove("tls-fingerprint");
            }
            for key in IGNORED_NODE_KEYS {
                if map.remove(*key).is_some() {
                    ignored.push((*key).to_owned());
                }
            }
            // 旧面板仍下发 alterId 1/2/64。服务端只要支持 AEAD（v2ray 4.28 起）就不看它，按 0 处理
            if map.get("alterId").is_some_and(|v| *v != 0) {
                map.insert("alterId".into(), Value::from(0));
                ignored.push("alterId（按 0 处理）".to_owned());
            }
        }
        let hy_options = crate::hysteria2::Options::take(&mut fields)?;
        let shadow_tls = crate::shadow_tls::Plan::take(&mut fields)?;
        let obfs = crate::obfs::Plan::take(&mut fields)?;
        // WireGuard and SSH both define private-key with different wire formats.
        let ssh = if fields["type"] == "ssh" {
            crate::ssh::Options::take(&mut fields)?
        } else {
            None
        };
        let naive = crate::naive::Options::take(&mut fields)?;
        let mut p: Self = loop {
            let err = match serde_json::from_value::<Self>(fields.clone()) {
                Ok(p) => break p,
                Err(err) => err,
            };
            // A type error may quote a password, key or identifier. Report only field names.
            let message = err.to_string();
            if let Some(key) = field_in(&message, "unknown field `") {
                if ignored.len() < 24 && drop_unknown_key(&mut fields, key) {
                    ignored.push(key.to_owned());
                    continue;
                }
            }
            for (prefix, reason) in [
                ("unknown field `", "无法识别的节点字段"),
                ("missing field `", "缺少节点字段"),
            ] {
                if let Some(name) = field_in(&message, prefix) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        Diagnostic(format!("{reason} {name}").into()),
                    ));
                }
            }
            return Err(if message.starts_with("unknown variant") {
                invalid("节点类型或选项不受支持")
            } else {
                invalid("节点字段值的类型或格式错误")
            });
        };
        p.hy_options = hy_options;
        if p.kind == Kind::Ssh {
            p.ssh = Some(crate::ssh::Plan::build(ssh, p.password.as_deref())?);
        }
        if let Some(options) = naive {
            p.naive = Some(options.build(&p, roots)?);
        }
        p.shadow_tls = shadow_tls;
        if let Some(options) = obfs {
            p.obfs = options.build(p.kind, p.port)?;
        }
        if p.port == 0 {
            if let Some(port) = p.hy_options.first_port() {
                p.port = port;
            }
        }
        if let Some(text) = p.range_text.take() {
            if p.kind != Kind::Mieru {
                return Err(invalid("port-range requires Mieru"));
            }
            p.port_range = text
                .split_once('-')
                .and_then(|(a, b)| Some((a.trim().parse().ok()?, b.trim().parse().ok()?)))
                .filter(|&(a, b)| a > 0 && a <= b);
            if p.port == 0 {
                p.port = p.port_range.ok_or(invalid("invalid Mieru port-range"))?.0;
            }
        }
        if p.kind == Kind::Tailscale {
            if !p.server.is_empty() || p.port != 0 {
                return Err(invalid("expected Tailscale node without server/port"));
            }
            let mut node = crate::tailscale::Node::new(
                p.auth_key.take(),
                p.ephemeral.unwrap_or(true),
                p.state_dir.take().unwrap_or_else(|| p.name.clone()),
                p.control_url.take(),
                p.hostname.take(),
                p.accept_routes.unwrap_or(true),
                p.exit_node.take(),
                p.allow_exit_lan.unwrap_or(false),
                roots.to_vec(),
            )?;
            node.accept_inbound =
                cfg!(any(windows, target_os = "linux")) && p.accept_inbound.unwrap_or(false);
            p.tailscale = Some(node);
        } else if p.auth_key.is_some()
            || p.control_url.is_some()
            || p.hostname.is_some()
            || p.ephemeral.is_some()
            || p.state_dir.is_some()
            || p.accept_routes.is_some()
            || p.accept_inbound.is_some()
            || p.allow_exit_lan.is_some()
            || p.exit_node.is_some()
        {
            return Err(invalid("unexpected Tailscale options"));
        }
        if p.kind == Kind::Wireguard {
            p.wg = Some(std::mem::take(&mut p.wg_opts).parse()?);
        } else if p.wg_opts != crate::wireguard::Options::default() {
            return Err(invalid("WireGuard options on other protocol"));
        }
        if let Some(mode) = p.packet_encoding.as_deref() {
            if !matches!(p.kind, Kind::Vless | Kind::Vmess) || !matches!(mode, "" | "none" | "xudp")
            {
                return Err(invalid("unsupported packet-encoding"));
            }
        }
        let tls = p.reality.is_some()
            || p.tls.unwrap_or(matches!(
                p.kind,
                Kind::Trojan | Kind::Anytls | Kind::Hysteria2 | Kind::Xwan | Kind::Miu
            ))
            || p.naive.as_ref().is_some_and(|n| n.tls());
        if matches!(
            p.kind,
            Kind::Trojan | Kind::Anytls | Kind::Hysteria2 | Kind::Xwan | Kind::Miu
        ) && !tls
        {
            return Err(invalid("this proxy requires TLS"));
        }
        if p.kind == Kind::Ss {
            if tls {
                return Err(invalid("unsupported Shadowsocks TLS wrapper"));
            }
            p.ss = Some(crate::shadowsocks::Method::new(
                p.cipher
                    .as_deref()
                    .ok_or(invalid("missing Shadowsocks cipher"))?,
                p.password
                    .as_deref()
                    .ok_or(invalid("missing Shadowsocks password"))?,
            )?);
        } else if p.kind == Kind::Vmess {
            if !matches!(
                p.cipher.as_deref(),
                None | Some(
                    "auto" | "aes-128-gcm" | "chacha20-poly1305" | "chacha20-ietf-poly1305"
                )
            ) {
                return Err(invalid("unsupported VMess cipher"));
            }
        } else if p.cipher.is_some() {
            return Err(invalid("unexpected cipher"));
        }
        if p.reuse && p.kind != Kind::Snell {
            return Err(invalid("reuse requires Snell"));
        }
        if p.kind == Kind::Snell && p.version == Some(6) {
            p.mode = Some(
                p.mode
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("default")
                    .to_ascii_lowercase(),
            );
            if p.mode.as_deref() == Some("default") {
                if let Some(psk) = &p.psk {
                    p.snell_profile = Some(Arc::new(crate::snell::Profile::new(psk)));
                }
            }
        }
        let credentials_valid = match p.kind {
            Kind::Wireguard | Kind::Tailscale => {
                !tls && p.uuid.is_none() && p.username.is_none() && p.password.is_none()
            }
            Kind::Miu => {
                tls && p.psk.as_ref().is_some_and(|s| s.trim().len() >= 16)
                    && p.uuid.is_none()
                    && p.password.is_none()
                    && p.username.is_none()
            }
            Kind::Mieru => {
                !tls && p.uuid.is_none()
                    && p.username.as_ref().is_some_and(|s| !s.is_empty())
                    && p.password.as_ref().is_some_and(|s| !s.is_empty())
                    && (p.mieru_udp()
                        || p.mieru_transport
                            .as_deref()
                            .unwrap_or("TCP")
                            .eq_ignore_ascii_case("TCP"))
            }
            Kind::Snell => {
                p.psk.as_ref().is_some_and(|k| !k.is_empty())
                    && !tls
                    && p.username.is_none()
                    && p.password.is_none()
                    && p.uuid.is_none()
                    && matches!(
                        (p.version, p.mode.as_deref()),
                        (Some(4 | 5), None)
                            | (Some(6), Some("unshaped" | "unsafe-raw" | "default"))
                    )
            }
            Kind::Http | Kind::Socks5 => {
                p.username.is_some() == p.password.is_some()
                    && p.uuid.is_none()
                    && [&p.username, &p.password]
                        .iter()
                        .all(|v| v.as_ref().is_none_or(|s| !s.is_empty() && s.len() <= 255))
            }
            Kind::Naive => p.uuid.is_none() && p.reality.is_none(),
            Kind::Ssh => {
                !tls && p.uuid.is_none() && p.username.as_ref().is_some_and(|s| !s.is_empty())
            }
            Kind::Vless | Kind::Vmess => {
                p.username.is_none() && p.password.is_none() && p.uuid.is_some()
            }
            Kind::Trojan | Kind::Anytls | Kind::Hysteria2 | Kind::Xwan | Kind::Ss => {
                p.username.is_none()
                    && p.password.as_ref().is_some_and(|s| !s.is_empty())
                    && p.uuid.is_none()
            }
        };
        let http3 = matches!(p.kind, Kind::Hysteria2 | Kind::Xwan);
        if http3 && !p.alpn.is_empty() && p.alpn != ["h3"] {
            return Err(invalid("this proxy requires h3 ALPN"));
        }
        let name = p
            .servername
            .clone()
            .or_else(|| p.sni.clone())
            .unwrap_or_else(|| p.server.clone());
        if p.network.as_deref() == Some("xhttp") {
            if !matches!(
                p.kind,
                Kind::Vless | Kind::Vmess | Kind::Trojan | Kind::Anytls | Kind::Http | Kind::Socks5
            ) {
                return Err(invalid("XHTTP requires a supported stream outbound"));
            }
            p.xhttp = Some(Arc::new(crate::xhttp::Plan::parse(node, roots)?));
        } else if p.network.as_deref() == Some("h2") {
            p.carrier = p.h2.take().unwrap_or_default().carrier(tls)?;
        } else if p.network.as_deref() == Some("http") {
            p.carrier = p.http.take().unwrap_or_default().carrier(&p.server)?;
        } else {
            if p.xhttp_opts.is_some() {
                return Err(invalid("xhttp-opts requires network xhttp"));
            }
            p.carrier = crate::carrier::Carrier::new(
                p.network.as_deref(),
                p.ws.take(),
                p.grpc.take(),
                &name,
                tls,
                p.kind,
            )?;
        }
        if let Some(value) = p.encryption.take().filter(|s| !s.is_empty() && s != "none") {
            if p.kind != Kind::Vless {
                return Err(invalid("encryption requires VLESS"));
            }
            p.vless_encryption = Some(Arc::new(crate::vless_encryption::Plan::parse(&value)?));
        }
        if let Some(opts) = p.smux_opts.take() {
            p.smux = opts
                .build(p.flow.is_none() && !p.kind.is_mesh())?;
        }
        if let Some(flow) = &p.flow {
            if p.xhttp.is_some()
                || flow != "xtls-rprx-vision"
                || p.kind != Kind::Vless
                || (!tls && p.vless_encryption.is_none())
                || !matches!(p.carrier, crate::carrier::Carrier::Tcp)
            {
                return Err(invalid(
                    "Vision requires VLESS over TCP with TLS or REALITY",
                ));
            }
        }
        if tls {
            let pin = p.pin.as_deref().map(crate::cert::parse).transpose()?;
            if pin.is_some() && p.reality.is_some() {
                return Err(invalid("certificate pin on REALITY is unsupported"));
            }
            let alpn = p.carrier.alpn(&p.alpn);
            let mut transport = Tls::with_trust(name, roots, &alpn, pin, p.insecure)?;
            if let Some(options) = &p.reality {
                transport.reality = Some(options.parse()?);
            } else if let Some(opts) = p.ech_opts.take() {
                transport.ech = opts.plan(&transport.server_name())?;
                if transport.ech.is_some() && http3 {
                    return Err(invalid("ECH on QUIC is unsupported"));
                }
            }
            // naive 的 TLS 在 chromium-net 里，本来就是 Chrome 的样子，不看 client-fingerprint
            if p.naive.is_none() {
                transport.set_profile(p.client_fingerprint.as_deref())?;
            }
            p.transport = Some(transport);
        }
        if (p.reality.is_some()
            && (!tls
                || !matches!(
                    p.kind,
                    Kind::Anytls | Kind::Vless | Kind::Vmess | Kind::Trojan | Kind::Miu
                )))
            || (p.kind != Kind::Snell
                && ((p.kind != Kind::Miu && p.psk.is_some())
                    || p.version.is_some()
                    || (p.mode.is_some() && p.xhttp.is_none())))
            || (p.kind != Kind::Mieru && p.mieru_transport.is_some())
            || p.alter_id != 0
            || !credentials_valid
            || (!tls && (p.insecure || p.pin.is_some()))
            || (!tls && (p.sni.is_some() || p.servername.is_some() || !p.alpn.is_empty()))
            || (p.kind != Kind::Tailscale && (!valid_server(&p.server) || p.port == 0))
            || p.name.is_empty()
        {
            return Err(invalid("unsupported outbound options"));
        }
        Ok((p, ignored))
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsSettings {
    #[serde(default, rename = "custom-certifactes", alias = "custom-certificates")]
    roots: Vec<String>,
}
pub fn outbound_roots(raw: &Value) -> io::Result<Vec<String>> {
    let tls = &raw["tls"];
    let value = tls
        .get("custom-certificates")
        .or_else(|| tls.get("custom-certifactes"));
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let roots: Vec<String> = serde_json::from_value(value.clone())
        .map_err(|_| invalid("invalid TLS custom certificates"))?;
    // A broken global trust store is a profile error, even for a mixed subscription.
    if !roots.is_empty() {
        Tls::new("localhost".into(), &roots, &[])?;
    }
    Ok(roots)
}
#[derive(Deserialize)]
struct Group {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    proxies: Vec<String>,
    // Presentation metadata emitted by the Android subscription editor.
    #[serde(default, rename = "hidden")]
    _hidden: bool,
    #[serde(default, rename = "icon")]
    _icon: Option<String>,
}

#[derive(Default, Deserialize)]
struct TunFlags {
    #[serde(default, rename = "disable-icmp-forwarding")]
    disable_icmp_forwarding: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    tun: TunFlags,
    #[serde(default)]
    sniffer: Value,
    ipv6: Option<bool>,
    #[serde(rename = "global-ua")]
    _global_ua: Option<String>,
    #[serde(default, rename = "unified-delay")]
    unified_delay: bool,
    #[serde(default, rename = "tcp-concurrent")]
    tcp_concurrent: bool,
    #[cfg(windows)]
    #[serde(default, rename = "find-process-mode")]
    find_process_mode: Value,
    #[serde(rename = "global-client-fingerprint")]
    _global_client_fingerprint: Option<String>,
    mode: Option<String>,
    #[serde(default, rename = "disabled-nodes")]
    disabled_nodes: Vec<String>,
    /// type: direct 的具名节点
    #[serde(default, rename = "direct-nodes")]
    direct_nodes: Vec<String>,
    #[serde(default)]
    hosts: Value,
    #[serde(default)]
    dns: Value,
    #[serde(default)]
    tls: TlsSettings,
    #[serde(default)]
    #[serde(rename = "proxies")]
    _proxy_entries: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "proxy-groups")]
    groups: Vec<Group>,
    #[serde(default, rename = "selected-map")]
    selected: HashMap<String, String>,
    #[serde(default, rename = "priority-rules")]
    priority: Vec<String>,
    #[serde(default, rename = "android-dns-port")]
    dns_port: Option<u16>,
    #[serde(default)]
    rules: Vec<String>,
    #[serde(default, rename = "sub-rules")]
    sub_rules: HashMap<String, Vec<String>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Direct,
    Reject,
    /// REJECT-DROP：不回任何东西，TCP 挂到超时再断（同 mihomo），UDP 直接丢
    Drop,
    /// PASS：命中的规则当作没命中，接着匹配后面的规则；没有规则可继续时按直连
    Pass,
    Proxy(usize),
}
impl Target {
    /// REJECT 或 REJECT-DROP
    pub fn rejects(self) -> bool {
        matches!(self, Target::Reject | Target::Drop)
    }
}
enum Condition {
    Test(Test),
    MeshZone(usize),
}
#[derive(Clone)]
pub struct Decision {
    pub target: Target,
    pub rule: Option<Arc<(String, String)>>,
    pub groups: Vec<String>,
}
impl From<Target> for Decision {
    fn from(target: Target) -> Self {
        Self {
            target,
            rule: None,
            groups: Vec::new(),
        }
    }
}
enum Route {
    Target(String, Arc<(String, String)>),
    Sub(Arc<RuleTable>),
}
type RouteRule = (Condition, Route);
/// 连续 DOMAIN / DOMAIN-SUFFIX 规则少于这个数就逐条比，多了建哈希索引
const DOMAIN_RUN_MIN: usize = 8;
/// 一张按顺序匹配的规则表。连续成段的 DOMAIN / DOMAIN-SUFFIX 规则建成精确域名和后缀两张哈希表，
/// 匹配时只查域名本身及各级父域名，命中的规则仍按原顺序逐条处理，先命中先得不变（同 concord 的 runs、
/// meow-rs 的 DomainIndex）。以前每条连接都要把整张表逐条比一遍。
struct RuleTable {
    rules: Vec<RouteRule>,
    plan: Vec<Step>,
}
enum Step {
    One(usize),
    Domains(DomainRun),
}
#[derive(Default)]
struct DomainRun {
    exact: HashMap<Box<str>, Vec<u32>>,
    suffix: HashMap<Box<str>, Vec<u32>>,
}
impl DomainRun {
    /// 与 Test::Exact / Test::Suffix 的判断等价：后缀 v 命中当且仅当 host == v，或 host 在某个 '.' 之后正好是 v
    fn hits(&self, host: &str, out: &mut Vec<u32>) {
        out.clear();
        if host.is_empty() {
            return;
        }
        out.extend(self.exact.get(host).into_iter().flatten());
        out.extend(self.suffix.get(host).into_iter().flatten());
        for (i, b) in host.bytes().enumerate() {
            if b == b'.' {
                out.extend(self.suffix.get(&host[i + 1..]).into_iter().flatten());
            }
        }
        out.sort_unstable();
        out.dedup();
    }
}
impl RuleTable {
    fn new(rules: Vec<RouteRule>) -> Self {
        let domain = |r: &RouteRule| matches!(r.0, Condition::Test(Test::Exact(_) | Test::Suffix(_)));
        let mut plan = Vec::new();
        let mut i = 0;
        while i < rules.len() {
            let end = i + rules[i..].iter().take_while(|r| domain(r)).count();
            if end - i < DOMAIN_RUN_MIN {
                plan.push(Step::One(i));
                i += 1;
                continue;
            }
            let mut run = DomainRun::default();
            for (k, rule) in rules.iter().enumerate().take(end).skip(i) {
                let (map, key) = match &rule.0 {
                    Condition::Test(Test::Exact(v)) => (&mut run.exact, v),
                    Condition::Test(Test::Suffix(v)) => (&mut run.suffix, v),
                    _ => unreachable!(),
                };
                map.entry(key.as_str().into()).or_default().push(k as u32);
            }
            plan.push(Step::Domains(run));
            i = end;
        }
        Self { rules, plan }
    }
}
/// 一条命中规则处理完后：继续往下匹配，还是带着结果返回
enum Next {
    Continue,
    Return(Option<Option<Decision>>),
}
struct Compiler<'a> {
    tables: &'a HashMap<String, Vec<String>>,
    sets: &'a crate::providers::List,
    targets: &'a HashMap<String, Target>,
    proxies: &'a [Proxy],
    android_dns: bool,
    zones: Vec<crate::mesh_dns::Zone>,
    memo: HashMap<String, Arc<RuleTable>>,
    /// 被跳过的规则：位置与原因
    skipped: Vec<(String, &'static str)>,
    visiting: Vec<String>,
}
impl Compiler<'_> {
    /// 逐条编译。写错的、内核不认的、指向不存在目标的规则跳过并记一条告警，不让整份配置失败
    /// （同 meow-rs；mihomo 遇到一条不认的规则就拒绝整份配置）。`label` 说明这些规则来自哪张表。
    fn rules(&mut self, lines: &[String], label: &str) -> io::Result<Vec<RouteRule>> {
        let mut out = Vec::with_capacity(lines.len());
        for (index, line) in lines.iter().enumerate() {
            match self.rule(line) {
                Ok(Some(rule)) => out.push(rule),
                Ok(None) => {}
                Err(err) => {
                    let reason = match err.get_ref().and_then(|e| e.downcast_ref::<Diagnostic>()) {
                        Some(d) if d.0 == "unknown route target" => "指向的目标不存在",
                        Some(d) if d.0 == "unsupported routing rule" => "规则类型不受支持",
                        _ => "写法有误",
                    };
                    if self.skipped.len() < 64 {
                        self.skipped.push((format!("{label} {}", index + 1), reason));
                    }
                }
            }
        }
        Ok(out)
    }
    fn rule(&mut self, line: &str) -> io::Result<Option<RouteRule>> {
        let mut parts = crate::ruleset::fields(line)?;
        let no_resolve = parts
            .last()
            .is_some_and(|p| p.eq_ignore_ascii_case("no-resolve"));
        if no_resolve {
            parts.pop();
        }
        if parts.len() < 2 {
            return Err(invalid("rule target missing"));
        }
        let dest = parts.pop().unwrap();
        let op = parts[0].to_ascii_uppercase();
        if op == "SUB-RULE" {
            let pred = parts
                .get(1)
                .and_then(|s| s.strip_prefix('('))
                .and_then(|s| s.strip_suffix(')'))
                .ok_or(invalid("invalid SUB-RULE condition"))?;
            let pred = Test::parse_with(pred, self.sets, 0)?;
            let pred = if no_resolve {
                Test::NoResolve(Box::new(pred))
            } else {
                pred
            };
            if self.visiting.len() >= 48 || self.visiting.iter().any(|s| s == dest) {
                crate::observe::log("warning", "循环引用子规则，已跳过");
                return Ok(None);
            }
            let child = if let Some(v) = self.memo.get(dest) {
                v.clone()
            } else if let Some(lines) = self.tables.get(dest) {
                self.visiting.push(dest.to_owned());
                let compiled = Arc::new(RuleTable::new(self.rules(lines, &format!("子规则 {dest}"))?));
                self.visiting.pop();
                self.memo.insert(dest.to_owned(), compiled.clone());
                compiled
            } else {
                return Ok(None);
            };
            return Ok(Some((Condition::Test(pred), Route::Sub(child))));
        }
        let target = *self
            .targets
            .get(dest)
            .ok_or(invalid("unknown route target"))?;
        let test = Test::parse_with(&parts.join(","), self.sets, 0)?;
        let label = Arc::new((op.clone(), parts[1..].join(",")));
        if self.android_dns && op == "DOMAIN-SUFFIX" {
            if let (Target::Proxy(i), Test::Suffix(suffix)) = (target, &test) {
                if self.proxies[i].kind == Kind::Tailscale {
                    self.zones.push(crate::mesh_dns::Zone {
                        suffix: suffix.clone(),
                        proxy: i,
                    });
                    return Ok(Some((
                        Condition::MeshZone(self.zones.len() - 1),
                        Route::Target(dest.to_owned(), label),
                    )));
                }
            }
        }
        let test = if no_resolve {
            Test::NoResolve(Box::new(test))
        } else {
            test
        };
        Ok(Some((Condition::Test(test), Route::Target(dest.to_owned(), label))))
    }
}
pub struct Config {
    /// 普通热更新沿用同一个信号。要求关闭旧连接的切换只取消之前的信号。
    pub(crate) retired: tokio_util::sync::CancellationToken,
    pub disable_icmp_forwarding: bool,
    pub sniffer: crate::sniff::Policy,
    pub ipv6: bool,
    pub dns_ipv6: bool,
    pub unified_delay: bool,
    /// tcp-concurrent：域名解析出多个地址时同时连接，用最先连上的
    pub tcp_concurrent: bool,
    #[cfg(windows)]
    pub(crate) record_process: bool,
    pub groups: crate::group_health::Groups,
    pub global_member: Option<String>,
    pub hosts: crate::dns::Hosts,
    pub dns_cache: crate::dns::Cache,
    pub dns_roots: Vec<String>,
    /// direct-nameserver / proxy-server-nameserver / default-nameserver（见 provider_dns::DnsServers）
    pub dns_policy: crate::dns::Policy,
    pub dns_servers: crate::provider_dns::DnsServers,
    pub proxies: Vec<Proxy>,
    /// 订阅里声明的节点（proxies 的前这么多个；relay 组生成的变体排在后面、与原节点同名，不算）各自的指纹，
    /// 见 node_fingerprints / renamed_from
    fingerprints: Vec<Option<[u8; 32]>>,
    rules: RuleTable,
    rule_mode: bool,
    targets: HashMap<String, Target>,
    pub mesh_zones: Vec<crate::mesh_dns::Zone>,
    /// 编译时跳过的规则（位置、原因），由控制面并入订阅告警
    pub rule_warnings: Vec<(String, &'static str)>,
    dns_port: Option<u16>,
}
impl Config {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > 4 * 1024 * 1024 {
            return Err(invalid("configuration too large"));
        }
        let mut raw = crate::control::yaml(bytes)?;
        crate::profile_fields::remove_templates(&mut raw, bytes);
        let catalog = Catalog::new(&raw, &crate::geodata::home())?;
        catalog.load(Load::Cached);
        let (mut expanded, proxies) = catalog.expand(&raw)?;
        if let Some(obj) = expanded.as_object_mut() {
            obj.remove("profile-warnings");
            obj.remove("provider-members");
            obj.remove("traffic-ledger");
            obj.remove("rule-providers");
            obj.remove("proxy-providers");
        }
        Self::from_document(&expanded, &catalog, proxies)
    }
    pub fn from_document(
        raw: &Value,
        catalog: &Catalog,
        mut proxies: Vec<Proxy>,
    ) -> io::Result<Self> {
        let doc: Document = serde_json::from_value(raw.clone()).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid profile field: {}",
                    err.to_string()
                        .split(',')
                        .next()
                        .unwrap_or("profile")
                        .chars()
                        .take(96)
                        .collect::<String>()
                ),
            )
        })?;
        if doc.dns_port == Some(0) {
            return Err(invalid("invalid local DNS listener"));
        }
        let mut targets = HashMap::from([
            (String::from("DIRECT"), Target::Direct),
            (String::from("COMPATIBLE"), Target::Direct),
            (String::from("REJECT"), Target::Reject),
            (String::from("REJECT-DROP"), Target::Drop),
            (String::from("PASS"), Target::Pass),
        ]);
        for disabled in &doc.disabled_nodes {
            if targets.insert(disabled.clone(), Target::Reject).is_some() {
                return Err(invalid("reserved or duplicate disabled proxy name"));
            }
        }
        for name in &doc.direct_nodes {
            if targets.insert(name.clone(), Target::Direct).is_some() {
                return Err(invalid("reserved or duplicate proxy name"));
            }
        }
        for (i, p) in proxies.iter().enumerate() {
            if targets.insert(p.name.clone(), Target::Proxy(i)).is_some() {
                return Err(invalid("reserved or duplicate proxy name"));
            }
        }
        let mut groups = crate::group_health::Groups::new(raw)?;
        let mut selected = HashMap::new();
        for group in &doc.groups {
            if !matches!(
                group.kind.as_str(),
                "select" | "url-test" | "fallback" | "load-balance" | "relay" | "smart"
            ) || group.name.is_empty()
                || group.proxies.is_empty()
                || targets.contains_key(&group.name)
                || selected.contains_key(group.name.as_str())
            {
                return Err(invalid("invalid, unsupported or duplicate proxy group"));
            }
            let member = groups
                .fixed_member(&group.name)
                .unwrap_or(&group.proxies[0]);
            selected.insert(group.name.as_str(), member);
        }
        for group in &doc.groups {
            if group
                .proxies
                .iter()
                .any(|m| !targets.contains_key(m) && !selected.contains_key(m.as_str()))
            {
                return Err(invalid("unknown proxy group member"));
            }
            let mut path = Vec::new();
            let mut next = group.name.as_str();
            while !targets.contains_key(next) {
                if path.len() >= 128 || path.contains(&next) {
                    return Err(invalid("cyclic or too deeply nested proxy groups"));
                }
                path.push(next);
                next = selected[next];
            }
            let target = targets[next];
            for group in path {
                targets.insert(group.to_owned(), target);
            }
        }
        if !targets.contains_key("GLOBAL") {
            let target = doc
                .selected
                .get("GLOBAL")
                .and_then(|n| targets.get(n))
                .or_else(|| doc.groups.first().and_then(|g| targets.get(&g.name)))
                .copied()
                .unwrap_or(Target::Direct);
            targets.insert("GLOBAL".into(), target);
        }
        for p in &proxies {
            if let Some(dialer) = &p.dialer {
                if !targets.contains_key(dialer) {
                    return Err(invalid("unknown dialer-proxy"));
                }
                let mut next = p;
                let mut seen = std::collections::HashSet::new();
                while let Some(parent) = next.dialer.as_deref() {
                    if !seen.insert(&next.name) || seen.len() > 16 {
                        return Err(invalid("cyclic or too deeply nested dialer-proxy"));
                    }
                    match targets.get(parent) {
                        Some(Target::Proxy(i)) => next = &proxies[*i],
                        _ => break,
                    }
                }
            }
        }
        let fingerprints = node_fingerprints(raw, &proxies);
        groups.build_relays(raw, &targets, &mut proxies, &doc.tls.roots)?;
        let mut compiler = Compiler {
            tables: &doc.sub_rules,
            sets: &catalog.rules,
            targets: &targets,
            proxies: &proxies,
            android_dns: doc.dns_port.is_some(),
            zones: vec![],
            memo: HashMap::new(),
            skipped: Vec::new(),
            visiting: vec![],
        };
        let mut rules = compiler.rules(&doc.priority, "优先规则")?;
        let priority_count = rules.len();
        rules.extend(compiler.rules(&doc.rules, "规则")?);
        let mesh_zones = compiler.zones;
        let rule_warnings = compiler.skipped;
        match doc
            .mode
            .as_deref()
            .unwrap_or("rule")
            .to_ascii_lowercase()
            .as_str()
        {
            "rule" => {}
            mode @ ("global" | "direct") => {
                rules.truncate(priority_count);
                let name = if mode == "direct" { "DIRECT" } else { "GLOBAL" };
                rules.push((
                    Condition::Test(Test::Always),
                    Route::Target(name.to_owned(), Arc::new((mode.to_owned(), String::new()))),
                ));
            }
            _ => return Err(invalid("unsupported routing mode")),
        }
        Ok(Self {
            retired: Default::default(),
            disable_icmp_forwarding: doc.tun.disable_icmp_forwarding,
            ipv6:doc.ipv6.unwrap_or(true),
            dns_ipv6:doc.ipv6.unwrap_or(true) && doc.dns["ipv6"].as_bool().unwrap_or(true),
            unified_delay: doc.unified_delay,
            tcp_concurrent: doc.tcp_concurrent,
            // Keep the legacy behavior for callers that omit the desktop setting.
            #[cfg(windows)]
            record_process: !doc.find_process_mode.as_str().is_some_and(|mode| {
                mode.eq_ignore_ascii_case("off") || mode.eq_ignore_ascii_case("strict")
            }),
            rule_mode: doc
                .mode
                .as_deref()
                .is_none_or(|m| m.eq_ignore_ascii_case("rule")),
            groups,
            global_member: if doc.groups.iter().any(|g| g.name == "GLOBAL") {
                None
            } else {
                doc.selected
                    .get("GLOBAL")
                    .filter(|n| n.as_str() != "GLOBAL" && targets.contains_key(*n))
                    .cloned()
                    .or_else(|| doc.groups.first().map(|g| g.name.clone()))
            },
            dns_cache: crate::dns::Cache::new(&doc.dns),
            hosts: crate::dns::Hosts::new(&doc.hosts, &doc.dns)?,
            dns_roots: doc.tls.roots,
            sniffer: crate::sniff::Policy::new(&doc.sniffer,&catalog.rules)?,
            dns_policy: crate::dns::Policy::new(&doc.dns, &catalog.rules)?,
            dns_servers: crate::provider_dns::DnsServers::new(&doc.dns),
            targets,
            mesh_zones,
            rule_warnings,
            dns_port: doc.dns_port,
            proxies,
            fingerprints,
            rules: RuleTable::new(rules),
        })
    }

    pub fn select(&self, src: SocketAddrV4, dst: SocketAddrV4) -> Target {
        self.route(src, dst, false)
    }
    pub fn select_udp(&self, src: SocketAddrV4, dst: SocketAddrV4) -> Target {
        self.route(src, dst, true)
    }
    pub fn local_dns(&self, dst: SocketAddrV4) -> Option<SocketAddrV4> {
        // The Android builder advertises this dedicated /32 only for the Rust VPN.
        (dst.ip().octets() == [192, 0, 0, 53] && dst.port() == 53)
            .then(|| {
                self.dns_port
                    .map(|port| SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port))
            })
            .flatten()
    }
    /// 内核自己的 DNS 地址（安卓 VPN 下发给系统的那个）
    pub const DNS_ADDRESS: SocketAddrV4 =
        SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 0, 53), 53);
    /// 目标端口 53 不论地址都由内核 DNS 就地应答（同 iOS SystemStack / DNSOverTCP 与 mihomo 的 dns-hijack any:53）：
    /// 写死 8.8.8.8、114 等的 App 也拿到 fake-ip / 记下域名，否则之后的连接只有 IP、DOMAIN 规则全不命中。
    /// 只在内核自己接管 DNS 时（安卓 VPN，有 dns_port）生效
    pub fn hijacks_dns(&self, port: u16) -> bool {
        port == 53 && self.dns_port.is_some()
    }
    pub fn dialer(&self, name: &str, exit: usize) -> Option<Target> {
        let actual = if name == "GLOBAL" {
            self.global_member.as_deref().unwrap_or(name)
        } else {
            name
        };
        self.groups.dialer(actual, exit, &self.targets)
    }
    pub fn preview(&self, name: &str) -> Option<Target> {
        self.groups.resolve(name.to_owned(), &self.targets, false)
    }
    pub fn packet_parent(&self, node: &Proxy) -> io::Result<Target> {
        match &node.dialer {
            Some(parent) => self.packet_hop(self.target(parent)),
            None => Ok(Target::Direct),
        }
    }
    /// 拿一个前置节点来承载 UDP：它自己不能再有前置
    pub fn packet_hop(&self, parent: Option<Target>) -> io::Result<Target> {
        match parent {
            Some(Target::Direct) => Ok(Target::Direct),
            Some(Target::Proxy(i))
                if self.proxies[i].dialer.is_none()
                    || self.proxies[i].dialer.as_deref() == Some("DIRECT") =>
            {
                Ok(Target::Proxy(i))
            }
            _ => Err(invalid("UDP dialer unavailable or exceeds one packet hop")),
        }
    }
    /// 相对上一份配置只是改了名字的节点：新名 → 旧名。主控开了「节点名称追加流量与有效期」时节点名形如
    /// 「香港 01 75.9GB📊 12天⏳」，用量一变名字就变，延迟记录与 smart / load-balance 挑好的成员按名字记，不认回来就丢。
    /// 规则与 Flutter 侧的 renamedNodes（lib/meowx/state/selection_sync.dart）同一套：只看新配置里已经没有的旧名，依次试
    /// ① 整份只差名字（节点数相同、逐个位置的指纹都相同）→ 按位置对应；② 指纹两边各只有一个；
    /// ③（类型, 服务器, 端口）两边各只有一个；④ 同一（类型, 服务器, 端口）里，去掉流量 / 有效期尾缀后的名字
    /// （base_node_name）两边各只有一个。每一步都要两边唯一，还不唯一就不认；几个旧名对到同一个新名时全部丢掉。
    /// 只看订阅里声明的节点（relay 组生成的变体与原节点同名，不算）。
    pub fn renamed_from(&self, previous: &Config) -> HashMap<String, String> {
        type Key = (u8, String, u16);
        fn key(p: &Proxy) -> Option<Key> {
            (!p.server.is_empty()).then(|| (p.kind as u8, p.server.to_ascii_lowercase(), p.port))
        }
        struct Side<'a> {
            nodes: &'a [Proxy],
            prints: &'a [Option<[u8; 32]>],
            by_print: HashMap<[u8; 32], Vec<usize>>,
            by_key: HashMap<Key, Vec<usize>>,
            by_base: HashMap<(Key, String), Vec<usize>>,
        }
        fn side(cfg: &Config) -> Side<'_> {
            let declared = cfg.fingerprints.len().min(cfg.proxies.len());
            let mut side = Side {
                nodes: &cfg.proxies[..declared],
                prints: &cfg.fingerprints[..declared],
                by_print: HashMap::new(),
                by_key: HashMap::new(),
                by_base: HashMap::new(),
            };
            for (i, p) in side.nodes.iter().enumerate() {
                if let Some(print) = side.prints[i] {
                    side.by_print.entry(print).or_default().push(i);
                }
                if let Some(k) = key(p) {
                    side.by_base.entry((k.clone(), base_node_name(&p.name))).or_default().push(i);
                    side.by_key.entry(k).or_default().push(i);
                }
            }
            side
        }
        /// 两边都恰好只有一个时，返回新配置里那个节点的下标
        fn sole(before: Option<&Vec<usize>>, after: Option<&Vec<usize>>) -> Option<usize> {
            match (before.map(Vec::as_slice), after.map(Vec::as_slice)) {
                (Some([_]), Some([j])) => Some(*j),
                _ => None,
            }
        }
        let (before, after) = (side(previous), side(self));
        let only_names_differ = before.nodes.len() == after.nodes.len()
            && before.prints.iter().zip(after.prints).all(|(a, b)| a.is_some() && a == b);
        let mut candidates = Vec::new();
        for (i, old) in before.nodes.iter().enumerate() {
            if self.targets.contains_key(&old.name) {
                continue;
            }
            let found = if only_names_differ {
                Some(i)
            } else {
                before.prints[i]
                    .and_then(|print| sole(before.by_print.get(&print), after.by_print.get(&print)))
                    .or_else(|| {
                        let k = key(old)?;
                        sole(before.by_key.get(&k), after.by_key.get(&k)).or_else(|| {
                            let base = (k, base_node_name(&old.name));
                            sole(before.by_base.get(&base), after.by_base.get(&base))
                        })
                    })
            };
            if let Some(j) = found {
                candidates.push((after.nodes[j].name.as_str(), old.name.as_str()));
            }
        }
        // 单射：几个旧名对到同一个新名时分不清谁才是它，全部丢掉
        let mut claims: HashMap<&str, usize> = HashMap::new();
        for (new, _) in &candidates {
            *claims.entry(*new).or_default() += 1;
        }
        candidates
            .into_iter()
            .filter(|(new, _)| claims[new] == 1)
            .map(|(new, old)| (new.to_owned(), old.to_owned()))
            .collect()
    }
    pub fn target(&self, name: &str) -> Option<Target> {
        let actual = if name == "GLOBAL" {
            self.global_member.as_deref().unwrap_or(name)
        } else {
            name
        };
        // PASS 只在规则匹配里有意义（见 take）；按名字直接取目标时当直连
        self.groups
            .resolve(actual.to_owned(), &self.targets, true)
            .map(|t| if matches!(t, Target::Pass) { Target::Direct } else { t })
    }
    fn route(&self, src: SocketAddrV4, dst: SocketAddrV4, udp: bool) -> Target {
        match crate::fake_ip::resolve(*dst.ip()) {
            Ok(Some((name, Some(real)))) => {
                self.select_with_origin(src, SocketAddrV4::new(real, dst.port()), udp, &name, false)
            }
            // 立即应答的假地址还没解析过真实地址：只按域名分流（IP 类规则跳过），选不出就当直连
            Ok(Some((name, None))) => self
                .select_unresolved(src, SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, dst.port()), &name, None)
                .unwrap_or(Target::Direct),
            Err(_) => Target::Reject,
            Ok(None) => {
                let name = crate::dns::name(*dst.ip());
                self.select_host(src, dst, udp, name.as_deref().unwrap_or(""))
            }
        }
    }
    pub fn select_host(
        &self,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        udp: bool,
        host: &str,
    ) -> Target {
        self.select_with_origin(src, dst, udp, host, true)
    }
    pub fn select_with_origin(
        &self,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        udp: bool,
        host: &str,
        original_ip: bool,
    ) -> Target {
        self.select_http(src, dst, udp, host, None, original_ip, true)
            .unwrap_or(Target::Reject)
    }
    // None asks the mixed inbound to resolve once and retry at the same rule priority.
    pub fn select_http(
        &self,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        udp: bool,
        host: &str,
        http: Option<(&str, &str)>,
        original_ip: bool,
        ip_available: bool,
    ) -> Option<Target> {
        self.decide_http(src, dst, udp, host, http, original_ip, ip_available)
            .map(|r| r.target)
    }
    pub fn decide_http(
        &self,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        udp: bool,
        host: &str,
        http: Option<(&str, &str)>,
        original_ip: bool,
        ip_available: bool,
    ) -> Option<Decision> {
        if self.local_dns(dst).is_some() {
            return Some(Target::Direct.into());
        }
        self.matched(src.into(), dst.into(), udp, host, http, original_ip, Some(ip_available))
            .map(|matched| {
                let target = matched.unwrap_or_else(|| Target::Direct.into());
                if let Target::Proxy(index) = target.target {
                    if ip_available
                        && self.proxies[index]
                            .tailscale
                            .as_ref()
                            .is_some_and(|n| n.allows_local((*dst.ip()).into()))
                    {
                        return Target::Direct.into();
                    }
                }
                target
            })
    }
    /// IPv4 与 IPv6 共用的规则匹配入口：域名统一去掉末尾的点并转小写（以前 IPv6 这边没做，
    /// 嗅探到大写域名时 DOMAIN 类规则匹配不上）
    #[allow(clippy::too_many_arguments)]
    fn matched(
        &self,
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
        udp: bool,
        host: &str,
        http: Option<(&str, &str)>,
        original_ip: bool,
        ip_available: Option<bool>,
    ) -> Option<Option<Decision>> {
        let normalized = host.trim_end_matches('.').to_ascii_lowercase();
        let flow = Flow {
            host: &normalized,
            original_ip,
            http,
            src: crate::flow_context::source(src),
            dst,
            udp,
        };
        self.match_rules(&self.rules, &flow, ip_available, true, &mut Vec::new())
    }

    /// 混合端口为 IP 规则查到多个地址。按规则顺序匹配，仅保留命中该规则的拨号地址。
    pub(crate) fn decide_resolved_http(
        &self,
        src: SocketAddr,
        addresses: &mut Vec<SocketAddr>,
        host: &str,
        http: Option<(&str, &str)>,
    ) -> Option<Decision> {
        let dst = *addresses.first()?;
        if matches!(dst, SocketAddr::V4(v4) if self.local_dns(v4).is_some()) {
            return Some(Target::Direct.into());
        }
        let flow = Flow {
            host: &host.trim_end_matches('.').to_ascii_lowercase(),
            original_ip: false,
            http,
            src,
            dst,
            udp: false,
        };
        let decision = self
            .match_rules(&self.rules, &flow, Some(true), true, addresses)?
            .unwrap_or_else(|| Target::Direct.into());
        if let Target::Proxy(i) = decision.target {
            if self.proxies[i]
                .tailscale
                .as_ref()
                .is_some_and(|n| n.allows_local(addresses[0].ip()))
            {
                addresses.truncate(1);
                return Some(Target::Direct.into());
            }
        }
        Some(decision)
    }
    pub fn select_v6(
        &self,
        src: std::net::SocketAddrV6,
        dst: std::net::SocketAddrV6,
        udp: bool,
        host: &str,
    ) -> Target {
        self.decide_v6(src, dst, udp, host).target
    }
    pub fn decide_v6(
        &self,
        src: std::net::SocketAddrV6,
        dst: std::net::SocketAddrV6,
        udp: bool,
        host: &str,
    ) -> Decision {
        self.decide_v6_http(src, dst, udp, host, None, true)
    }
    pub fn decide_v6_http(
        &self,
        src: std::net::SocketAddrV6,
        dst: std::net::SocketAddrV6,
        udp: bool,
        host: &str,
        http: Option<(&str, &str)>,
        original_ip: bool,
    ) -> Decision {
        let target = self
            .matched(src.into(), dst.into(), udp, host, http, original_ip, Some(true))
            .flatten()
            .unwrap_or_else(|| Target::Direct.into());
        if matches!(target.target,Target::Proxy(i) if self.proxies[i].tailscale.as_ref().is_some_and(|n|n.allows_local((*dst.ip()).into())))
        {
            Target::Direct.into()
        } else {
            target
        }
    }
    pub(crate) fn decide_named6(
        &self,
        src: std::net::SocketAddrV6,
        dst: std::net::SocketAddrV6,
        udp: bool,
        host: &str,
        available: bool,
    ) -> Option<Decision> {
        self.matched(src.into(), dst.into(), udp, host, None, false, Some(available))
            .flatten()
    }
    pub fn select_unresolved(
        &self,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        host: &str,
        http: Option<(&str, &str)>,
    ) -> Option<Target> {
        self.decide_unresolved(src, dst, host, http)
            .map(|r| r.target)
    }
    pub fn decide_unresolved(
        &self,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        host: &str,
        http: Option<(&str, &str)>,
    ) -> Option<Decision> {
        self.matched(src.into(), dst.into(), false, host, http, false, None)
            .map(|t| t.unwrap_or_else(|| Target::Direct.into()))
    }
    /// A DNS rule can select a TCP-only hop even for a UDP upstream: DNS can use
    /// framed TCP on that same hop. Ordinary UDP flows still require datagrams.
    pub fn dns_target(&self, host: &str, port: u16, udp: bool) -> Target {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        let literal = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
        let ip = literal.or_else(|| {
            self.hosts
                .get(host)?
                .iter()
                .copied()
                .find(|ip| ip.is_ipv4() || self.ipv6)
        });
        let dst = SocketAddr::new(ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into()), port);
        let local: IpAddr = if dst.is_ipv6() {
            Ipv6Addr::LOCALHOST.into()
        } else {
            Ipv4Addr::LOCALHOST.into()
        };
        let normalized = host.trim_end_matches('.').to_ascii_lowercase();
        let flow = Flow {
            src: SocketAddr::new(local, 0),
            dst,
            host: &normalized,
            original_ip: literal.is_some(),
            udp,
            http: None,
        };
        self.match_rules(&self.rules, &flow, ip.map(|_| true), false, &mut Vec::new())
            .flatten()
            .map_or(Target::Direct, |decision| decision.target)
    }

    fn match_rules(
        &self,
        table: &RuleTable,
        flow: &Flow,
        ip_available: Option<bool>,
        require_udp_support: bool,
        addresses: &mut Vec<SocketAddr>,
    ) -> Option<Option<Decision>> {
        // 域名来的流量在重试那一轮（已解析出 IP）里：第一条要 IP 的规则之前的规则不拿这个 IP 比——mihomo 也是到那条规则才解析的，
        // 排在前面的 no-resolve 规则那时还没有 IP。第一轮（ip_available 不是 Some(true)）目标本来就是未指定地址
        let mut use_ip = flow.original_ip || ip_available != Some(true);
        self.match_table(table, flow, ip_available, require_udp_support, &mut use_ip, addresses)
    }

    fn match_table(
        &self,
        table: &RuleTable,
        flow: &Flow,
        ip_available: Option<bool>,
        require_udp_support: bool,
        use_ip: &mut bool,
        addresses: &mut Vec<SocketAddr>,
    ) -> Option<Option<Decision>> {
        let unspecified: std::net::IpAddr = match flow.dst.ip() {
            std::net::IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
            std::net::IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        let bare = Flow { dst: std::net::SocketAddr::new(unspecified, flow.dst.port()), ..*flow };
        let mut hits = Vec::new();
        for step in &table.plan {
            match step {
                Step::One(i) => {
                    let (cond, action) = &table.rules[*i];
                    let needs_ip = matches!(cond, Condition::Test(t) if t.needs_ip());
                    if needs_ip {
                        *use_ip = true;
                    }
                    let current = if *use_ip { flow } else { &bare };
                    if ip_available != Some(true) && needs_ip {
                        // 规则集先只看域名条目（目标是未指定地址，IP 条目不命中）：命中就不必解析；解析不了（None）时域名条目照样生效。
                        // 别的要 IP 的规则照旧：None 时跳过，否则请调用方解析一次再从头匹配
                        if let Condition::Test(t @ Test::Provider(_)) = cond {
                            if t.matches(current) {
                                if let Next::Return(r) = self.take(action, flow, ip_available, require_udp_support, use_ip, addresses) {
                                    return r;
                                }
                                continue;
                            }
                        }
                        if ip_available.is_none() {
                            continue;
                        }
                        return None;
                    }
                    let matches = |flow: &Flow| match cond {
                        Condition::Test(t) => t.matches(flow),
                        Condition::MeshZone(i) => {
                            let zone = &self.mesh_zones[*i];
                            self.proxies[zone.proxy]
                                .tailscale
                                .as_ref()
                                .is_some_and(|n| n.directory.matches(&flow.dst.ip(), zone))
                        }
                    };
                    // 看目标 IP 的规则：要解析的、喵窝网段，以及解析之后的 no-resolve IP 规则（这时和要解析的同样拿已解析出的 IP 比）
                    let by_ip = needs_ip
                        || matches!(cond, Condition::MeshZone(_))
                        || (*use_ip && matches!(cond, Condition::Test(Test::NoResolve(t)) if t.needs_ip()));
                    if addresses.len() > 1 && by_ip {
                        // 子规则只看命中父条件的地址。PASS 或子规则未命中时仍用原来的地址集。
                        let mut subset: Vec<_> = addresses
                            .iter()
                            .copied()
                            .filter(|&dst| matches(&Flow { dst, ..*flow }))
                            .collect();
                        let Some(&dst) = subset.first() else { continue };
                        let matched = Flow { dst, ..*flow };
                        if let Next::Return(r) = self.take(action, &matched, ip_available, require_udp_support, use_ip, &mut subset) {
                            *addresses = subset;
                            return r;
                        }
                    } else if matches(if matches!(cond, Condition::MeshZone(_)) { flow } else { current }) {
                        if let Next::Return(r) = self.take(action, flow, ip_available, require_udp_support, use_ip, addresses) {
                            return r;
                        }
                    }
                }
                Step::Domains(run) => {
                    run.hits(flow.host, &mut hits);
                    for i in &hits {
                        let action = &table.rules[*i as usize].1;
                        if let Next::Return(r) = self.take(action, flow, ip_available, require_udp_support, use_ip, addresses) {
                            return r;
                        }
                    }
                }
            }
        }
        Some(None)
    }
    fn take(
        &self,
        action: &Route,
        flow: &Flow,
        ip_available: Option<bool>,
        require_udp_support: bool,
        use_ip: &mut bool,
        addresses: &mut Vec<SocketAddr>,
    ) -> Next {
        match action {
            Route::Target(n, rule) => {
                let name = if n == "GLOBAL" { self.global_member.as_ref().unwrap_or(n) } else { n };
                let (target, groups) = self.groups.route(name.clone(), &self.targets, true, Some(flow))
                    .unwrap_or((Target::Reject, Vec::new()));
                if matches!(target, Target::Pass) {
                    return Next::Continue;
                }
                if self.rule_mode && flow.udp && require_udp_support {
                    if let Target::Proxy(i) = target {
                        if !crate::udp::supported(self, &self.proxies[i]) {
                            if self.proxies[i].dialer.is_some() {
                                return Next::Return(Some(Some(Decision { target: Target::Reject, groups, rule: Some(rule.clone()) })));
                            }
                            return Next::Continue;
                        }
                    }
                }
                Next::Return(Some(Some(Decision { target, groups, rule: Some(rule.clone()) })))
            }
            // 子规则表接着用同一个「已经可以拿 IP 比」的状态（解析过就一直有，同 mihomo）
            Route::Sub(sub) => match self.match_table(sub, flow, ip_available, require_udp_support, use_ip, addresses) {
                None => Next::Return(None),
                Some(Some(t)) => Next::Return(Some(Some(t))),
                Some(None) => Next::Continue,
            },
        }
    }
}

pub(crate) fn valid_server(s: &str) -> bool {
    if s.parse::<std::net::Ipv6Addr>().is_ok() {return true;}
    let name = s.strip_suffix('.').unwrap_or(s);
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// 各节点的指纹：订阅里这个节点去掉 name、键排序后的 JSON 的哈希；dialer-proxy 指向本配置里的节点时换成 `#下标`
/// （被指向的节点改了名也不受影响）。与 Flutter 侧 renamedNodes 的指纹同一个意思，见 Config::renamed_from
fn node_fingerprints(raw: &Value, proxies: &[Proxy]) -> Vec<Option<[u8; 32]>> {
    fn canonical(value: &Value) -> Value {
        match value {
            Value::Object(fields) => {
                let mut keys: Vec<_> = fields.keys().collect();
                keys.sort();
                Value::Object(keys.into_iter().map(|k| (k.clone(), canonical(&fields[k]))).collect())
            }
            Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
            other => other.clone(),
        }
    }
    let declared: HashMap<&str, &serde_json::Map<String, Value>> = raw["proxies"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| Some((n["name"].as_str()?, n.as_object()?)))
        .collect();
    let position: HashMap<&str, usize> = proxies.iter().enumerate().map(|(i, p)| (p.name.as_str(), i)).collect();
    proxies
        .iter()
        .map(|p| {
            let mut node = (*declared.get(p.name.as_str())?).clone();
            node.remove("name");
            if let Some(at) = node.get("dialer-proxy").and_then(Value::as_str).and_then(|d| position.get(d)) {
                node.insert("dialer-proxy".into(), Value::String(format!("#{at}")));
            }
            let bytes = serde_json::to_vec(&canonical(&Value::Object(node))).ok()?;
            Some(*blake3::hash(&bytes).as_bytes())
        })
        .collect()
}

/// 节点名去掉主控追加的流量（「 75.9GB📊」「 72.5%📊」）与有效期（「 12天⏳」「 26Days⏳」「 20261028⏳」）尾缀，
/// 重名时追加的「 (2)」留着：「香港 01 75.9GB📊 12天⏳ (2)」→「香港 01 (2)」。与 Flutter 侧 baseNodeName 同一套
pub(crate) fn base_node_name(name: &str) -> String {
    static SUFFIXES: std::sync::LazyLock<(regex::Regex, regex::Regex)> = std::sync::LazyLock::new(|| {
        (
            regex::Regex::new(r"\s+[0-9]+(?:\.[0-9]+)?(?:MB|GB|TB|%)📊").unwrap(),
            regex::Regex::new(r"\s+(?:[0-9]+(?:天|Days)|[0-9]{8})⏳").unwrap(),
        )
    });
    let (traffic, expiry) = &*SUFFIXES;
    expiry.replace_all(&traffic.replace_all(name, ""), "").into_owned()
}
