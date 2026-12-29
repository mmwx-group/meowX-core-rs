use crate::{
    config::invalid,
    ingress,
    transport::{BoxStream, Tls},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use ring::{
    aead, hkdf,
    rand::{SecureRandom, SystemRandom},
    signature,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io,
    sync::Mutex,
    time::{Duration, UNIX_EPOCH},
};
use tokio::time::{timeout, Instant};
use tokio_tungstenite::{
    tungstenite::{protocol::WebSocketConfig, Message},
    WebSocketStream,
};
use url::Url;
use x25519_dalek::{PublicKey, StaticSecret};

/// 联调用自己的假主控时，编译时用 `MEOWX_TEST_LICENSE` 换成测试公钥；正式包不设
const LICENSE: &str = match option_env!("MEOWX_TEST_LICENSE") {
    Some(key) => key,
    None => "/cKXW8AIOPE6ChoZtXjP8N+KkIYvKLvnpLyaLPrpTQM=",
};
pub fn now() -> i64 {
    crate::clock::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
pub(crate) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| invalid("panel random source unavailable"))?;
    Ok(b)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cert {
    master_pub: String,
    domain: String,
    expire_unix: i64,
    sig: String,
}
impl Cert {
    fn verify(&self, host: &str, license: &[u8]) -> io::Result<PublicKey> {
        if self.expire_unix <= now() / 1000 || !self.domain.eq_ignore_ascii_case(host) {
            return Err(invalid("panel certificate host or expiry mismatch"));
        }
        let sig = STANDARD.decode(&self.sig).map_err(io::Error::other)?;
        let msg = format!(
            "mmx-cert-v1\n{}\n{}\n{}",
            self.master_pub, self.domain, self.expire_unix
        );
        signature::UnparsedPublicKey::new(&signature::ED25519, license)
            .verify(msg.as_bytes(), &sig)
            .map_err(|_| invalid("invalid panel signature"))?;
        let raw: [u8; 32] = STANDARD
            .decode(&self.master_pub)
            .map_err(io::Error::other)?
            .try_into()
            .map_err(|_| invalid("invalid panel public key"))?;
        Ok(PublicKey::from(raw))
    }
}
struct Keys {
    hello: [u8; 32],
    send: aead::LessSafeKey,
    recv: aead::LessSafeKey,
}
pub(crate) fn derive(shared: &[u8], salt: &[u8], label: &[u8]) -> io::Result<aead::LessSafeKey> {
    let mut raw = [0; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(shared)
        .expand(&[label], &aead::CHACHA20_POLY1305)
        .and_then(|k| k.fill(&mut raw))
        .map_err(|_| invalid("panel key derivation failed"))?;
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &raw)
            .map_err(|_| invalid("panel key length"))?,
    ))
}
impl Keys {
    fn new(master: &PublicKey, channel: &str) -> io::Result<Self> {
        let key = StaticSecret::from(random::<32>()?);
        let hello = PublicKey::from(&key).to_bytes();
        let shared = key.diffie_hellman(master);
        if !shared.was_contributory() {
            return Err(invalid("invalid panel key agreement"));
        }
        let salt = [hello, *master.as_bytes()].concat();
        Ok(Self {
            hello,
            send: derive(
                shared.as_bytes(),
                &salt,
                format!("mmx-secure-{channel}-c2s-v1").as_bytes(),
            )?,
            recv: derive(
                shared.as_bytes(),
                &salt,
                format!("mmx-secure-{channel}-s2c-v1").as_bytes(),
            )?,
        })
    }
}
fn counter(n: u64) -> [u8; 12] {
    let mut a = [0; 12];
    a[4..].copy_from_slice(&n.to_be_bytes());
    a
}
pub(crate) fn seal(k: &aead::LessSafeKey, nonce: [u8; 12], v: &Value) -> io::Result<Vec<u8>> {
    let mut b = serde_json::to_vec(v)?;
    k.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::empty(),
        &mut b,
    )
    .map_err(|_| invalid("cannot seal panel frame"))?;
    Ok(b)
}
pub(crate) fn open(k: &aead::LessSafeKey, nonce: [u8; 12], b: &mut [u8]) -> io::Result<Value> {
    let v = k
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            b,
        )
        .map_err(|_| invalid("panel message authentication failed"))?;
    Ok(serde_json::from_slice(v)?)
}
async fn dial(url: &Url) -> io::Result<BoxStream> {
    let host = url
        .host_str()
        .ok_or(invalid("missing panel host"))?
        .trim_matches(['[', ']']);
    let ep = ingress::endpoint(
        host,
        url.port_or_known_default()
            .ok_or(invalid("invalid panel port"))?,
    )
    .await?;
    let raw: BoxStream = Box::new(ingress::dial(ep).await?);
    if url.scheme() == "https" {
        Tls::new(host.into(), &[], &["http/1.1".into()])?
            .connect(raw)
            .await
    } else {
        Ok(raw)
    }
}
async fn http(url: &Url, path: &str, body: Option<Vec<u8>>, limit: usize) -> io::Result<Bytes> {
    let (mut tx, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(dial(url).await?))
            .await
            .map_err(io::Error::other)?;
    tokio::spawn(connection);
    let req = http::Request::builder()
        .method(if body.is_some() { "POST" } else { "GET" })
        .uri(path)
        .header(
            "host",
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        )
        .header("content-type", "application/octet-stream")
        .header("user-agent", "MeowX")
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .map_err(io::Error::other)?;
    let resp = tx.send_request(req).await.map_err(io::Error::other)?;
    if !resp.status().is_success() {
        return Err(invalid("panel HTTP error"));
    }
    Ok(Limited::new(resp.into_body(), limit)
        .collect()
        .await
        .map_err(|_| invalid("invalid panel response body"))?
        .to_bytes())
}
async fn master(url: &Url, license: &[u8]) -> io::Result<PublicKey> {
    let cert: Cert = serde_json::from_slice(&http(url, "/api/secure/cert", None, 65536).await?)?;
    cert.verify(
        url.host_str().unwrap_or("").trim_matches(['[', ']']),
        license,
    )
}
/// 证书按主控地址记在内存里，过期前不再拉
static CERTS: Mutex<Vec<(String, i64, PublicKey)>> = Mutex::new(Vec::new());

/// 主控拿不到证书时回的 `{error, code, cause, retry_after}` 说成人话，口径同手机版的 certErrorReason
fn cert_error(v: &Value) -> String {
    let raw = v["error"].as_str().unwrap_or_default().trim();
    let retry = v["retry_after"].as_u64().unwrap_or(0);
    match v["code"].as_str().unwrap_or_default() {
        "no_domain" => "主控还没填对外域名，请管理员在面板「系统设置 → 主控地址」填好后重试".into(),
        "no_license" => "主控尚未激活许可证，无法登录客户端".into(),
        "domain_claimed" => "主控地址的域名已绑定在另一份许可证名下".into(),
        "backoff" if retry == 0 || raw.contains("签发中") => "主控正在签发证书，请稍后重试".into(),
        "backoff" => format!("上次签发证书失败，约 {retry} 秒后自动重试；原因：{raw}"),
        "issuer_error" => format!("主控向许可证服务申请证书失败：{raw}"),
        _ => raw.into(),
    }
}

async fn rpc_master(base: &str, agent: &str, license: &[u8], refresh: bool) -> io::Result<PublicKey> {
    let mut certs = CERTS.lock().unwrap().clone();
    certs.retain(|(b, expire, _)| *expire > now() / 1000 && !(refresh && b == base));
    if let Some((_, _, key)) = certs.iter().find(|(b, _, _)| b == base) {
        return Ok(*key);
    }
    let url = Url::parse(&format!("{base}/api/secure/cert")).map_err(|_| invalid("主控地址不对"))?;
    let (status, _, body) = crate::firewall::request_full(
        &url, http::Method::GET, &[("user-agent", agent)], vec![], false, 65536, Duration::from_secs(15)).await?;
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    if status != 200 || !v.is_object() {
        let reason = if v.is_object() { cert_error(&v) } else { "应答不是来自主控（多半是主控前面的 CDN / 反向代理），请确认主控地址与反代设置".into() };
        return Err(io::Error::other(format!("无法获取主控证书（HTTP {status}）：{reason}")));
    }
    let cert: Cert = serde_json::from_value(v)?;
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    let key = cert.verify(host, license).map_err(|_| invalid("主控证书没有通过验证，请核对主控地址与电视时间"))?;
    certs.push((base.to_owned(), cert.expire_unix, key));
    *CERTS.lock().unwrap() = certs;
    Ok(key)
}

/// 动作 `meowPanelRpc`：`{base, path, method, payload, token, agent}` → `{status, body}`。内层 JSON = payload 平铺 +
/// path / method / token / ts / nonce；成败看解密后的 JSON，HTTP 状态码只是带回去。
pub async fn rpc(arg: &Value) -> io::Result<Value> {
    rpc_with(arg, &license()?).await
}
async fn rpc_with(arg: &Value, license: &[u8]) -> io::Result<Value> {
    let text = |k: &str| arg[k].as_str().unwrap_or_default();
    let (base, path) = (text("base").trim_end_matches('/'), text("path"));
    let agent = Some(text("agent")).filter(|s| !s.is_empty()).unwrap_or("MeowX");
    let url = Url::parse(&format!("{base}/api/secure/rpc")).map_err(|_| invalid("主控地址不对"))?;
    let mut refresh = false;
    loop {
        let master = rpc_master(base, agent, license, refresh).await?;
        let keys = Keys::new(&master, "rpc")?;
        let mut inner = arg["payload"].as_object().cloned().unwrap_or_default();
        inner.insert("path".into(), json!(path));
        inner.insert("method".into(), json!(Some(text("method")).filter(|s| !s.is_empty()).unwrap_or("POST")));
        if !text("token").is_empty() {
            inner.insert("token".into(), json!(text("token")));
        }
        inner.insert("ts".into(), json!(now() / 1000));
        inner.insert("nonce".into(), json!(uuid::Uuid::from_bytes(random()?).to_string()));
        let nonce = random()?;
        let envelope = [&keys.hello[..], &nonce, &seal(&keys.send, nonce, &Value::Object(inner))?].concat();
        let (status, _, body) = crate::firewall::request_full(
            &url, http::Method::POST,
            &[("content-type", "application/octet-stream"), ("user-agent", agent)],
            envelope, false, 8 << 20, Duration::from_secs(20)).await?;
        if body.len() > 28 {
            let nonce = body[..12].try_into().unwrap();
            if let Ok(v) = open(&keys.recv, nonce, &mut body[12..].to_vec()) {
                return Ok(json!({"status": status, "body": v}));
            }
        }
        // 主控换过密钥：旧证书加密的请求它解不开，没有执行过，重拉证书再发一次
        let v: Value = serde_json::from_slice(&body).unwrap_or_default();
        if status == 400 && v["error"] == "bad envelope" && !refresh {
            refresh = true;
            continue;
        }
        let detail = match v["error"].as_str() {
            Some("bad envelope") => "主控拒绝了加密请求，请检查主控地址是否连到同一台主控",
            Some(other) => other,
            None if v.is_object() => "",
            None => "应答不是来自主控，请检查主控地址的反向代理",
        };
        return Err(io::Error::other(format!("主控应答异常（HTTP {status}）{detail}")));
    }
}

pub fn license() -> io::Result<Vec<u8>> {
    STANDARD.decode(LICENSE).map_err(io::Error::other)
}
fn auth(c: &super::panel::Channel) -> io::Result<Value> {
    let mut v =
        json!({"ts":now()/1000,"nonce":uuid::Uuid::from_bytes(random()?).simple().to_string()});
    if !c.token.is_empty() {
        v["token"] = json!(&c.token)
    } else {
        v["rt"] = json!(&c.rt)
    };
    Ok(v)
}
pub async fn pull(
    c: &super::panel::Channel,
    license: &[u8],
    mut event: impl FnMut(Value, i64) -> io::Result<Vec<Value>>,
) -> io::Result<()> {
    let url = Url::parse(&c.base).map_err(io::Error::other)?;
    let pk = master(&url, license).await?;
    for (path, kind) in [
        ("/user/forward/entry-state", "entry_snapshot"),
        ("/user/subscription-revs", "sub_snapshot"),
    ] {
        let start = now();
        let mut req = auth(c)?;
        req["path"] = json!(path);
        req["method"] = json!("GET");
        let k = Keys::new(&pk, "rpc")?;
        let nonce = random()?;
        let body = [
            k.hello.as_slice(),
            nonce.as_slice(),
            &seal(&k.send, nonce, &req)?,
        ]
        .concat();
        let Ok(raw) = http(&url, "/api/secure/rpc", Some(body), 4 << 20).await else {
            continue;
        };
        if raw.len() < 28 {
            continue;
        }
        let mut body = raw[12..].to_vec();
        let mut v = open(&k.recv, raw[..12].try_into().unwrap(), &mut body)?;
        if v.is_object() {
            v["type"] = json!(kind);
            event(v, start)?;
        }
    }
    Ok(())
}
type Ws = WebSocketStream<BoxStream>;
struct Frames {
    keys: Keys,
    sent: u64,
    next: u64,
}
impl Frames {
    async fn send(&mut self, ws: &mut Ws, v: &Value) -> io::Result<()> {
        let n = self.sent;
        self.sent = n.checked_add(1).ok_or(invalid("panel counter exhausted"))?;
        let b = [
            n.to_be_bytes().as_slice(),
            &seal(&self.keys.send, counter(n), v)?,
        ]
        .concat();
        timeout(Duration::from_secs(10), ws.send(Message::Binary(b.into())))
            .await?
            .map_err(io::Error::other)
    }
    fn receive(&mut self, bytes: &[u8]) -> io::Result<Value> {
        if bytes.len() < 24 {
            return Err(invalid("short panel frame"));
        }
        let n = u64::from_be_bytes(bytes[..8].try_into().unwrap());
        if n < self.next || n == u64::MAX {
            return Err(invalid("replayed panel frame"));
        }
        let v = open(&self.keys.recv, counter(n), &mut bytes[8..].to_vec())?;
        self.next = n + 1;
        Ok(v)
    }
}
pub async fn listen(
    c: &super::panel::Channel,
    license: &[u8],
    connected: impl FnOnce(),
    mut event: impl FnMut(Value, i64) -> io::Result<Vec<Value>>,
) -> io::Result<()> {
    let (mut ws, mut frames) = timeout(Duration::from_secs(20), async {
        let url = Url::parse(&c.base).map_err(io::Error::other)?;
        let pk = master(&url, license).await?;
        let keys = Keys::new(&pk, "ws")?;
        let mut target = url.clone();
        target
            .set_scheme(if url.scheme() == "https" { "wss" } else { "ws" })
            .map_err(|_| invalid("invalid panel scheme"))?;
        target.set_path("/api/secure/ws");
        let cfg = WebSocketConfig::default()
            .max_message_size(Some(4 << 20))
            .max_frame_size(Some(4 << 20));
        let (mut ws, _) = tokio_tungstenite::client_async_with_config(
            target.as_str(),
            dial(&url).await?,
            Some(cfg),
        )
        .await
        .map_err(io::Error::other)?;
        ws.send(Message::Binary(keys.hello.to_vec().into()))
            .await
            .map_err(io::Error::other)?;
        let mut frames = Frames {
            keys,
            sent: 0,
            next: 0,
        };
        let mut init = auth(c)?;
        init["caps"] = json!(["entry_v2", "sub_v2", "ack", "po0_v2"]);
        frames.send(&mut ws, &init).await?;
        Ok::<_, io::Error>((ws, frames))
    })
    .await??;
    connected();
    let period = Duration::from_secs(60);
    let mut ping = tokio::time::interval_at(Instant::now() + period, period);
    let mut last = Instant::now();
    loop {
        tokio::select! {
        frame=ws.next()=>{match frame.transpose().map_err(io::Error::other)?{Some(Message::Binary(b))=>{if let Ok(v)=frames.receive(&b){last=Instant::now();for ack in event(v,now())?{frames.send(&mut ws,&ack).await?;}}},Some(Message::Ping(_))=>{last=Instant::now();ws.flush().await.map_err(io::Error::other)?;},Some(Message::Pong(_))=>last=Instant::now(),None|Some(Message::Close(_))=>return Ok(()),_=>{}}},
        _=ping.tick()=>{if last.elapsed()>Duration::from_secs(130){return Err(invalid("panel heartbeat timeout"))}frames.send(&mut ws,&json!({"type":"ping"})).await?}
        }
    }
}

#[cfg(test)]
#[path = "panel_tests.rs"]
mod tests;
