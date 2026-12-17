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
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{timeout, Instant};
use tokio_tungstenite::{
    tungstenite::{protocol::WebSocketConfig, Message},
    WebSocketStream,
};
use url::Url;
use x25519_dalek::{PublicKey, StaticSecret};

const LICENSE: &str = "/cKXW8AIOPE6ChoZtXjP8N+KkIYvKLvnpLyaLPrpTQM=";
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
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
fn derive(shared: &[u8], salt: &[u8], label: &[u8]) -> io::Result<aead::LessSafeKey> {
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
fn seal(k: &aead::LessSafeKey, nonce: [u8; 12], v: &Value) -> io::Result<Vec<u8>> {
    let mut b = serde_json::to_vec(v)?;
    k.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::empty(),
        &mut b,
    )
    .map_err(|_| invalid("cannot seal panel frame"))?;
    Ok(b)
}
fn open(k: &aead::LessSafeKey, nonce: [u8; 12], b: &mut [u8]) -> io::Result<Value> {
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
