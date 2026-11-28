//! TS2021 control session over a caller-supplied protected socket and authenticated control key.
//! Registration and first network map are independent of the subsequent mesh data plane.
pub mod derp;
pub mod disco;
mod noise;
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::{Buf, Bytes, BytesMut};
use serde_json::{json, Value};
use std::io;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    task::JoinHandle,
};
pub use x25519_dalek::{PublicKey, StaticSecret};
/// 报给控制服务器的能力版本（tailcfg.CapabilityVersion）。121 起认设备中继的 disco 消息（120）与中继端点分配（121），
/// 官方 tailscaled 只向能力版本 ≥121 的对端发起 / 接受设备中继。116–119 是 MagicDNS AAAA、结构化健康消息、
/// Hostinfo.StateEncrypted / Location.Priority，都是可选的，不影响这里的控制面与数据面。
pub const CAPABILITY_VERSION: u16 = 121;
fn bad(text: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text)
}
pub struct Identity {
    pub machine: StaticSecret,
    pub node: StaticSecret,
    pub disco: StaticSecret,
}
impl Identity {
    pub fn generate() -> io::Result<Self> {
        Ok(Self {
            machine: noise::secret()?,
            node: noise::secret()?,
            disco: noise::secret()?,
        })
    }
}
fn public(prefix: &str, key: &StaticSecret) -> String {
    let mut out = prefix.to_owned();
    for b in PublicKey::from(key).as_bytes() {
        use std::fmt::Write;
        write!(out, "{b:02x}").unwrap()
    }
    out
}
async fn encode_records<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut read: R,
    mut write: W,
    mut tx: noise::Cipher,
) -> io::Result<()> {
    let mut buf = [0; 4077];
    loop {
        let n = read.read(&mut buf).await?;
        if n == 0 {
            return write.shutdown().await;
        }
        let mut p = buf[..n].to_vec();
        tx.seal(&mut p, &[])?;
        write
            .write_all(&[4, (p.len() >> 8) as u8, p.len() as u8])
            .await?;
        write.write_all(&p).await?;
    }
}
async fn decode_records<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut read: R,
    mut write: W,
    mut rx: noise::Cipher,
) -> io::Result<()> {
    let mut pending = vec![];
    let mut prefix = true;
    let mut skip = 0;
    loop {
        let kind = read.read_u8().await?;
        let n = usize::from(read.read_u16().await?);
        if kind != 4 || !(16..=4093).contains(&n) {
            return Err(bad("invalid TS2021 record"));
        }
        let mut p = vec![0; n];
        read.read_exact(&mut p).await?;
        rx.open(&mut p, &[])?;
        if prefix {
            pending.extend_from_slice(&p);
            if pending.len() < 9 {
                continue;
            }
            if pending[..5] == [255, 255, 255, 84, 83] {
                skip = u32::from_be_bytes(pending[5..9].try_into().unwrap()) as usize;
                if skip > 1 << 20 {
                    return Err(bad("oversized TS2021 early payload"));
                }
                skip += 9;
            }
            p = std::mem::take(&mut pending);
            prefix = false;
        }
        let discard = skip.min(p.len());
        skip -= discard;
        write.write_all(&p[discard..]).await?;
    }
}
struct Tasks(Vec<JoinHandle<()>>);
impl Drop for Tasks {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort()
        }
    }
}
pub struct Session {
    h2: h2::client::SendRequest<Bytes>,
    authority: http::uri::Authority,
    _tasks: Tasks,
}
impl Session {
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        mut socket: S,
        authority: http::uri::Authority,
        machine: &StaticSecret,
        control_key: PublicKey,
    ) -> io::Result<Self> {
        let (state, msg) = noise::Handshake::start(machine, control_key)?;
        let header=format!("POST /ts2021 HTTP/1.1\r\nHost: {authority}\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\nX-Tailscale-Handshake: {}\r\nContent-Length: 0\r\n\r\n",STANDARD.encode(msg));
        socket.write_all(header.as_bytes()).await?;
        check_upgrade(&mut socket, "tailscale-control-protocol").await?;
        let mut response = [0; 51];
        socket.read_exact(&mut response).await?;
        let (tx, rx) = state.finish(machine, &response)?;
        let (wire_in, wire_out) = tokio::io::split(socket);
        let (http2, pipe) = tokio::io::duplex(65536);
        let (plain_in, plain_out) = tokio::io::split(pipe);
        let mut tasks = Tasks(vec![
            tokio::spawn(async move {
                let _ = encode_records(plain_in, wire_out, tx).await;
            }),
            tokio::spawn(async move {
                let _ = decode_records(wire_in, plain_out, rx).await;
            }),
        ]);
        let (h2, driver) = h2::client::handshake(http2)
            .await
            .map_err(io::Error::other)?;
        tasks.0.push(tokio::spawn(async move {
            let _ = driver.await;
        }));
        Ok(Self {
            h2,
            authority,
            _tasks: tasks,
        })
    }
    async fn request(&mut self, path: &str, body: Value) -> io::Result<h2::RecvStream> {
        let bytes = serde_json::to_vec(&body).map_err(io::Error::other)?;
        if bytes.len() > 65535 {
            return Err(bad("oversized Tailscale request"));
        }
        let request = http::Request::post(format!("https://{}{path}", self.authority))
            .header("content-type", "application/json")
            .body(())
            .map_err(io::Error::other)?;
        let mut sender = self.h2.clone().ready().await.map_err(io::Error::other)?;
        let (response, mut stream) = sender
            .send_request(request, false)
            .map_err(io::Error::other)?;
        stream
            .send_data(bytes.into(), true)
            .map_err(io::Error::other)?;
        let response = response.await.map_err(io::Error::other)?;
        if !response.status().is_success() {
            return Err(bad("control HTTP request rejected"));
        }
        Ok(response.into_body())
    }
    async fn register_request(&mut self, request: Value) -> io::Result<Value> {
        let mut body = self.request("/machine/register", request).await?;
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(io::Error::other)?;
            if data.len() + chunk.len() > 65536 {
                return Err(bad("oversized registration response"));
            }
            body.flow_control()
                .release_capacity(chunk.len())
                .map_err(io::Error::other)?;
            data.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&data).map_err(io::Error::other)
    }
    pub async fn register_ephemeral(
        &mut self,
        keys: &Identity,
        hostname: &str,
        auth_key: &str,
    ) -> io::Result<()> {
        self.register(keys, hostname, auth_key, true).await
    }
    pub async fn register(
        &mut self,
        keys: &Identity,
        hostname: &str,
        auth_key: &str,
        ephemeral: bool,
    ) -> io::Result<()> {
        self.register_with_login(keys, hostname, auth_key, ephemeral, |_| {
            Err(bad("interactive login required"))
        })
        .await
    }
    pub async fn register_with_login(
        &mut self,
        keys: &Identity,
        hostname: &str,
        auth_key: &str,
        ephemeral: bool,
        mut login: impl FnMut(&str) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut request = json!({
            "Version": CAPABILITY_VERSION, "NodeKey": public("nodekey:", &keys.node), "Ephemeral": ephemeral,
            "Hostinfo": {"Hostname": hostname, "OS": "android", "IPNVersion": "MeowX"}
        });
        if !auth_key.is_empty() {
            request["Auth"] = json!({"AuthKey": auth_key});
        }
        loop {
            let answer = self.register_request(request.clone()).await?;
            if answer["NodeKeyExpired"] == true
                || answer["Error"].as_str().is_some_and(|e| !e.is_empty())
            {
                return Err(bad("Tailscale registration rejected"));
            }
            if let Some(url) = answer["AuthURL"].as_str().filter(|s| !s.is_empty()) {
                let uri = url
                    .parse::<http::Uri>()
                    .map_err(|_| bad("invalid Tailscale login URL"))?;
                if url.len() > 4096
                    || uri.scheme_str() != Some("https")
                    || uri.host().is_none()
                    || uri.authority().is_some_and(|s| s.as_str().contains('@'))
                {
                    return Err(bad("invalid Tailscale login URL"));
                }
                login(url)?;
                request["Followup"] = json!(url);
                continue;
            }
            if answer["MachineAuthorized"] != true {
                return Err(bad("Tailscale machine authorization required"));
            }
            return Ok(());
        }
    }
    pub async fn first_network_map(
        &mut self,
        keys: &Identity,
        hostname: &str,
    ) -> io::Result<Value> {
        let mut stream = self.map_stream(keys, hostname, 0).await?;
        loop {
            let map = stream.next().await?;
            if map["Node"].is_object() {
                return Ok(map);
            }
        }
    }
    pub async fn map_stream(
        &mut self,
        keys: &Identity,
        hostname: &str,
        region: u16,
    ) -> io::Result<MapStream> {
        let mut host = json!({"Hostname":hostname,"OS":"android","IPNVersion":"MeowX"});
        if region != 0 {
            host["NetInfo"] = json!({"PreferredDERP":region});
        }
        let response=self.request("/machine/map",json!({"Version":CAPABILITY_VERSION,"NodeKey":public("nodekey:",&keys.node),"DiscoKey":public("discokey:",&keys.disco),"Stream":true,"KeepAlive":true,"Hostinfo":host})).await?;
        Ok(MapStream {
            response,
            buffer: BytesMut::new(),
        })
    }
}
pub struct MapStream {
    response: h2::RecvStream,
    buffer: BytesMut,
}
impl MapStream {
    pub async fn next(&mut self) -> io::Result<Value> {
        const LIMIT: usize = 4 << 20;
        loop {
            if self.buffer.len() >= 4 {
                let size = u32::from_le_bytes(self.buffer[..4].try_into().unwrap()) as usize;
                if size > LIMIT {
                    return Err(bad("oversized network map"));
                }
                if self.buffer.len() >= size + 4 {
                    self.buffer.advance(4);
                    return serde_json::from_slice(&self.buffer.split_to(size))
                        .map_err(io::Error::other);
                }
            }
            let data = self
                .response
                .data()
                .await
                .ok_or(bad("control stream closed"))?
                .map_err(io::Error::other)?;
            self.response
                .flow_control()
                .release_capacity(data.len())
                .map_err(io::Error::other)?;
            self.buffer.extend_from_slice(&data);
        }
    }
}

async fn check_upgrade<S: AsyncRead + Unpin>(socket: &mut S, protocol: &str) -> io::Result<()> {
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 8192 {
            return Err(bad("oversized upgrade header"));
        }
        head.push(socket.read_u8().await?)
    }
    let head = std::str::from_utf8(&head).map_err(|_| bad("invalid upgrade header"))?;
    if head
        .lines()
        .next()
        .and_then(|s| s.split_ascii_whitespace().nth(1))
        != Some("101")
        || !head.lines().any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("upgrade") && v.trim().eq_ignore_ascii_case(protocol)
            })
        })
    {
        return Err(bad("HTTP upgrade rejected"));
    }
    Ok(())
}
