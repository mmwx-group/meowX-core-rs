use crate::{
    carrier::{h2_connect, pipe, send_h2},
    config::invalid,
    transport::{BoxStream, Tls},
};
use bytes::{Buf, Bytes};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};
#[path = "xhttp_pool.rs"]
mod pool;
pub(crate) use pool::invalidate;
pub struct Dial {
    pub server: String,
    pub port: u16,
    pub ech: Option<Arc<crate::ech::Plan>>,
    pub reply: oneshot::Sender<io::Result<(BoxStream, Option<crate::ech::Selected>)>>,
}
#[path = "xhttp_h3.rs"]
mod http3;
pub(crate) enum Open {
    Tcp(Dial),
    Packet {
        server: String,
        port: u16,
        ech: Option<Arc<crate::ech::Plan>>,
        reply: oneshot::Sender<io::Result<http3::Socket>>,
    },
}
type Factory = mpsc::Sender<Open>;
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    One,
    Stream,
    Packet,
}
pub struct Plan {
    up: Arc<Endpoint>,
    down: Option<Arc<Endpoint>>,
    mode: Mode,
}
struct Endpoint {
    server: String,
    port: u16,
    host: String,
    path: String,
    tls: Option<Tls>,
    h2: bool,
    h3: bool,
    pool: Option<pool::Pool>,
    headers: HeaderMap,
    padding: (usize, usize),
    max_post: usize,
    no_grpc: bool,
}
fn range(v: &Value, default: (usize, usize), max: usize) -> io::Result<(usize, usize)> {
    if v.is_null() {
        return Ok(default);
    }
    fn num(v: &str) -> io::Result<usize> {
        v.trim().parse().map_err(|_| invalid("invalid XHTTP range"))
    }
    let (a, b) = if let Some(n) = v.as_u64() {
        (n as usize, n as usize)
    } else if let Some(s) = v.as_str() {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        (num(a)?, num(b)?)
    } else if let (Some(a), Some(b)) = (v["from"].as_u64(), v["to"].as_u64()) {
        (a as usize, b as usize)
    } else {
        return Err(invalid("invalid XHTTP range"));
    };
    if b < a || b > max {
        return Err(invalid("XHTTP range exceeds limit"));
    }
    Ok((a, b))
}
fn random() -> io::Result<u32> {
    let mut b = [0; 4];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| invalid("random source unavailable"))?;
    Ok(u32::from_be_bytes(b))
}
fn checked_keys(v: &Value, keys: &[&str]) -> io::Result<()> {
    if v.is_null() {
        return Ok(());
    }
    if !v
        .as_object()
        .is_some_and(|o| o.keys().all(|k| keys.contains(&k.as_str())))
    {
        return Err(invalid("unsupported XHTTP option"));
    }
    Ok(())
}
impl Plan {
    pub fn parse(node: &Value, roots: &[String]) -> io::Result<Self> {
        let opts = &node["xhttp-opts"];
        checked_keys(
            opts,
            &[
                "mode",
                "host",
                "path",
                "headers",
                "no-grpc-header",
                "x-padding-bytes",
                "sc-max-each-post-bytes",
                "download-settings",
                "reuse-settings",
            ],
        )?;
        let split = &opts["download-settings"];
        checked_keys(
            split,
            &[
                "server",
                "port",
                "tls",
                "servername",
                "alpn",
                "fingerprint",
                "client-fingerprint",
                "skip-cert-verify",
                "reality-opts",
                "host",
                "path",
                "headers",
                "reuse-settings",
            ],
        )?;
        let reality = !node["reality-opts"].is_null();
        let mode = match opts["mode"]
            .as_str()
            .or(node["mode"].as_str())
            .unwrap_or("auto")
        {
            "" | "auto" if reality && split.is_null() => Mode::One,
            "" | "auto" if reality => Mode::Stream,
            "" | "auto" | "packet-up" => Mode::Packet,
            "stream-one" => Mode::One,
            "stream-up" => Mode::Stream,
            _ => return Err(invalid("unsupported XHTTP mode")),
        };
        let (up, mode) = Endpoint::new(node, opts, &Value::Null, roots, mode)?;
        let down = if !split.is_null() && mode != Mode::One {
            Some(Arc::new(Endpoint::new(node, opts, split, roots, mode)?.0))
        } else {
            None
        };
        Ok(Self {
            up: Arc::new(up),
            down,
            mode,
        })
    }
    pub fn stream(self: &Arc<Self>, factory: Factory, share: bool) -> BoxStream {
        let plan = self.clone();
        if self.mode == Mode::One && self.up.h2 {
            return plan.h2_stream_one(factory, share);
        }
        pipe(move |app| async move {
            let mut id = [0; 16];
            SystemRandom::new()
                .fill(&mut id)
                .map_err(|_| invalid("random source unavailable"))?;
            id[6] = (id[6] & 15) | 64;
            id[8] = (id[8] & 63) | 128;
            let sid = uuid::Uuid::from_bytes(id).to_string();
            let (mut input, mut output) = tokio::io::split(app);
            let up = &plan.up;
            let down = plan.down.as_ref().unwrap_or(up);
            let up_h2 = if up.h2 {
                Some(up.h2_session(&factory, share).await?)
            } else {
                None
            };
            let up_h3 = if up.h3 {
                Some(Arc::new(
                    timeout(Duration::from_secs(12), http3::Session::open(up, &factory)).await??,
                ))
            } else {
                None
            };
            if plan.mode == Mode::One {
                return up_h3
                    .as_ref()
                    .ok_or(invalid("missing XHTTP/3 session"))?
                    .request(up.request("POST", "", None)?, &mut input, &mut output)
                    .await;
            }
            let down_h2 = if !down.h2 {
                None
            } else if plan.down.is_none() {
                up_h2.clone()
            } else {
                Some(down.h2_session(&factory, share).await?)
            };
            let down_h3 = if !down.h3 {
                None
            } else if plan.down.is_none() {
                up_h3.clone()
            } else {
                Some(Arc::new(
                    timeout(
                        Duration::from_secs(12),
                        http3::Session::open(down, &factory),
                    )
                    .await??,
                ))
            };
            let download = async {
                if let Some(session) = &down_h3 {
                    return session
                        .request(
                            down.request("GET", &sid, None)?,
                            &mut tokio::io::empty(),
                            &mut output,
                        )
                        .await;
                }
                if let Some(session) = &down_h2 {
                    let (resp, _) = down
                        .h2_request(session.clone(), "GET", &sid, true, None)
                        .await?;
                    receive_h2(resp, &mut output).await
                } else {
                    let resp = down.h1(&factory, "GET", &sid, Bytes::new()).await?;
                    let mut body = resp.into_body();
                    while let Some(frame) = body.frame().await {
                        if let Ok(bytes) = frame.map_err(io::Error::other)?.into_data() {
                            output.write_all(&bytes).await?
                        }
                    }
                    output.shutdown().await
                }
            };
            let upload = async {
                if plan.mode == Mode::Stream {
                    if let Some(session) = &up_h3 {
                        return session
                            .request(
                                up.request("POST", &sid, None)?,
                                &mut input,
                                &mut tokio::io::sink(),
                            )
                            .await;
                    }

                    let (resp, mut tx) = up
                        .h2_request(up_h2.as_ref().unwrap().clone(), "POST", &sid, false, None)
                        .await?;
                    let send = send_stream(&mut input, &mut tx);
                    let drain = async { receive_h2(resp, &mut tokio::io::sink()).await };
                    tokio::try_join!(send, drain)?;
                    return Ok(());
                }
                let mut buf = vec![0; up.max_post.min(65536)];
                let mut seq = 0u64;
                loop {
                    let n = input.read(&mut buf).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    let segment = format!("{sid}/{seq}");
                    seq += 1;
                    if let Some(session) = &up_h3 {
                        timeout(
                            Duration::from_secs(15),
                            session.request(
                                up.request("POST", &segment, Some(n))?,
                                &mut &buf[..n],
                                &mut tokio::io::sink(),
                            ),
                        )
                        .await??;
                        continue;
                    }
                    let bytes = Bytes::copy_from_slice(&buf[..n]);
                    if let Some(session) = up_h2.clone() {
                        let (resp, mut tx) = up
                            .h2_request(session, "POST", &segment, false, Some(n))
                            .await?;
                        send_h2(&mut tx, bytes).await?;
                        tx.send_data(Bytes::new(), true).map_err(io::Error::other)?;
                        let mut sink = tokio::io::sink();
                        timeout(Duration::from_secs(15), receive_h2(resp, &mut sink)).await??;
                    } else {
                        up.h1(&factory, "POST", &segment, bytes).await?;
                    }
                }
            };
            tokio::try_join!(upload, download)?;
            Ok(())
        })
    }

    fn h2_stream_one(self: Arc<Self>, factory: Factory, share: bool) -> BoxStream {
        let (app, mut input) = tokio::io::duplex(64 * 1024);
        let (frames, output) = mpsc::channel(8);
        let job = tokio::spawn(async move {
            let session = self.up.h2_session(&factory, share).await?;
            let (response, mut send) = self
                .up
                .h2_request(session.clone(), "POST", "", false, None)
                .await?;
            let upload = send_stream(&mut input, &mut send);
            let download = receive_h2_frames(response, frames);
            tokio::try_join!(upload, download)?;
            Ok(())
        });
        Box::new(H2StreamOne {
            app,
            output,
            pending: Bytes::new(),
            job,
            ended: false,
        })
    }
}
impl Endpoint {
    fn new(
        n: &Value,
        o: &Value,
        d: &Value,
        roots: &[String],
        mut mode: Mode,
    ) -> io::Result<(Self, Mode)> {
        let cfg = |k: &str| d.get(k).unwrap_or(&n[k]);
        let opt = |k: &str| d.get(k).unwrap_or(&o[k]);
        for k in [
            "servername",
            "fingerprint",
            "client-fingerprint",
            "path",
            "host",
            "server",
        ] {
            if let Some(v) = d.get(k) {
                if !v.is_string() {
                    return Err(invalid("invalid XHTTP download string"));
                }
            }
        }
        for k in ["tls", "skip-cert-verify"] {
            if let Some(v) = d.get(k) {
                if !v.is_boolean() {
                    return Err(invalid("invalid XHTTP download TLS flag"));
                }
            }
        }
        if let Some(v) = d.get("alpn") {
            if !v.as_array().is_some_and(|a| a.iter().all(Value::is_string)) {
                return Err(invalid("invalid XHTTP download ALPN"));
            }
        }
        let server = cfg("server")
            .as_str()
            .ok_or(invalid("missing XHTTP server"))?;
        let port = cfg("port")
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|v| *v != 0)
            .ok_or(invalid("invalid XHTTP port"))?;
        let sni = cfg("servername")
            .as_str()
            .or(n["sni"].as_str())
            .or(n["server"].as_str())
            .ok_or(invalid("missing XHTTP TLS name"))?;
        let host = opt("host")
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(sni);
        let path = opt("path")
            .as_str()
            .or(n["ws-opts"]["path"].as_str())
            .unwrap_or("/");
        let path = format!("/{}/", path.trim_matches('/')).replace("//", "/");
        let reality = cfg("reality-opts");
        let secure = cfg("tls").as_bool().unwrap_or(n["type"] == "trojan") || !reality.is_null();
        if !secure && !cfg("fingerprint").is_null() {
            return Err(invalid("XHTTP pin requires TLS"));
        }
        let http1 = secure && reality.is_null() && cfg("alpn") == &serde_json::json!(["http/1.1"]);
        if http1 {
            mode = Mode::Packet
        }
        let h3 = cfg("alpn")
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            == Some("h3");
        if h3 && (!secure || !reality.is_null()) {
            return Err(invalid("XHTTP/3 requires ordinary QUIC TLS"));
        }
        let h2 = !h3 && if secure { !http1 } else { mode != Mode::Packet };
        let tls = if secure {
            let pin = cfg("fingerprint")
                .as_str()
                .or(n["tls-fingerprint"].as_str())
                .map(crate::cert::parse)
                .transpose()?;
            if pin.is_some() && !reality.is_null() {
                return Err(invalid("certificate pin on REALITY is unsupported"));
            }
            let mut tls = Tls::with_trust(
                sni.into(),
                roots,
                &[if h3 {
                    "h3"
                } else if h2 {
                    "h2"
                } else {
                    "http/1.1"
                }
                .into()],
                pin,
                cfg("skip-cert-verify").as_bool().unwrap_or(false),
            )?;
            if !reality.is_null() {
                tls.reality = Some(
                    serde_json::from_value::<crate::reality::Options>(reality.clone())
                        .map_err(|_| invalid("invalid XHTTP REALITY options"))?
                        .parse()?,
                );
            }
            if reality.is_null() && !cfg("ech-opts").is_null() {
                let opts: crate::ech::Options = serde_json::from_value(cfg("ech-opts").clone())
                    .map_err(|_| invalid("invalid ECH options"))?;
                tls.ech = opts.plan(sni)?;
            }
            tls.set_profile(cfg("client-fingerprint").as_str())?;
            Some(tls)
        } else {
            None
        };
        let mut headers = HeaderMap::new();
        if let Some(map) = opt("headers").as_object() {
            for (k, v) in map {
                let name = HeaderName::from_bytes(k.as_bytes()).map_err(io::Error::other)?;
                if matches!(
                    name.as_str(),
                    "host"
                        | "content-type"
                        | "content-length"
                        | "referer"
                        | "connection"
                        | "transfer-encoding"
                        | "te"
                        | "upgrade"
                        | "keep-alive"
                        | "proxy-connection"
                ) {
                    continue;
                }
                headers.insert(
                    name,
                    HeaderValue::from_str(v.as_str().ok_or(invalid("invalid XHTTP header"))?)
                        .map_err(io::Error::other)?,
                );
            }
        }
        let padding = range(opt("x-padding-bytes"), (100, 1000), 16384)?;
        let max_post = range(
            opt("sc-max-each-post-bytes"),
            (1_000_000, 1_000_000),
            64 << 20,
        )?
        .0;
        if max_post == 0 {
            return Err(invalid("invalid XHTTP packet size"));
        }
        let endpoint = Self {
            server: server.into(),
            port,
            host: host.into(),
            path,
            tls,
            h2,
            h3,
            pool: pool::Pool::parse(opt("reuse-settings"))?,
            headers,
            padding,
            max_post,
            no_grpc: opt("no-grpc-header").as_bool().unwrap_or(false),
        };
        endpoint.request("GET", "", None)?;
        Ok((endpoint, mode))
    }
    async fn dial(&self, f: &Factory) -> io::Result<BoxStream> {
        timeout(Duration::from_secs(12), async {
            let mut retry = None;
            loop {
                let (tx, rx) = oneshot::channel();
                let ech = self.tls.as_ref().and_then(|t| t.ech.clone());
                f.send(Open::Tcp(Dial {
                    ech: if retry.is_none() { ech.clone() } else { None },
                    server: self.server.clone(),
                    port: self.port,
                    reply: tx,
                }))
                .await
                .map_err(|_| invalid("XHTTP session closed"))?;
                let (raw, initial) = rx.await.map_err(|_| invalid("XHTTP dial cancelled"))??;
                let Some(tls) = &self.tls else { return Ok(raw) };
                let mode = retry.as_ref().or(initial.as_ref());
                let prepared = mode.cloned().map(|mode| tls.encrypted(mode)).transpose()?;
                match prepared.as_ref().unwrap_or(tls).connect(raw).await {
                    Ok(wire) => return Ok(wire),
                    Err(err) => {
                        let Some(plan) = ech.as_deref().filter(|_| retry.is_none()) else {
                            return Err(err);
                        };
                        let Some(new) = crate::ech::retry(&err) else {
                            return Err(err);
                        };
                        plan.remember(&new);
                        retry = Some(new);
                    }
                }
            }
        })
        .await?
    }
    async fn h2_session(&self, f: &Factory, share: bool) -> io::Result<Arc<pool::Lease>> {
        if let Some(pool) = self.pool.as_ref().filter(|_| share) {
            return pool.lease(self, f).await;
        }
        Ok(pool::Lease::single(h2_connect(self.dial(f).await?).await?))
    }
    fn request(&self, method: &str, suffix: &str, len: Option<usize>) -> io::Result<Request<()>> {
        let path = format!("{}{suffix}", self.path);
        let uri = Uri::builder()
            .scheme(if self.tls.is_some() { "https" } else { "http" })
            .authority(self.host.as_str())
            .path_and_query(path.as_str())
            .build()
            .map_err(io::Error::other)?;
        let mut r = Request::builder()
            .method(method)
            .uri(if self.h2 || self.h3 {
                uri
            } else {
                path.parse().map_err(io::Error::other)?
            })
            .version(if self.h3 {
                Version::HTTP_3
            } else if self.h2 {
                Version::HTTP_2
            } else {
                Version::HTTP_11
            })
            .body(())
            .map_err(io::Error::other)?;
        *r.headers_mut() = self.headers.clone();
        if !self.h2 && !self.h3 {
            r.headers_mut()
                .insert("host", self.host.parse().map_err(io::Error::other)?);
        }
        let (a, b) = self.padding;
        let n = (a + random()? as usize % (1 + b - a)).max(1);
        r.headers_mut().insert(
            "referer",
            format!("https://{}/?x_padding={}", self.host, "X".repeat(n))
                .parse()
                .map_err(io::Error::other)?,
        );
        if let Some(n) = len {
            r.headers_mut().insert("content-length", n.into());
        }
        if method == "POST" && !self.no_grpc {
            let t = if len.is_some() {
                "application/octet-stream"
            } else {
                "application/grpc"
            };
            r.headers_mut()
                .insert("content-type", HeaderValue::from_static(t));
        }
        Ok(r)
    }
    async fn h2_request(
        &self,
        s: Arc<pool::Lease>,
        method: &str,
        path: &str,
        end: bool,
        len: Option<usize>,
    ) -> io::Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>)> {
        s.request()
            .ready()
            .await
            .map_err(io::Error::other)?
            .send_request(self.request(method, path, len)?, end)
            .map_err(io::Error::other)
    }
    async fn h1(
        &self,
        f: &Factory,
        method: &str,
        path: &str,
        body: Bytes,
    ) -> io::Result<http::Response<hyper::body::Incoming>> {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(self.dial(f).await?))
                .await
                .map_err(io::Error::other)?;
        tokio::spawn(conn);
        let req = self
            .request(method, path, (method == "POST").then_some(body.len()))?
            .map(|_| Full::new(body));
        let resp = timeout(Duration::from_secs(15), sender.send_request(req))
            .await?
            .map_err(io::Error::other)?;
        if resp.status() != 200 {
            return Err(invalid("XHTTP request refused"));
        }
        Ok(resp)
    }
}
async fn send_stream(
    r: &mut (impl tokio::io::AsyncRead + Unpin),
    s: &mut h2::SendStream<Bytes>,
) -> io::Result<()> {
    let mut buf = vec![0; 32768];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        send_h2(s, Bytes::copy_from_slice(&buf[..n])).await?;
    }
    s.send_data(Bytes::new(), true).map_err(io::Error::other)
}
async fn receive_h2(
    resp: h2::client::ResponseFuture,
    out: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let mut body = h2_response_body(resp).await?;
    while let Some(chunk) = body.data().await {
        let b = chunk.map_err(io::Error::other)?;
        out.write_all(&b).await?;
        body.flow_control()
            .release_capacity(b.len())
            .map_err(io::Error::other)?;
    }
    out.shutdown().await
}

async fn h2_response_body(response: h2::client::ResponseFuture) -> io::Result<h2::RecvStream> {
    let response = response.await.map_err(io::Error::other)?;
    if response.status() != 200 {
        return Err(invalid("XHTTP request refused"));
    }
    Ok(response.into_body())
}

// Transfer ownership of H2 DATA to the reader. The bounded queue lets the
// receiver continue while the application waits for its local socket.
async fn receive_h2_frames(
    response: h2::client::ResponseFuture,
    frames: mpsc::Sender<Bytes>,
) -> io::Result<()> {
    let mut body = h2_response_body(response).await?;
    while let Some(frame) = body.data().await {
        let bytes = frame.map_err(io::Error::other)?;
        let size = bytes.len();
        if frames.send(bytes).await.is_err() {
            break;
        }
        body.flow_control()
            .release_capacity(size)
            .map_err(io::Error::other)?;
    }
    Ok(())
}

struct H2StreamOne {
    app: DuplexStream,
    output: mpsc::Receiver<Bytes>,
    pending: Bytes,
    job: JoinHandle<io::Result<()>>,
    ended: bool,
}

impl Drop for H2StreamOne {
    fn drop(&mut self) {
        self.job.abort();
    }
}

impl AsyncRead for H2StreamOne {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = out.filled().len();
        while out.remaining() > 0 {
            if self.pending.is_empty() {
                match self.output.poll_recv(cx) {
                    Poll::Ready(Some(bytes)) => {
                        self.pending = bytes;
                        continue;
                    }
                    Poll::Ready(None) => {
                        if !self.ended && out.filled().len() == before {
                            if let Poll::Ready(result) = Pin::new(&mut self.job).poll(cx) {
                                self.ended = true;
                                return Poll::Ready(result.map_err(io::Error::other)?);
                            }
                        }
                        break;
                    }
                    Poll::Pending if out.filled().len() == before => return Poll::Pending,
                    Poll::Pending => break,
                }
            }
            let n = out.remaining().min(self.pending.len());
            out.put_slice(&self.pending[..n]);
            self.pending.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2StreamOne {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.app).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.app).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.app).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::future::poll_fn;

    // 服务端任务特意把连接驱动的句柄交回来，读完后由测试 abort；不是漏了 await
    #[allow(clippy::async_yields_async)]
    #[tokio::test]
    async fn h2_stream_one_queues_partial_data_and_releases_window_capacity() {
        let exchange = async {
            let (client, server) = tokio::io::duplex(8192);
            let serving = tokio::spawn(async move {
                let mut server = h2::server::handshake(server).await.unwrap();
                let (_, mut tx) = server.accept().await.unwrap().unwrap();
                let driver =
                    tokio::spawn(async move { poll_fn(|cx| server.poll_closed(cx)).await });
                let mut out = tx.send_response(http::Response::new(()), false).unwrap();
                send_h2(&mut out, Bytes::from(vec![7; 160_000]))
                    .await
                    .unwrap();
                out.send_data(Bytes::new(), true).unwrap();
                driver
            });
            let (sender, conn) = h2::client::Builder::new()
                .initial_window_size(1024)
                .handshake::<_, Bytes>(client)
                .await
                .unwrap();
            let client_driver = tokio::spawn(conn);
            let req = Request::post("https://example.test/bench/")
                .body(())
                .unwrap();
            let (response, _) = sender
                .ready()
                .await
                .unwrap()
                .send_request(req, true)
                .unwrap();
            let (app, _unused) = tokio::io::duplex(64);
            let (frames, output) = mpsc::channel(2);
            let job = tokio::spawn(receive_h2_frames(response, frames));
            let mut stream = H2StreamOne {
                app,
                output,
                pending: Bytes::new(),
                job,
                ended: false,
            };
            let mut total = 0;
            let mut buf = [0; 183];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                assert!(buf[..n].iter().all(|b| *b == 7));
                total += n;
            }
            assert_eq!(total, 160_000);
            serving.await.unwrap().abort();
            client_driver.abort();
        };
        timeout(Duration::from_secs(3), exchange).await.unwrap();
    }
}
