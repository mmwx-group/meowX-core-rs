use crate::{
    config::{invalid, Kind},
    transport::BoxStream,
};
mod grpc;
use bytes::Bytes;
use futures_util::{future::poll_fn, SinkExt, StreamExt};
use http::{HeaderName, HeaderValue, Uri};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    task::JoinHandle,
};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct WsOptions {
    path: String,
    headers: BTreeMap<String, String>,
    max_early_data: usize,
    v2ray_http_upgrade: bool,
    v2ray_http_upgrade_fast_open: bool,
    early_data_header_name: String,
}
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct GrpcOptions {
    grpc_service_name: String,
}
#[derive(Default)]
pub enum Carrier {
    #[default]
    Tcp,
    Ws {
        uri: Uri,
        headers: http::HeaderMap,
        early: usize,
        early_header: Option<HeaderName>,
    },
    Upgrade {
        request: Vec<u8>,
        fast_open: bool,
    },
    Grpc(Uri, grpc::Pool),
    H2(Vec<Uri>),
    Http(crate::http_carrier::HttpHeader),
}
impl Carrier {
    pub fn new(
        net: Option<&str>,
        ws: Option<WsOptions>,
        grpc: Option<GrpcOptions>,
        host: &str,
        secure: bool,
        kind: Kind,
    ) -> io::Result<Self> {
        let net = net.unwrap_or("tcp");
        if net == "tcp" {
            return Ok(Self::Tcp);
        }
        if !matches!(
            kind,
            Kind::Vless | Kind::Vmess | Kind::Trojan | Kind::Anytls | Kind::Http | Kind::Socks5
        ) {
            return Err(invalid("unsupported network on this outbound"));
        }
        match net {
            "grpc" => {
                let service = grpc.unwrap_or_default().grpc_service_name;
                let service = service.trim();
                let service = if service.is_empty() {
                    "GunService"
                } else {
                    service
                };
                Ok(Self::Grpc(uri(secure, host, &format!("/{service}/Tun"))?, Default::default()))
            }
            "ws" | "httpupgrade" => {
                let o = ws.unwrap_or_default();
                let mut authority = host.to_owned();
                let mut headers = http::HeaderMap::new();
                for (k, v) in o.headers {
                    let key = HeaderName::from_bytes(k.as_bytes()).map_err(io::Error::other)?;
                    let val = HeaderValue::from_str(&v).map_err(io::Error::other)?;
                    if key == http::header::HOST {
                        authority = v;
                        continue;
                    }
                    if key == http::header::CONNECTION
                        || key == http::header::UPGRADE
                        || key.as_str().starts_with("sec-websocket-")
                    {
                        return Err(invalid("reserved WebSocket upgrade header"));
                    }
                    headers.insert(key, val);
                }
                let path = if o.path.is_empty() { "/" } else { &o.path };
                let mut url = uri(secure, &authority, path)?.into_parts();
                if net == "httpupgrade" || o.v2ray_http_upgrade {
                    let path = url
                        .path_and_query
                        .as_ref()
                        .ok_or(invalid("missing HTTPUpgrade path"))?;
                    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n").into_bytes();
                    for (name, value) in headers.iter() {
                        if matches!(name.as_str(), "content-length" | "transfer-encoding") {
                            return Err(invalid("reserved HTTPUpgrade framing header"));
                        }
                        request.extend(name.as_str().bytes());
                        request.extend(b": ");
                        request.extend(value.as_bytes());
                        request.extend(b"\r\n");
                    }
                    request.extend(b"\r\n");
                    return Ok(Self::Upgrade {
                        request,
                        fast_open: o.v2ray_http_upgrade_fast_open,
                    });
                }
                url.scheme = Some(if secure { "wss" } else { "ws" }.parse().unwrap());
                let url = Uri::from_parts(url).map_err(io::Error::other)?;
                let early_header = if o.early_data_header_name.is_empty() {
                    None
                } else {
                    Some(
                        HeaderName::from_bytes(o.early_data_header_name.as_bytes())
                            .map_err(io::Error::other)?,
                    )
                };
                if early_header.as_ref().is_some_and(|h| {
                    matches!(
                        h.as_str(),
                        "connection" | "upgrade" | "host" | "content-length" | "transfer-encoding"
                    ) || (h.as_str().starts_with("sec-websocket-")
                        && h.as_str() != "sec-websocket-protocol")
                }) {
                    return Err(invalid("reserved WebSocket early data header"));
                }
                if o.max_early_data > 8192 {
                    return Err(invalid("WebSocket early data exceeds header limit"));
                }
                Ok(Self::Ws {
                    uri: url,
                    headers,
                    early: o.max_early_data,
                    early_header,
                })
            }
            _ => Err(invalid("unsupported stream network")),
        }
    }
    pub fn alpn(&self, configured: &[String]) -> Vec<String> {
        match self {
            Self::H2(_) | Self::Grpc(..) => vec!["h2".into()],
            Self::Ws { .. } | Self::Upgrade { .. } => vec!["http/1.1".into()],
            Self::Tcp | Self::Http(_) => configured.to_vec(),
        }
    }
    /// gRPC 节点已有可用的 h2 连接时直接开新流，调用方不必再拨号和握手 TLS
    pub async fn reuse(&self) -> Option<BoxStream> {
        match self {
            Self::Grpc(uri, pool) => pool.reuse(uri).await,
            _ => None,
        }
    }
    /// 同 open，gRPC 新连接放进节点的连接池供后续复用
    pub async fn open_pooled(&self, wire: BoxStream) -> io::Result<BoxStream> {
        match self {
            Self::Grpc(uri, pool) => pool.connect(wire, uri).await,
            _ => self.open(wire).await,
        }
    }
    pub async fn open(&self, wire: BoxStream) -> io::Result<BoxStream> {
        match self {
            Self::Tcp => Ok(wire),
            Self::Http(header) => header.stream(wire),
            Self::Upgrade { request, fast_open } => http_upgrade(wire, request, *fast_open).await,
            Self::H2(uris) => crate::http_carrier::h2(wire, uris).await,
            Self::Grpc(uri, _) => grpc::connect(wire, uri).await,
            Self::Ws {
                uri,
                headers,
                early,
                early_header,
            } => {
                let mut request = uri
                    .to_string()
                    .into_client_request()
                    .map_err(io::Error::other)?;
                request.headers_mut().extend(headers.clone());
                let early = *early;
                let header = early_header.clone();
                if early == 0 {
                    let (ws, _) = tokio_tungstenite::client_async(request, wire)
                        .await
                        .map_err(io::Error::other)?;
                    Ok(Box::new(WsStream::new(ws)))
                } else {
                    Ok(pipe(move |mut app| async move {
                        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
                        let mut buf = vec![0; early];
                        let n = app.read(&mut buf).await?;
                        if n == 0 {
                            return Ok(());
                        }
                        let encoded = URL_SAFE_NO_PAD.encode(&buf[..n]);
                        if let Some(header) = header {
                            request.headers_mut().insert(
                                header,
                                HeaderValue::from_str(&encoded).map_err(io::Error::other)?,
                            );
                        } else {
                            *request.uri_mut() = format!("{}{encoded}", request.uri())
                                .parse()
                                .map_err(io::Error::other)?;
                        }
                        let ws = if request.headers().contains_key("sec-websocket-protocol") {
                            early_upgrade(request, wire).await?
                        } else {
                            tokio_tungstenite::client_async(request, wire)
                                .await
                                .map_err(io::Error::other)?
                                .0
                        };
                        websocket(app, ws).await
                    }))
                }
            }
        }
    }
}
// The HTTPUpgrade data stream is raw, including bytes received alongside the 101.
async fn http_upgrade(
    mut wire: BoxStream,
    request: &[u8],
    fast_open: bool,
) -> io::Result<BoxStream> {
    wire.write_all(request).await?;
    wire.flush().await?;
    let mut wire = tokio::io::BufReader::new(wire);
    if !fast_open {
        read_upgrade(&mut wire).await?;
        return Ok(Box::new(wire));
    }
    Ok(pipe(move |app| async move {
        let (mut reader, mut writer) = tokio::io::split(wire);
        let (mut src, mut dst) = tokio::io::split(app);
        let upload = async {
            tokio::io::copy(&mut src, &mut writer).await?;
            writer.shutdown().await
        };
        let download = async {
            read_upgrade(&mut reader).await?;
            tokio::io::copy(&mut reader, &mut dst).await?;
            dst.shutdown().await
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    }))
}

async fn read_upgrade(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let mut head = Vec::with_capacity(256);
    while head.len() < 16384 {
        head.push(reader.read_u8().await?);
        if head.ends_with(b"\r\n\r\n") {
            let mut headers = [httparse::EMPTY_HEADER; 64];
            let mut response = httparse::Response::new(&mut headers);
            response.parse(&head).map_err(io::Error::other)?;
            let token = |key: &str, expected: &str| {
                response
                    .headers
                    .iter()
                    .filter(|h| h.name.eq_ignore_ascii_case(key))
                    .filter_map(|h| std::str::from_utf8(h.value).ok())
                    .flat_map(|s| s.split(','))
                    .any(|t| t.trim().eq_ignore_ascii_case(expected))
            };
            return if response.code == Some(101)
                && token("connection", "upgrade")
                && token("upgrade", "websocket")
            {
                Ok(())
            } else {
                Err(invalid("invalid HTTPUpgrade response"))
            };
        }
    }
    Err(invalid("HTTPUpgrade response header too large"))
}

// Xray can consume the early-data subprotocol without echoing it. Validate the
// HTTP upgrade and challenge, and keep any frame bytes read with the response.
async fn early_upgrade(
    mut req: http::Request<()>,
    wire: BoxStream,
) -> io::Result<tokio_tungstenite::WebSocketStream<BoxStream>> {
    use hyper_util::rt::TokioIo;
    use tokio_tungstenite::tungstenite::{handshake::derive_accept_key, protocol::Role};
    let challenge = derive_accept_key(req.headers()["sec-websocket-key"].as_bytes());
    let protocol = req.headers()["sec-websocket-protocol"].clone();
    *req.uri_mut() = req
        .uri()
        .path_and_query()
        .ok_or(invalid("missing WS path"))?
        .as_str()
        .parse()
        .map_err(io::Error::other)?;
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(wire))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(conn.with_upgrades());
    let resp = tx
        .send_request(req.map(|_| http_body_util::Empty::<Bytes>::new()))
        .await
        .map_err(io::Error::other)?;
    let token = |key: &str, value: &str| {
        resp.headers()
            .get_all(key)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| v.trim().eq_ignore_ascii_case(value))
    };
    if resp.status() != 101
        || !token("connection", "upgrade")
        || !token("upgrade", "websocket")
        || resp
            .headers()
            .get("sec-websocket-accept")
            .is_none_or(|v| v != challenge.as_str())
        || resp.headers().contains_key("sec-websocket-extensions")
        || resp
            .headers()
            .get("sec-websocket-protocol")
            .is_some_and(|v| v != protocol)
    {
        return Err(invalid("invalid early-data WebSocket upgrade"));
    }
    let raw = hyper::upgrade::on(resp).await.map_err(io::Error::other)?;
    Ok(tokio_tungstenite::WebSocketStream::from_raw_socket(
        Box::new(TokioIo::new(raw)) as BoxStream,
        Role::Client,
        None,
    )
    .await)
}
fn uri(tls: bool, host: &str, path: &str) -> io::Result<Uri> {
    if !path.starts_with('/') {
        return Err(invalid("transport path must start with /"));
    }
    Uri::builder()
        .scheme(if tls { "https" } else { "http" })
        .authority(host)
        .path_and_query(path)
        .build()
        .map_err(io::Error::other)
}

struct Pipe {
    socket: DuplexStream,
    job: JoinHandle<io::Result<()>>,
    ended: bool,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.job.abort();
    }
}
impl AsyncRead for Pipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = out.filled().len();
        let space = out.remaining();
        match Pin::new(&mut self.socket).poll_read(cx, out) {
            Poll::Ready(Ok(())) if space > 0 && before == out.filled().len() && !self.ended => {
                // A graceful remote half-close may precede completion of the upload.
                if let Poll::Ready(result) = Pin::new(&mut self.job).poll(cx) {
                    self.ended = true;
                    return Poll::Ready(result.map_err(io::Error::other)?);
                }
                Poll::Ready(Ok(()))
            }
            v => v,
        }
    }
}
impl AsyncWrite for Pipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}
pub(crate) fn pipe<F: Future<Output = io::Result<()>> + Send + 'static>(
    run: impl FnOnce(DuplexStream) -> F,
) -> BoxStream {
    let (socket, peer) = tokio::io::duplex(65536);
    Box::new(Pipe {
        socket,
        job: tokio::spawn(run(peer)),
        ended: false,
    })
}
/// WebSocket 直接当字节流用：读时取出二进制帧，写时每次最多 32 KiB 打成一帧（与原先的帧大小一致）。
/// 以前经一条 64 KiB 的 duplex 和一个转发任务中转，多一次拷贝、多一个任务。带 early data 的握手要先读到
/// App 的首包，仍走 websocket() 中转。
struct WsStream {
    ws: tokio_tungstenite::WebSocketStream<BoxStream>,
    pending: Bytes,
    eof: bool,
}
impl WsStream {
    fn new(ws: tokio_tungstenite::WebSocketStream<BoxStream>) -> Self {
        Self { ws, pending: Bytes::new(), eof: false }
    }
}
impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                let n = self.pending.len().min(out.remaining());
                out.put_slice(&self.pending.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if self.eof || out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            // tungstenite 读的时候会顺带把待发的数据和 pong 冲出去
            match std::task::ready!(futures_util::Stream::poll_next(Pin::new(&mut self.ws), cx)) {
                Some(Ok(Message::Binary(bytes))) => self.pending = bytes,
                Some(Ok(Message::Close(_))) | None => self.eof = true,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(_)) => return Poll::Ready(Err(invalid("unexpected WebSocket message"))),
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            }
        }
    }
}
impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        use futures_util::Sink;
        let mut ws = Pin::new(&mut self.ws);
        std::task::ready!(ws.as_mut().poll_ready(cx)).map_err(io::Error::other)?;
        let n = buf.len().min(32768);
        ws.as_mut()
            .start_send(Message::Binary(Bytes::copy_from_slice(&buf[..n])))
            .map_err(io::Error::other)?;
        // 原先的中转任务每帧都 flush。这里尽量当场发出去；发不完的留给下次写、flush 或读
        if let Poll::Ready(Err(e)) = ws.poll_flush(cx) {
            return Poll::Ready(Err(io::Error::other(e)));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_util::Sink::poll_flush(Pin::new(&mut self.ws), cx).map_err(io::Error::other)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        futures_util::Sink::poll_close(Pin::new(&mut self.ws), cx).map_err(io::Error::other)
    }
}
async fn websocket(
    app: DuplexStream,
    ws: tokio_tungstenite::WebSocketStream<BoxStream>,
) -> io::Result<()> {
    let (mut app_in, mut app_out) = tokio::io::split(app);
    let (mut tx, mut rx) = ws.split();
    let upload = async {
        let mut buf = vec![0; 32768];
        loop {
            let n = app_in.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            tx.send(Message::Binary(Bytes::copy_from_slice(&buf[..n])))
                .await
                .map_err(io::Error::other)?;
        }
        tx.close().await.map_err(io::Error::other)
    };
    let download = async {
        while let Some(frame) = rx.next().await {
            match frame.map_err(io::Error::other)? {
                Message::Binary(bytes) => app_out.write_all(&bytes).await?,
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) => {}
                _ => return Err(invalid("unexpected WebSocket message")),
            }
        }
        app_out.shutdown().await
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}
pub async fn send_h2(s: &mut h2::SendStream<Bytes>, mut b: Bytes) -> io::Result<()> {
    while !b.is_empty() {
        s.reserve_capacity(b.len());
        let n = poll_fn(|cx| s.poll_capacity(cx))
            .await
            .ok_or(invalid("HTTP/2 stream closed"))?
            .map_err(io::Error::other)?;
        if n > 0 {
            s.send_data(b.split_to(n.min(b.len())), false)
                .map_err(io::Error::other)?;
        }
    }
    Ok(())
}
pub(crate) use grpc::invalidate as invalidate_grpc;
pub async fn h2_connect(wire: BoxStream) -> io::Result<h2::client::SendRequest<Bytes>> {
    let (client, conn) = h2::client::Builder::new()
        .initial_window_size(1 << 20)
        .initial_connection_window_size(4 << 20)
        .handshake(wire)
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(conn);
    Ok(client)
}
#[cfg(test)]
mod upgrade_tests {
    use super::*;
    #[tokio::test]
    async fn websocket_stream_echoes_without_explicit_flush_and_ends_on_close() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(b).await.unwrap();
            ws.send(Message::Ping(Bytes::from_static(b"hi"))).await.unwrap();
            let mut total = 0;
            while let Some(msg) = ws.next().await {
                match msg.unwrap() {
                    Message::Binary(b) => {
                        assert!(b.len() <= 32768);
                        total += b.len();
                        ws.send(Message::Binary(b)).await.unwrap();
                        if total == 100_000 {
                            ws.close(None).await.unwrap();
                        }
                    }
                    Message::Pong(p) => assert_eq!(&p[..], b"hi"),
                    Message::Close(_) => break,
                    other => panic!("{other:?}"),
                }
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let carrier = Carrier::Ws {
                uri: "ws://local/path".parse().unwrap(),
                headers: Default::default(),
                early: 0,
                early_header: None,
            };
            let mut stream = carrier.open(Box::new(a)).await.unwrap();
            let data: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
            stream.write_all(&data).await.unwrap();
            let mut back = Vec::new();
            stream.read_to_end(&mut back).await.unwrap();
            assert_eq!(back, data);
            // 转发时 copy_bidirectional 读到 EOF 后会关写端，回完关闭握手
            stream.shutdown().await.unwrap();
        })
        .await
        .unwrap();
        server.await.unwrap();
    }
    #[tokio::test]
    async fn raw_upgrade_validates_101_and_preserves_coalesced_bytes() {
        for fast in [false, true] {
            let opts: WsOptions = serde_json::from_value(serde_json::json!({
                "path":"/raw?x=1","headers":{"Host":"virtual.test"},
                "v2ray-http-upgrade":true,"v2ray-http-upgrade-fast-open":fast
            }))
            .unwrap();
            let carrier = Carrier::new(
                Some(if fast { "ws" } else { "httpupgrade" }),
                Some(opts),
                None,
                "server.test",
                false,
                Kind::Vless,
            )
            .unwrap();
            let (a, mut b) = tokio::io::duplex(2048);
            let server = tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(b.read_u8().await.unwrap())
                }
                let head = String::from_utf8(head).unwrap();
                assert!(head.starts_with("GET /raw?x=1 HTTP/1.1\r\nHost: virtual.test"));
                assert!(!head.to_lowercase().contains("sec-websocket-key"));
                if fast {
                    assert_eq!(b.read_u8().await.unwrap(), 0xfe)
                }
                b.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\xfa").await.unwrap();
                if !fast {
                    assert_eq!(b.read_u8().await.unwrap(), 0xfe)
                }
            });
            let mut raw = carrier.open(Box::new(a)).await.unwrap();
            raw.write_all(&[0xfe]).await.unwrap();
            assert_eq!(raw.read_u8().await.unwrap(), 0xfa);
            server.await.unwrap();
        }
    }
}
