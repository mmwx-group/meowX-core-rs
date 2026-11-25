use crate::{
    config::{invalid, Kind},
    transport::BoxStream,
};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{future::poll_fn, SinkExt, StreamExt};
use http::{HeaderName, HeaderValue, Request, Uri, Version};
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
    Grpc(Uri),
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
                Ok(Self::Grpc(uri(secure, host, &format!("/{service}/Tun"))?))
            }
            "ws" => {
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
            Self::H2(_) | Self::Grpc(_) => vec!["h2".into()],
            Self::Ws { .. } => vec!["http/1.1".into()],
            Self::Tcp | Self::Http(_) => configured.to_vec(),
        }
    }
    pub async fn open(&self, wire: BoxStream) -> io::Result<BoxStream> {
        match self {
            Self::Tcp => Ok(wire),
            Self::Http(header) => header.stream(wire),
            Self::H2(uris) => crate::http_carrier::h2(wire, uris).await,
            Self::Grpc(uri) => grpc(wire, uri).await,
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
                    Ok(pipe(move |app| websocket(app, ws)))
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
#[derive(prost::Message)]
struct Hunk {
    #[prost(bytes = "bytes", tag = "1")]
    data: Bytes,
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
async fn grpc(wire: BoxStream, uri: &Uri) -> io::Result<BoxStream> {
    use prost::Message as _;
    let mut h = h2_connect(wire)
        .await?
        .ready()
        .await
        .map_err(io::Error::other)?;
    let req = Request::post(uri)
        .version(Version::HTTP_2)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(io::Error::other)?;
    let (resp, mut tx) = h.send_request(req, false).map_err(io::Error::other)?;
    Ok(pipe(move |app| async move {
        let (mut reader, mut writer) = tokio::io::split(app);
        let up = async {
            let mut data = vec![0; 32768];
            loop {
                let n = reader.read(&mut data).await?;
                if n == 0 {
                    break;
                }
                let hunk = Hunk {
                    data: Bytes::copy_from_slice(&data[..n]),
                };
                let mut buf = Vec::with_capacity(5 + hunk.encoded_len());
                buf.push(0);
                buf.extend_from_slice(&(hunk.encoded_len() as u32).to_be_bytes());
                hunk.encode(&mut buf).map_err(io::Error::other)?;
                send_h2(&mut tx, buf.into()).await?;
            }
            tx.send_data(Bytes::new(), true).map_err(io::Error::other)
        };
        let down = async {
            let response = resp.await.map_err(io::Error::other)?;
            if response.status() != 200
                || response
                    .headers()
                    .get("grpc-status")
                    .is_some_and(|s| s != "0")
            {
                return Err(invalid("gRPC request refused"));
            }
            let mut rx = response.into_body();
            let mut pending = BytesMut::new();
            while let Some(chunk) = rx.data().await {
                let bytes = chunk.map_err(io::Error::other)?;
                pending.extend_from_slice(&bytes);
                rx.flow_control()
                    .release_capacity(bytes.len())
                    .map_err(io::Error::other)?;
                while pending.len() >= 5 {
                    let n = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as usize;
                    if pending[0] != 0 || n > 4 << 20 {
                        return Err(invalid("invalid gRPC message"));
                    }
                    if pending.len() < n + 5 {
                        break;
                    }
                    pending.advance(5);
                    let hunk =
                        Hunk::decode(pending.split_to(n).freeze()).map_err(io::Error::other)?;
                    writer.write_all(&hunk.data).await?;
                }
            }
            if !pending.is_empty()
                || rx
                    .trailers()
                    .await
                    .map_err(io::Error::other)?
                    .as_ref()
                    .and_then(|t| t.get("grpc-status"))
                    .is_some_and(|s| s != "0")
            {
                return Err(invalid("incomplete or unsuccessful gRPC stream"));
            }
            writer.shutdown().await
        };
        tokio::try_join!(up, down)?;
        Ok(())
    }))
}
