use crate::{
    config::{invalid, Config, Target},
    provider_http::socket_path,
};
use bytes::Bytes;
use futures_util::stream;
use http::{HeaderMap, Method, Request};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, StreamBody};
use hyper::{body::Frame, client::conn::http1};
use hyper_util::rt::TokioIo;
use std::{
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use url::Url;

type Body = UnsyncBoxBody<Bytes, io::Error>;
#[derive(Clone)]
pub struct Route {
    pub cfg: Arc<Config>,
    pub target: Target,
}
pub struct Client {
    tx: http1::SendRequest<Body>,
    driver: tokio::task::JoinHandle<()>,
}
impl Drop for Client {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
pub enum Payload {
    Data(Bytes),
    Upload(usize, Arc<AtomicU64>),
}
impl Client {
    pub async fn open(route: &Route, url: &Url) -> io::Result<Self> {
        Self::open_path(route,url,None).await
    }
    pub async fn open_path(route:&Route,url:&Url,probe:Option<crate::chain_health::Probe>)->io::Result<Self>{
        if !matches!(url.scheme(), "https" | "http") || url.host().is_none() {
            return Err(invalid("地址无效"));
        }
        let stream = socket_path(route.cfg.clone(), route.target, url,probe).await?;
        let (tx, conn) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| invalid("HTTP 握手失败"))?;
        Ok(Self {
            tx,
            driver: tokio::spawn(async move {
                let _ = conn.await;
            }),
        })
    }
    pub async fn send(
        &mut self,
        url: &Url,
        method: Method,
        headers: &HeaderMap,
        payload: Payload,
    ) -> io::Result<hyper::Response<hyper::body::Incoming>> {
        let (len, body) = match payload {
            Payload::Data(data) => (
                data.len(),
                Full::new(data)
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            ),
            Payload::Upload(total, up) => {
                static ZERO: [u8; 65536] = [0; 65536];
                let chunks = stream::unfold((total, up), |(left, counter)| async move {
                    if left == 0 {
                        return None;
                    }
                    let n = left.min(ZERO.len());
                    counter.fetch_add(n as u64, Ordering::Relaxed);
                    Some((
                        Ok::<_, io::Error>(Frame::data(Bytes::from_static(&ZERO[..n]))),
                        (left - n, counter),
                    ))
                });
                (total, StreamBody::new(chunks).boxed_unsync())
            }
        };
        let mut req = Request::builder()
            .method(method.clone())
            .uri(&url[url::Position::BeforePath..url::Position::AfterQuery])
            .body(body)
            .map_err(|_| invalid("请求无效"))?;
        *req.headers_mut() = headers.clone();
        req.headers_mut().insert(
            "host",
            http::HeaderValue::from_str(&url[url::Position::BeforeHost..url::Position::AfterPort])
                .map_err(io::Error::other)?,
        );
        req.headers_mut()
            .entry("user-agent")
            .or_insert(http::HeaderValue::from_static("MeowX"));
        if len > 0 || method == Method::POST {
            req.headers_mut()
                .insert("content-length", http::HeaderValue::from(len));
        }
        self.tx
            .send_request(req)
            .await
            .map_err(|_| invalid("请求失败"))
    }
}
pub async fn small(
    route: &Route,
    url: &Url,
    method: Method,
    headers: &HeaderMap,
    data: Bytes,
    limit: usize,
) -> io::Result<(u16, HeaderMap, Vec<u8>)> {
    let mut client = Client::open(route, url).await?;
    let res = client
        .send(url, method, headers, Payload::Data(data))
        .await?;
    let (head, mut body) = res.into_parts();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(b) = frame.map_err(|_| invalid("读取应答失败"))?.into_data() {
            let n = b.len().min(limit - out.len());
            out.extend_from_slice(&b[..n]);
            if out.len() == limit {
                break;
            }
        }
    }
    Ok((head.status.as_u16(), head.headers, out))
}
