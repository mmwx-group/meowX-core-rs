use crate::{
    config::{Config, Target},
    nat::Flow,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, LazyLock, Mutex,
    },
    task::{Context, Poll},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
};

#[derive(Default)]
struct Counts {
    up: AtomicU64,
    down: AtomicU64,
}
struct Connection {
    metadata: Value,
    counts: Counts,
    proxied: bool,
    keep_on_handover: bool,
    stop: Mutex<Option<oneshot::Sender<()>>>,
}
static NEXT: AtomicU64 = AtomicU64::new(1);
static ACTIVE: LazyLock<Mutex<BTreeMap<u64, Arc<Connection>>>> = LazyLock::new(Default::default);
static TOTAL: LazyLock<[Counts; 2]> = LazyLock::new(Default::default);
static EVENTS: LazyLock<Mutex<VecDeque<Value>>> = LazyLock::new(Default::default);
static LOG: AtomicBool = AtomicBool::new(false);
static RATE: LazyLock<Mutex<[(Instant, u64, u64); 2]>> =
    LazyLock::new(|| Mutex::new([(Instant::now(), 0, 0); 2]));
pub fn now() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default()
}
pub fn logging(on: bool) {
    LOG.store(on, Relaxed);
}
pub fn log(level: &str, message: &str) {
    if LOG.load(Relaxed) {
        push(
            "log",
            json!({"LogLevel":level,"Payload":message,"dateTime":now()}),
        )
    }
}
pub(crate) fn push(kind: &str, data: Value) {
    let mut q = EVENTS.lock().unwrap();
    if q.len() == 512 {
        q.pop_front();
    }
    q.push_back(json!({"id":"","method":"message","code":0,"data":{"type":kind,"data":data}}));
}
pub fn events() -> Value {
    Value::Array(EVENTS.lock().unwrap().drain(..).collect())
}
fn entry(c: &Connection) -> Value {
    let mut v = c.metadata.clone();
    v["upload"] = json!(c.counts.up.load(Relaxed));
    v["download"] = json!(c.counts.down.load(Relaxed));
    v
}
pub fn connections() -> Value {
    json!({"connections":ACTIVE.lock().unwrap().values().map(|c|entry(c)).collect::<Vec<_>>()})
}
pub fn close(id: Option<u64>) -> bool {
    close_matching(id, false)
}
pub fn close_for_handover() -> bool {
    close_matching(None, true)
}
fn close_matching(id: Option<u64>, handover: bool) -> bool {
    let list = ACTIVE.lock().unwrap();
    if id.is_some_and(|n| !list.contains_key(&n)) {
        return false;
    }
    for (k, v) in list.iter() {
        if id.is_none_or(|i| i == *k) && !(handover && v.keep_on_handover) {
            if let Some(tx) = v.stop.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }
    }
    true
}
pub fn traffic(only_proxy: bool, rate: bool) -> Value {
    let ix = usize::from(only_proxy);
    let (mut u, mut d) = (TOTAL[1].up.load(Relaxed), TOTAL[1].down.load(Relaxed));
    if !only_proxy {
        u += TOTAL[0].up.load(Relaxed);
        d += TOTAL[0].down.load(Relaxed);
    }
    if rate {
        let mut samples = RATE.lock().unwrap();
        let last = samples[ix];
        let s = last.0.elapsed().as_secs_f64().max(0.001);
        samples[ix] = (Instant::now(), u, d);
        u = (u.saturating_sub(last.1) as f64 / s) as u64;
        d = (d.saturating_sub(last.2) as f64 / s) as u64;
    }
    json!({"up":u,"down":d})
}
pub fn reset() {
    for t in TOTAL.iter() {
        t.up.store(0, Relaxed);
        t.down.store(0, Relaxed);
    }
    *RATE.lock().unwrap() = [(Instant::now(), 0, 0); 2];
}

pub(crate) struct Traffic {
    entry: Arc<Connection>,
    id: u64,
}
impl Traffic {
    pub fn new(
        flow: Flow,
        config: &Config,
        target: Target,
        inbound: &str,
        host: &str,
        network: &str,
    ) -> (Self, oneshot::Receiver<()>) {
        Self::addresses(flow.src.into(), flow.dst.into(), config, target, inbound, host, network)
    }
    pub fn addresses(src: std::net::SocketAddr, dst: std::net::SocketAddr, config: &Config,
                     target: Target, inbound: &str, host: &str, network: &str) -> (Self, oneshot::Receiver<()>) {
        let id = NEXT.fetch_add(1, Relaxed);
        let (name, proxied) = match target {
            Target::Reject => ("REJECT", false),
            Target::Direct => ("DIRECT", false),
            Target::Proxy(i) => (config.proxies[i].name.as_str(), true),
        };
        let (stop, rx) = oneshot::channel();
        let entry = Arc::new(Connection {
            metadata: json!({"id":id.to_string(),"start":now(),"metadata":{"network":network,"sourceIP":src.ip().to_string(),"sourcePort":src.port().to_string(),"destinationIP":dst.ip().to_string(),"destinationPort":dst.port().to_string(),"host":host,"type":inbound},"chains":[name],"rule":"","rulePayload":""}),
            counts: Counts::default(),
            proxied,
            keep_on_handover: matches!(inbound, "HTTP" | "Socks5") && network == "tcp"
                && matches!(target, Target::Proxy(i) if matches!(config.proxies[i].kind,
                    crate::config::Kind::Wireguard | crate::config::Kind::Tailscale) && config.proxies[i].smux.is_none()),
            stop: Mutex::new(Some(stop)),
        });
        ACTIVE.lock().unwrap().insert(id, entry.clone());
        push("request", entry.metadata.clone());
        (Self { id, entry }, rx)
    }
    pub fn count(&self, n: usize, up: bool) {
        let t = &TOTAL[usize::from(self.entry.proxied)];
        let c = &self.entry.counts;
        let (a, b) = if up {
            (&t.up, &c.up)
        } else {
            (&t.down, &c.down)
        };
        a.fetch_add(n as u64, Relaxed);
        b.fetch_add(n as u64, Relaxed);
    }
}
impl Drop for Traffic {
    fn drop(&mut self) {
        ACTIVE.lock().unwrap().remove(&self.id);
    }
}

pub struct Metered {
    stream: crate::transport::BoxStream,
    traffic: Option<Traffic>,
    prefix: std::io::Cursor<Vec<u8>>,
}
impl Metered {
    pub fn new(
        stream: impl crate::transport::Stream + 'static,
        flow: Flow,
        config: &Config,
        target: Target,
        inbound: &str,
        host: &str,
        prefix: Vec<u8>,
    ) -> (Self, oneshot::Receiver<()>) {
        let (traffic, rx) = Traffic::new(flow, config, target, inbound, host, "tcp");
        (
            Self {
                stream: Box::new(stream),
                traffic: Some(traffic),
                prefix: io::Cursor::new(prefix),
            },
            rx,
        )
    }
    /// Local proxy negotiation, excluded from forwarded traffic counters.
    pub(crate) async fn reply(&mut self, bytes: &[u8]) -> io::Result<()> {
        tokio::io::AsyncWriteExt::write_all(&mut self.stream, bytes).await
    }
    pub fn tracked(stream: impl crate::transport::Stream + 'static, traffic: Traffic) -> Self {
        Self { stream: Box::new(stream), traffic: Some(traffic), prefix: Default::default() }
    }
    pub fn hop(stream: tokio::io::DuplexStream) -> Self {
        Self {
            stream: Box::new(stream),
            traffic: None,
            prefix: io::Cursor::default(),
        }
    }
    pub fn split(
        &mut self,
    ) -> (
        tokio::io::ReadHalf<&mut Self>,
        tokio::io::WriteHalf<&mut Self>,
    ) {
        tokio::io::split(self)
    }
    fn count(&self, n: usize, up: bool) {
        if n == 0 {
            return;
        }
        if let Some(traffic) = &self.traffic {
            traffic.count(n, up);
        }
    }
}
impl AsyncRead for Metered {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let bytes = self.prefix.get_ref();
        if pos < bytes.len() {
            let n = (bytes.len() - pos).min(out.remaining());
            out.put_slice(&bytes[pos..pos + n]);
            self.prefix.set_position((pos + n) as u64);
            self.count(n, true);
            return Poll::Ready(Ok(()));
        }
        let before = out.filled().len();
        let res = Pin::new(&mut self.stream).poll_read(cx, out);
        if let Poll::Ready(Ok(())) = &res {
            self.count(out.filled().len() - before, true);
        }
        res
    }
}
impl AsyncWrite for Metered {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.stream).poll_write(cx, b);
        if let Poll::Ready(Ok(n)) = &r {
            self.count(*n, false);
        }
        r
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.stream).poll_write_vectored(cx, b);
        if let Poll::Ready(Ok(n)) = &r {
            self.count(*n, false);
        }
        r
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod handover_tests {
    use super::*;
    use tokio::sync::oneshot::error::TryRecvError;

    #[test]
    fn handover_preserves_mesh_connect_and_manual_close_still_closes_it() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap();
        let cfg = Config::parse(b"proxies: [{name: mesh, type: tailscale}]\nrules: ['MATCH,mesh']").unwrap();
        let flow = Flow { src: "127.0.0.1:40001".parse().unwrap(), dst: "127.0.0.1:443".parse().unwrap() };
        let (_mesh, mut keep) = Traffic::new(flow, &cfg, Target::Proxy(0), "HTTP", "peer", "tcp");
        let (_other, mut reset) = Traffic::new(flow, &cfg, Target::Direct, "HTTP", "other", "tcp");
        close_for_handover();
        assert_eq!(keep.try_recv(), Err(TryRecvError::Empty));
        assert!(reset.try_recv().is_ok());
        close(None);
        assert!(keep.try_recv().is_ok());
    }
}
