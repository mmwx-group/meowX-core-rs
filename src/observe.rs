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

#[path="traffic_history.rs"]
pub mod ledger;
#[derive(Default)]
struct Counts {
    up: AtomicU64,
    down: AtomicU64,
}
struct Connection {
    metadata: Value,
    dns: crate::dns_trace::Trace,
    hops: HopTrace,
    started: Instant,
    transport_ms: AtomicU64,
    first_reply_ms: AtomicU64,
    reason: Mutex<Option<String>>,
    note: Mutex<Option<(String, String)>>,
    counts: Counts,
    accounted:Mutex<(u64,u64,bool)>,
    proxied: bool,
    keep_on_handover: bool,
    stop: Mutex<Option<oneshot::Sender<()>>>,
}
static NEXT: AtomicU64 = AtomicU64::new(1);
static ACTIVE: LazyLock<Mutex<BTreeMap<u64, Arc<Connection>>>> = LazyLock::new(Default::default);
const HISTORY_LIMIT: usize = 50;
#[derive(Default)]
struct History {
    first_id: u64,
    entries: VecDeque<Value>,
}
static HISTORY: LazyLock<Mutex<History>> = LazyLock::new(Default::default);
pub fn closed_connections() -> Value {
    json!({"closedConnections": HISTORY.lock().unwrap().entries})
}
pub fn clear_history() {
    let mut history = HISTORY.lock().unwrap();
    history.first_id = NEXT.load(Relaxed);
    history.entries.clear();
}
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
/// panic 钩子用：拿不到锁就放弃，不在钩子里等锁，也不因锁中毒再 panic
pub(crate) fn try_log(level: &str, message: &str) {
    if !LOG.load(Relaxed) {
        return;
    }
    let mut q = match EVENTS.try_lock() {
        Ok(q) => q,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    if q.len() == 512 {
        q.pop_front();
    }
    let data = json!({"LogLevel":level,"Payload":message,"dateTime":now()});
    q.push_back(json!({"id":"","method":"message","code":0,"data":{"type":"log","data":data}}));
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
    let dns = c.dns.entries();
    if !dns.is_empty() { v["dnsQueries"]=json!(dns); }
    if let Some((rule, payload)) = &*c.note.lock().unwrap() {
        v["rule"] = json!(rule);
        v["rulePayload"] = json!(payload);
    }
    if let Some(chain) = v["chains"].as_array_mut() {
        chain.splice(1..1, c.hops.0.lock().unwrap().iter().map(|n| json!(n)));
    }
    for (name, stamp) in [
        ("transportMs", &c.transport_ms),
        ("firstReplyMs", &c.first_reply_ms),
    ] {
        if let Some(ms) = stamp.load(Relaxed).checked_sub(1) {
            v[name] = json!(ms);
        }
    }
    if let Some(s) = &*c.reason.lock().unwrap() {
        v["closeReason"] = json!(s);
    }
    v["upload"] = json!(c.counts.up.load(Relaxed));
    v["download"] = json!(c.counts.down.load(Relaxed));
    v
}
pub fn connections() -> Value {
    let result = json!({"connections":ACTIVE.lock().unwrap().values().map(|c|entry(c)).collect::<Vec<_>>()});
    #[cfg(target_os="android")]
    let result = { let mut result=result; result["tunIPv6"]=crate::android::tun6_counters(); result };
    result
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
                *v.reason.lock().unwrap()=Some(if handover{"底层网络切换"}else{"手动关闭"}.to_owned());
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
    provider: Option<Arc<crate::providers_health::Activity>>,
    entry: Arc<Connection>,
    id: u64,
}
impl Traffic {
    pub fn new(
        flow: Flow,
        config: &Config,
        target: impl Into<crate::config::Decision>,
        inbound: &str,
        host: &str,
        network: &str,
    ) -> (Self, oneshot::Receiver<()>) {
        Self::addresses(flow.src.into(), flow.dst.into(), config, target, inbound, host, network)
    }
    pub fn addresses(
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
        config: &Config,
        target: impl Into<crate::config::Decision>,
        inbound: &str,
        host: &str,
        network: &str,
    ) -> (Self, oneshot::Receiver<()>) {
        let src=crate::flow_context::source(src);
        let id = NEXT.fetch_add(1, Relaxed);
        let decision = target.into();
        let target = decision.target;
        let (name, proxied) = match target {
            Target::Reject => ("REJECT", false),
            Target::Direct => ("DIRECT", false),
            Target::Proxy(i) => (config.proxies[i].name.as_str(), true),
        };
        let mut chains = vec![name.to_owned()];
        chains.extend(decision.groups.into_iter().rev());
        let (rule, payload) = decision
            .rule
            .as_deref()
            .map(|(r, p)| (r.as_str(), p.as_str()))
            .unwrap_or(("", ""));
        let (stop, rx) = oneshot::channel();
        let owner = crate::flow_context::INBOUND
            .try_with(|ctx| ctx.owner().clone())
            .unwrap_or_default();
        let entry = Arc::new(Connection {
            note: Mutex::new(None),
            dns: crate::dns_trace::connection(host),
            hops: HopTrace::default(),
            started:Instant::now(),transport_ms:AtomicU64::new(0),first_reply_ms:AtomicU64::new(0),reason:Default::default(),
            metadata: json!({"id":id.to_string(),"start":now(),"metadata":{"network":network,"uid":owner.uid.unwrap_or_default(),"process":owner.name,"processPath":owner.path,"sourceIP":src.ip().to_string(),"sourcePort":src.port().to_string(),"destinationIP":dst.ip().to_string(),"destinationPort":dst.port().to_string(),"host":host,"type":inbound},"chains":chains,"rule":rule,"rulePayload":payload}),
            counts: Counts::default(),
            accounted:Default::default(),
            proxied,
            keep_on_handover: matches!(inbound, "HTTP" | "Socks5") && network == "tcp"
                && matches!(target, Target::Proxy(i) if matches!(config.proxies[i].kind,
                    crate::config::Kind::Wireguard | crate::config::Kind::Tailscale) && config.proxies[i].smux.is_none()),
            stop: Mutex::new(Some(stop)),
        });
        ACTIVE.lock().unwrap().insert(id, entry.clone());
        let mut opened = self::entry(&entry);
        opened["connectionPhase"] = json!("open");
        push("request", opened);
        let provider = match target {
            Target::Proxy(i) => config.proxies[i].provider_activity.clone(),
            _ => None,
        };
        if let Some(activity) = &provider { activity.enter(); }
        (Self { id, entry, provider }, rx)
    }
    pub fn note(&self, rule: &str, payload: String) {
        *self.entry.note.lock().unwrap() = Some((rule.to_owned(), payload));
    }
    fn stamp(&self, stamp: &AtomicU64) {
        if stamp.load(Relaxed) == 0 {
            let value = self.entry.started.elapsed().as_millis() as u64 + 1;
            let _ = stamp.compare_exchange(0, value, Relaxed, Relaxed);
        }
    }
    pub fn ready(&self) {
        self.stamp(&self.entry.transport_ms);
    }
    pub fn outcome(&self,result:&io::Result<()>)->Option<bool>{
        if self.entry.counts.down.load(Relaxed)>0{return Some(true);}
        (result.is_err() || self.entry.counts.up.load(Relaxed)>0).then_some(false)
    }
    pub fn finish(&self, result: &io::Result<()>) {
        let mut reason = self.entry.reason.lock().unwrap();
        if reason.is_none() {
            *reason = Some(match result {
                Ok(_) => "转发结束".to_owned(),
                Err(e) => format!("转发失败 · {}", e.kind()),
            });
        }
    }
    pub fn count(&self, n: usize, up: bool) {
        if !up && n > 0 {
            self.stamp(&self.entry.first_reply_ms);
        }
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
        if let Some(activity) = &self.provider { activity.leave(); }
        ACTIVE.lock().unwrap().remove(&self.id);
        ledger::closed(&self.entry);
        let mut history = HISTORY.lock().unwrap();
        if self.id >= history.first_id {
            let mut snapshot = entry(&self.entry);
            snapshot["closedAt"] = json!(now());
            if snapshot["closeReason"].is_null() {
                snapshot["closeReason"] = json!("会话结束");
            }
            push("meowConnectionClosed", snapshot.clone());
            if history.entries.len() == HISTORY_LIMIT {
                history.entries.pop_back();
            }
            history.entries.push_front(snapshot);
        }
    }
}

#[derive(Clone, Default)]
pub struct HopTrace(Arc<Mutex<Vec<String>>>);
impl HopTrace {
    pub fn record(&self, depth: usize, name: &str) {
        let mut list = self.0.lock().unwrap();
        if depth == list.len() {
            list.push(name.to_owned());
        }
    }
}
pub struct Metered {
    pub(crate) probe: Option<crate::chain_health::Probe>,
    parent_trace: Option<HopTrace>,
    hop_reply: Option<Arc<[AtomicBool;2]>>,
    stream: crate::transport::BoxStream,
    traffic: Option<Arc<Traffic>>,
    prefix: std::io::Cursor<Vec<u8>>,
}
impl Metered {
    pub fn new(
        stream: impl crate::transport::Stream + 'static,
        flow: Flow,
        config: &Config,
        target: impl Into<crate::config::Decision>,
        inbound: &str,
        host: &str,
        prefix: Vec<u8>,
    ) -> (Self, oneshot::Receiver<()>) {
        let (traffic, rx) = Traffic::new(flow, config, target, inbound, host, "tcp");
        (
            Self {
                stream: Box::new(stream),
                probe:None,hop_reply:None,parent_trace: None,
                traffic: Some(Arc::new(traffic)),
                prefix: io::Cursor::new(prefix),
            },
            rx,
        )
    }
    /// Local proxy negotiation, excluded from forwarded traffic counters.
    pub(crate) async fn reply(&mut self, bytes: &[u8]) -> io::Result<()> {
        tokio::io::AsyncWriteExt::write_all(&mut self.stream, bytes).await
    }
    pub fn note(&self, rule: &str, payload: String) {
        if let Some(traffic) = &self.traffic {
            traffic.note(rule, payload);
        }
    }
    pub(crate) fn session(&self) -> Option<Arc<Traffic>> {
        self.traffic.clone()
    }
    pub fn trace(&self) -> Option<HopTrace> {
        self.traffic
            .as_ref()
            .map(|t| t.entry.hops.clone())
            .or_else(|| self.parent_trace.clone())
    }
    pub fn prefixed(mut self, bytes: Vec<u8>) -> Self {
        self.prefix = io::Cursor::new(bytes);
        self
    }
    pub fn with_trace(mut self, trace: Option<HopTrace>, reply: Arc<[AtomicBool;2]>) -> Self {
        self.hop_reply = Some(reply);
        self.parent_trace = trace;
        self
    }
    pub fn tracked(stream: impl crate::transport::Stream + 'static, traffic: Traffic) -> Self {
        Self {
            probe: None,
            hop_reply: None,
            parent_trace: None,
            stream: Box::new(stream),
            traffic: Some(Arc::new(traffic)),
            prefix: Default::default(),
        }
    }
    pub fn hop(stream: tokio::io::DuplexStream) -> Self {
        Self {
            probe:None,
            stream: Box::new(stream),
            hop_reply:None,parent_trace: None,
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
        if n > 0 {
            if let Some(flags) = &self.hop_reply {
                flags[usize::from(!up)].store(true, Relaxed);
            }
        }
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
    fn background_closures_keep_final_counts_and_expire_with_the_session() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap();
        let cfg = Config::parse(b"rules: ['MATCH,DIRECT']").unwrap();
        let flow = Flow {
            src: "127.0.0.1:40001".parse().unwrap(),
            dst: "192.0.0.53:53".parse().unwrap(),
        };
        let new_query = || Traffic::new(flow, &cfg, Target::Direct, "Tun", "qa.test", "udp").0;
        let old_session = new_query();
        clear_history();
        for _ in 0..=HISTORY_LIMIT {
            let query = new_query();
            query.count(32, true);
            query.count(64, false);
        }
        let history = closed_connections();
        let rows = history["closedConnections"].as_array().unwrap();
        assert_eq!(rows.len(), HISTORY_LIMIT);
        assert_eq!(rows[0]["download"], 64);
        assert_eq!(rows[0]["upload"], 32);
        assert!(rows[0]["closedAt"].is_string());
        clear_history();
        drop(old_session);
        assert_eq!(closed_connections()["closedConnections"], json!([]));
    }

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
