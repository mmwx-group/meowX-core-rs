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
        atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering::Relaxed},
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
    /// 与 App 之间的读写出过错（App 那头断开 / 重置）；转发出错时用来分是哪一头
    app_error: AtomicBool,
    accounted:Mutex<(u64,u64,bool)>,
    proxied: bool,
    keep_on_handover: bool,
    retired: tokio_util::sync::CancellationToken,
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
// The subscription and configured verbosity have separate lifetimes.
const fn severity(level: &str) -> u8 {
    match level.as_bytes() {
        b"debug" => 0,
        b"info" => 1,
        b"error" => 3,
        b"silent" => 4,
        _ => 2, // warning, also the default for profiles without log-level
    }
}
static MIN_LEVEL: AtomicU8 = AtomicU8::new(severity("warning"));
pub(crate) fn set_log_level(level: &str) {
    MIN_LEVEL.store(severity(level), Relaxed);
}
pub(crate) fn log_enabled(level: &str) -> bool {
    LOG.load(Relaxed) && severity(level) >= MIN_LEVEL.load(Relaxed)
}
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
    if log_enabled(level) {
        #[cfg(all(target_os="linux", feature="gateway"))]
        if crate::gateway::active() {
            crate::gateway::log(level,message);
            return
        }
        push(
            "log",
            json!({"LogLevel":level,"Payload":message,"dateTime":now()}),
        )
    }
}
/// panic 钩子用：拿不到锁就放弃，不在钩子里等锁，也不因锁中毒再 panic
pub(crate) fn try_log(level: &str, message: &str) {
    if !log_enabled(level) {
        return;
    }
    let data = json!({"LogLevel":level,"Payload":message,"dateTime":now()});
    let message = json!({"id":"","method":"message","code":0,"data":{"type":"log","data":data}});
    if subscriber::post(&message) {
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
    q.push_back(message);
}
pub(crate) fn push(kind: &str, data: Value) {
    push_raw(json!({"id":"","method":"message","code":0,"data":{"type":kind,"data":data}}));
}

/// 向 Dart 推送事件的原生端口（同 concord 的 concord_open(port)）。Dart 把 ReceivePort 的端口号和
/// NativeApi.postCObject 交过来，之后每条事件产生时直接投递成一条字符串消息；以前事件只在队列里攒着，
/// 等 Dart 下一次请求后再发一个 events 请求整批取走。
pub(crate) mod subscriber {
    use serde_json::Value;
    use std::{
        ffi::{c_char, CString},
        sync::Mutex,
    };

    /// dart_native_api.h 的 Dart_CObject：类型标签加一个联合体。联合体里最大的成员是外部类型化数据
    /// （类型、长度、数据、peer、回调，五个机器字），这里只用字符串成员。
    #[repr(C)]
    pub struct DartCObject {
        kind: i32,
        value: DartValue,
    }
    #[repr(C)]
    union DartValue {
        string: *const c_char,
        _largest: [usize; 5],
    }
    /// Dart_CObject_kString
    const STRING: i32 = 5;
    /// Dart_PostCObject：把消息拷进目标 isolate 的队列，任何线程可调；端口已关时返回 false
    pub type Post = unsafe extern "C" fn(i64, *mut DartCObject) -> u8;

    static CURRENT: Mutex<Option<(i64, Post)>> = Mutex::new(None);

    /// 设置或取消（None）订阅者，并把队列里攒着的事件补推过去
    pub fn set(target: Option<(i64, Post)>) {
        *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = target;
        if target.is_some() {
            let queued: Vec<Value> = super::EVENTS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
                .collect();
            for message in queued {
                super::push_raw(message);
            }
        }
    }
    /// 推给订阅者。没有订阅者或投递失败返回 false，由调用方放进队列
    pub fn post(message: &Value) -> bool {
        let Some((port, post)) = *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) else {
            return false;
        };
        let Ok(text) = CString::new(message.to_string()) else {
            return true;
        };
        let mut object = DartCObject {
            kind: STRING,
            value: DartValue { string: text.as_ptr() },
        };
        // SAFETY: `post` is the Dart_PostCObject pointer the subscriber supplied; it copies the string
        // before returning, and `object` and `text` outlive the call.
        if unsafe { post(port, &mut object) } != 0 {
            return true;
        }
        // 端口关了（Dart 侧 isolate 退出）：取消订阅，这条和之后的事件回到队列
        let mut current = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*current, Some((p, _)) if p == port) {
            *current = None;
        }
        false
    }
}
/// 已经包好信封的事件：有订阅者就直接推过去；没有（或对方的端口已关）才进队列，等 events 请求来取
fn push_raw(message: Value) {
    if subscriber::post(&message) {
        return;
    }
    let mut q = EVENTS.lock().unwrap_or_else(|e| e.into_inner());
    if q.len() == 512 {
        q.pop_front();
    }
    q.push_back(message);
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
/// 只要三个连接计数时用，不序列化整张连接表。口径同界面：chains 首项是 DIRECT 记直连，
/// REJECT 开头的两边都不记，其余记代理。
pub fn connection_counts() -> Value {
    let (mut total, mut proxied, mut direct) = (0u32, 0u32, 0u32);
    for c in ACTIVE.lock().unwrap().values() {
        total += 1;
        match c.metadata["chains"][0].as_str().unwrap_or("") {
            "DIRECT" => direct += 1,
            first if first.starts_with("REJECT") => {}
            _ => proxied += 1,
        }
    }
    json!({"total":total,"proxied":proxied,"direct":direct})
}
impl Connection {
    fn request_close(&self, reason: &str) {
        if let Some(tx) = self.stop.lock().unwrap().take() {
            *self.reason.lock().unwrap() = Some(reason.to_owned());
            let _ = tx.send(());
        }
    }
}

/// 取消还在嗅探或解析的任务，再通知已登记的旧流。新流持有新的信号。
pub(crate) fn retire(previous: &Config) {
    previous.retired.cancel();
    for entry in ACTIVE.lock().unwrap().values() {
        if entry.retired.is_cancelled() {
            entry.request_close("切换节点");
        }
    }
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
            v.request_close(if handover { "底层网络切换" } else { "手动关闭" });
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
            Target::Drop => ("REJECT-DROP", false),
            Target::Direct | Target::Pass => ("DIRECT", false),
            Target::Proxy(i) => (config.proxies[i].name.as_str(), true),
        };
        let mut chains = vec![name.to_owned()];
        chains.extend(decision.groups.into_iter().rev());
        let (rule, payload) = decision
            .rule
            .as_deref()
            .map(|(r, p)| (r.as_str(), p.as_str()))
            .unwrap_or(("", ""));
        if log_enabled("info") {
            let destination = if host.is_empty() { dst.to_string() } else { format!("{host}:{}", dst.port()) };
            let outbound = match chains.last() {
                Some(group) if chains.len() > 1 => format!("{group}[{name}]"),
                _ => name.to_owned(),
            };
            let matched = match (rule, payload) {
                ("", _) => "default".to_owned(),
                (_, "") => rule.to_owned(),
                _ => format!("{rule}({payload})"),
            };
            log("info", &format!("[{}] {src} --> {destination} match {matched} using {outbound} · {inbound} #{id}",
                network.to_ascii_uppercase()));
        }
        let (stop, rx) = oneshot::channel();
        let owner = crate::flow_context::INBOUND
            .try_with(|ctx| ctx.history_owner(config))
            .unwrap_or_default();
        let entry = Arc::new(Connection {
            note: Mutex::new(None),
            dns: crate::dns_trace::connection(host),
            hops: HopTrace::default(),
            started:Instant::now(),transport_ms:AtomicU64::new(0),first_reply_ms:AtomicU64::new(0),reason:Default::default(),
            metadata: json!({"id":id.to_string(),"start":now(),"metadata":{"network":network,"uid":owner.uid.unwrap_or_default(),"process":owner.name,"processPath":owner.path,"sourceIP":src.ip().to_string(),"sourcePort":src.port().to_string(),"destinationIP":dst.ip().to_string(),"destinationPort":dst.port().to_string(),"host":host,"type":inbound},"chains":chains,"rule":rule,"rulePayload":payload}),
            counts: Counts::default(),
            app_error: AtomicBool::new(false),
            accounted:Default::default(),
            proxied,
            keep_on_handover: matches!(inbound, "HTTP" | "Socks5") && network == "tcp"
                && matches!(target, Target::Proxy(i) if matches!(config.proxies[i].kind,
                    crate::config::Kind::Wireguard | crate::config::Kind::Tailscale) && config.proxies[i].smux.is_none()),
            retired: config.retired.clone(),
            stop: Mutex::new(Some(stop)),
        });
        {
            // 与 retire 的扫描共用锁，不能在扫描结束后补登记一条仍可用的旧流。
            let mut active = ACTIVE.lock().unwrap();
            if entry.retired.is_cancelled() {
                entry.request_close("切换节点");
            }
            active.insert(id, entry.clone());
        }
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
    /// 这条连接两个方向已经转发的字节数之和，用来判断「这段时间有没有数据在走」
    pub fn transferred(&self) -> u64 {
        self.entry.counts.up.load(Relaxed) + self.entry.counts.down.load(Relaxed)
    }
    /// （App 发出的, 收到节点回的）字节数
    pub fn bytes(&self)->(u64,u64){(self.entry.counts.up.load(Relaxed),self.entry.counts.down.load(Relaxed))}
    /// 连接开了多久
    pub fn age(&self)->std::time::Duration{self.entry.started.elapsed()}
    /// 与 App 之间的读写出过错：转发的错误出在 App 那头，而不是节点那头
    pub fn app_failed(&self)->bool{self.entry.app_error.load(Relaxed)}
    pub(crate) fn mark_app_error(&self) {
        self.entry.app_error.store(true, Relaxed);
    }
    pub fn outcome(&self,result:&io::Result<()>)->Option<bool>{
        if self.entry.counts.down.load(Relaxed)>0{return Some(true);}
        // 本机 fd / 缓冲区 / 内存耗尽不是节点的问题，不算它失败
        if result.as_ref().is_err_and(crate::socket::local_exhaustion){return None;}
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
        if self.entry.retired.is_cancelled() {
            self.entry.reason.lock().unwrap().get_or_insert_with(|| "切换节点".to_owned());
        }
        ledger::closed(&self.entry);
        if log_enabled("debug") {
            let (up, down) = self.bytes();
            let reason = self.entry.reason.lock().unwrap();
            log("debug", &format!("[连接] #{} {} · 上传 {up} B / 下载 {down} B · {} ms",
                self.id, reason.as_deref().unwrap_or("会话结束"), self.age().as_millis()));
        }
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
    #[cfg(test)]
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
        (Self::tracked(stream, traffic).prefixed(prefix), rx)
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
    #[cfg(target_os = "linux")]
    pub(crate) fn plain_tcp(&self) -> Option<(&tokio::net::TcpStream, &[u8])> {
        let tcp = crate::transport::plain_tcp(self.stream.as_ref())?;
        let pending = &self.prefix.get_ref()[self.prefix.position() as usize..];
        Some((tcp, pending))
    }
    fn app_error(&self) {
        if let Some(traffic) = &self.traffic {
            traffic.mark_app_error();
        }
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
        match &res {
            Poll::Ready(Ok(())) => self.count(out.filled().len() - before, true),
            Poll::Ready(Err(_)) => self.app_error(),
            Poll::Pending => {}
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
        match &r {
            Poll::Ready(Ok(n)) => self.count(*n, false),
            Poll::Ready(Err(_)) => self.app_error(),
            Poll::Pending => {}
        }
        r
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.stream).poll_write_vectored(cx, b);
        match &r {
            Poll::Ready(Ok(n)) => self.count(*n, false),
            Poll::Ready(Err(_)) => self.app_error(),
            Poll::Pending => {}
        }
        r
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.stream).poll_flush(cx);
        if let Poll::Ready(Err(_)) = &r {
            self.app_error();
        }
        r
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.stream).poll_shutdown(cx);
        if let Poll::Ready(Err(_)) = &r {
            self.app_error();
        }
        r
    }
}

#[cfg(test)]
mod side_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn errors_talking_to_the_app_are_marked_as_app_side() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = Config::parse(b"rules: ['MATCH,DIRECT']").unwrap();
        let flow = Flow { src: "127.0.0.1:40002".parse().unwrap(), dst: "127.0.0.1:443".parse().unwrap() };
        let (app, gone) = tokio::io::duplex(64);
        drop(gone); // App 那头已经关了
        let (mut client, _stop) = Metered::new(app, flow, &cfg, Target::Direct, "Tun", "side.test", vec![]);
        let session = client.session().unwrap();
        assert!(!session.app_failed());
        assert!(client.write_all(b"reply").await.is_err());
        assert!(session.app_failed());
        assert_eq!(session.bytes(), (0, 0));
    }

    #[tokio::test]
    async fn healthy_app_side_is_not_marked() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = Config::parse(b"rules: ['MATCH,DIRECT']").unwrap();
        let flow = Flow { src: "127.0.0.1:40003".parse().unwrap(), dst: "127.0.0.1:443".parse().unwrap() };
        let (app, _peer) = tokio::io::duplex(64);
        let (mut client, _stop) = Metered::new(app, flow, &cfg, Target::Direct, "Tun", "side.test", vec![]);
        let session = client.session().unwrap();
        client.write_all(b"reply").await.unwrap();
        assert!(!session.app_failed());
        assert_eq!(session.bytes(), (0, 5));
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

#[cfg(test)]
mod subscriber_tests {
    use super::subscriber::{self, DartCObject};
    use serde_json::json;
    use std::sync::Mutex;

    static RECEIVED: Mutex<Vec<(i64, String)>> = Mutex::new(Vec::new());
    static ACCEPT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

    /// 测试里顶替 Dart_PostCObject：按 C 布局读出字符串
    unsafe extern "C" fn post(port: i64, object: *mut DartCObject) -> u8 {
        if !ACCEPT.load(std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        let raw = object.cast::<u8>();
        assert_eq!(unsafe { raw.cast::<i32>().read() }, 5);
        let text = unsafe { raw.add(std::mem::align_of::<usize>().max(4)).cast::<*const std::ffi::c_char>().read() };
        let text = unsafe { std::ffi::CStr::from_ptr(text) }.to_str().unwrap().to_owned();
        RECEIVED.lock().unwrap().push((port, text));
        1
    }
    fn mine(kind: &str) -> Vec<serde_json::Value> {
        RECEIVED
            .lock()
            .unwrap()
            .iter()
            .filter(|(port, _)| *port == 77)
            .map(|(_, text)| serde_json::from_str::<serde_json::Value>(text).unwrap())
            .filter(|m| m["data"]["type"] == kind)
            .collect()
    }

    #[test]
    fn events_go_to_subscriber_and_fall_back_to_queue_when_port_closes() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(std::mem::size_of::<DartCObject>(), 8 + 5 * std::mem::size_of::<usize>());
        // 订阅前产生的事件在队列里，订阅时补推
        super::push("subscriberTestQueued", json!(1));
        subscriber::set(Some((77, post)));
        super::push("subscriberTestLive", json!({"n":2}));
        assert_eq!(mine("subscriberTestQueued").len(), 1);
        let live = mine("subscriberTestLive");
        assert_eq!(live.len(), 1);
        assert_eq!(live[0], json!({"id":"","method":"message","code":0,"data":{"type":"subscriberTestLive","data":{"n":2}}}));
        assert!(!super::events().as_array().unwrap().iter().any(|e| e["data"]["type"] == "subscriberTestLive"));

        // 端口关了：这条回到队列，并且不再往那个端口推
        ACCEPT.store(false, std::sync::atomic::Ordering::SeqCst);
        super::push("subscriberTestClosed", json!(3));
        ACCEPT.store(true, std::sync::atomic::Ordering::SeqCst);
        super::push("subscriberTestAfter", json!(4));
        assert!(mine("subscriberTestClosed").is_empty() && mine("subscriberTestAfter").is_empty());
        let queued = super::events();
        for kind in ["subscriberTestClosed", "subscriberTestAfter"] {
            assert!(queued.as_array().unwrap().iter().any(|e| e["data"]["type"] == kind), "{kind}");
        }
        subscriber::set(None);
    }
}

#[cfg(test)]
mod count_tests {
    use crate::config::{Config, Target};
    use serde_json::json;

    /// 计数口径同界面：DIRECT 记直连，REJECT 两边都不记，其余记代理
    #[test]
    fn connection_counts_match_ui_tally_without_serializing_table() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = std::sync::Arc::new(
            Config::parse(br#"{"proxies":[{"name":"p","type":"socks5","server":"127.0.0.1","port":1080}],"rules":["MATCH,p"]}"#).unwrap(),
        );
        let (src, dst) = ("10.0.0.1:1000".parse().unwrap(), "198.51.100.1:443".parse().unwrap());
        let before = super::connection_counts();
        let open = |target| super::Traffic::addresses(src, dst, &cfg, target, "Tun", "", "tcp");
        let held = [open(Target::Direct), open(Target::Proxy(0)), open(Target::Proxy(0)), open(Target::Reject)];
        let after = super::connection_counts();
        let delta = |key: &str| after[key].as_u64().unwrap() - before[key].as_u64().unwrap();
        assert_eq!((delta("total"), delta("proxied"), delta("direct")), (4, 2, 1));
        // 与整表快照按界面口径数出来的一致
        let snapshot = super::connections();
        let firsts: Vec<&str> = snapshot["connections"].as_array().unwrap().iter().map(|c| c["chains"][0].as_str().unwrap_or("")).collect();
        assert_eq!(after["total"], json!(firsts.len()));
        assert_eq!(after["direct"], json!(firsts.iter().filter(|f| **f == "DIRECT").count()));
        assert_eq!(after["proxied"], json!(firsts.iter().filter(|f| **f != "DIRECT" && !f.starts_with("REJECT")).count()));
        drop(held);
    }
}
