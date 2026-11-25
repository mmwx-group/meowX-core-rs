use super::{checked_keys, random, range, Endpoint, Factory};
use crate::config::invalid;
use bytes::Bytes;
use h2::client::SendRequest;
use serde_json::Value;
use std::{
    io,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Weak,
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
type Span = (usize, usize);
fn pick(s: Span) -> io::Result<usize> {
    Ok(s.0 + random()? as usize % (1 + s.1 - s.0))
}
struct Rules {
    concurrency: Span,
    connections: usize,
    reuses: Span,
    requests: Span,
    seconds: Span,
    keepalive: usize,
}
pub(super) struct Pool {
    rules: Rules,
    entries: Arc<Mutex<Vec<Arc<Entry>>>>,
}
struct Entry {
    sender: SendRequest<Bytes>,
    alive: Arc<std::sync::atomic::AtomicBool>,
    users: AtomicUsize,
    times: AtomicUsize,
    requests: AtomicUsize,
    stamp: AtomicUsize,
    concurrency: usize,
    max_times: usize,
    max_requests: usize,
    deadline: Option<Instant>,
    generation: usize,
}
static GENERATION: AtomicUsize = AtomicUsize::new(0);
pub(crate) fn invalidate() {
    GENERATION.fetch_add(1, Ordering::Relaxed);
}
pub(super) struct Lease {
    sender: SendRequest<Bytes>,
    entry: Option<Arc<Entry>>,
    pool: Weak<Mutex<Vec<Arc<Entry>>>>,
}
impl Lease {
    pub fn single(sender: SendRequest<Bytes>) -> Arc<Self> {
        Arc::new(Self {
            sender,
            entry: None,
            pool: Weak::new(),
        })
    }
    pub fn request(&self) -> SendRequest<Bytes> {
        if let Some(e) = &self.entry {
            e.requests.fetch_add(1, Ordering::Relaxed);
        }
        self.sender.clone()
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let Some(e) = &self.entry else { return };
        if e.users.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let stamp = e.stamp.load(Ordering::Acquire);
        let weak = Arc::downgrade(e);
        let pool = self.pool.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if let (Some(e), Some(p)) = (weak.upgrade(), pool.upgrade()) {
                let mut entries = p.lock().await;
                if e.users.load(Ordering::Acquire) == 0 && e.stamp.load(Ordering::Acquire) == stamp
                {
                    entries.retain(|x| !Arc::ptr_eq(x, &e));
                }
            }
        });
    }
}
impl Pool {
    pub fn parse(v: &Value) -> io::Result<Option<Self>> {
        if v.is_null() {
            return Ok(None);
        }
        checked_keys(
            v,
            &[
                "max-concurrency",
                "max-connections",
                "c-max-reuse-times",
                "h-max-request-times",
                "h-max-reusable-secs",
                "h-keep-alive-period",
            ],
        )?;
        let span = |k: &str| range(&v[k], (0, 0), i32::MAX as usize);
        let keepalive = v
            .get("h-keep-alive-period")
            .map(|v| {
                v.as_u64()
                    .and_then(|x| usize::try_from(x).ok())
                    .filter(|n| *n <= i32::MAX as usize)
                    .ok_or(invalid("invalid XHTTP keepalive"))
            })
            .transpose()?
            .unwrap_or(0);
        Ok(Some(Self {
            rules: Rules {
                concurrency: span("max-concurrency")?,
                connections: pick(span("max-connections")?)?,
                reuses: span("c-max-reuse-times")?,
                requests: span("h-max-request-times")?,
                seconds: span("h-max-reusable-secs")?,
                keepalive,
            },
            entries: Default::default(),
        }))
    }
    pub async fn lease(&self, endpoint: &Endpoint, f: &Factory) -> io::Result<Arc<Lease>> {
        let mut entries = self.entries.lock().await;
        let generation = GENERATION.load(Ordering::Relaxed);
        let under = |n: usize, max: usize| max == 0 || n < max;
        entries.retain(|e| {
            e.alive.load(Ordering::Acquire)
                && e.generation == generation
                && e.deadline.is_none_or(|d| Instant::now() < d)
                && under(e.times.load(Ordering::Relaxed), e.max_times)
                && under(e.requests.load(Ordering::Relaxed), e.max_requests)
        });
        let mut available = entries
            .iter()
            .filter(|e| under(e.users.load(Ordering::Relaxed), e.concurrency))
            .collect::<Vec<_>>();
        let entry = if entries.len() >= self.rules.connections && !available.is_empty() {
            let idx = random()? as usize % available.len();
            available.swap_remove(idx).clone()
        } else {
            let wire = endpoint.dial(f).await?;
            let (sender, mut conn) = h2::client::Builder::new()
                .initial_window_size(1 << 20)
                .initial_connection_window_size(4 << 20)
                .handshake(wire)
                .await
                .map_err(io::Error::other)?;
            let mut ping = conn.ping_pong().ok_or(invalid("HTTP/2 ping unavailable"))?;
            let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let watch = alive.clone();
            let period = self.rules.keepalive;
            tokio::spawn(async move {
                let heartbeat = async move {
                    if period == 0 {
                        return std::future::pending::<()>().await;
                    }
                    loop {
                        tokio::time::sleep(Duration::from_secs(period as u64)).await;
                        if !matches!(
                            tokio::time::timeout(
                                Duration::from_secs(15),
                                ping.ping(h2::Ping::opaque())
                            )
                            .await,
                            Ok(Ok(_))
                        ) {
                            return;
                        }
                    }
                };
                tokio::select! {_=conn=>{},_=heartbeat=>{}}
                watch.store(false, Ordering::Release);
            });
            let secs = pick(self.rules.seconds)?;
            let e = Arc::new(Entry {
                sender,
                alive,
                generation,
                users: 0.into(),
                times: 0.into(),
                requests: 0.into(),
                stamp: 0.into(),
                concurrency: pick(self.rules.concurrency)?,
                max_times: pick(self.rules.reuses)?,
                max_requests: pick(self.rules.requests)?,
                deadline: (secs != 0).then(|| Instant::now() + Duration::from_secs(secs as u64)),
            });
            entries.push(e.clone());
            e
        };
        entry.users.fetch_add(1, Ordering::AcqRel);
        entry.stamp.fetch_add(1, Ordering::AcqRel);
        entry.times.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(Lease {
            sender: entry.sender.clone(),
            entry: Some(entry),
            pool: Arc::downgrade(&self.entries),
        }))
    }
}
