use crate::flow_context::INBOUND;
use std::collections::VecDeque;
use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, LazyLock, Mutex,
    },
    time::{Duration, Instant},
};
type Recent =
    crate::bounded_map::BoundedMap<(IpAddr, u32, String, IpAddr), (Instant, String), 2048>;
static RECENT: LazyLock<Mutex<Recent>> = LazyLock::new(Default::default);
static NEXT: AtomicU64 = AtomicU64::new(1);
#[derive(Default, Clone)]
pub(crate) struct Trace(Arc<Mutex<VecDeque<String>>>);
impl Trace {
    pub fn add(&self, label: String) {
        let mut v = self.0.lock().unwrap();
        if v.back() == Some(&label) {
            return;
        }
        if v.len() == 8 {
            v.pop_front();
        }
        v.push_back(label);
    }
    pub fn entries(&self) -> Vec<String> {
        self.0.lock().unwrap().iter().cloned().collect()
    }
}
pub(crate) fn start(origin: &str) -> String {
    let label = format!("DNS-{} · {origin}", NEXT.fetch_add(1, Ordering::Relaxed));
    let _ = INBOUND.try_with(|f| f.dns.add(label.clone()));
    label
}
pub(crate) fn record(id: &str, host: &str, ips: impl Iterator<Item = (IpAddr, u32)>) {
    let _ = INBOUND.try_with(|ctx| {
        let Some(uid) = ctx.owner().uid else { return };
        let mut recent = RECENT.lock().unwrap();
        for (ip, ttl) in ips.take(32) {
            recent.insert(
                (ctx.key.src.ip(), uid, host.to_ascii_lowercase(), ip),
                (
                    Instant::now() + Duration::from_secs(u64::from(ttl.min(600))),
                    id.to_owned(),
                ),
            );
        }
    });
}
pub(crate) fn connection(host: &str) -> Trace {
    INBOUND
        .try_with(|ctx| {
            if let Some(uid) = ctx.owner().uid.filter(|_| !host.is_empty()) {
                let key = (
                    ctx.key.src.ip(),
                    uid,
                    host.to_ascii_lowercase(),
                    ctx.key.dst.ip(),
                );
                if let Some((expires, label)) = RECENT.lock().unwrap().get(&key) {
                    if *expires > Instant::now() {
                        ctx.dns.add(label.clone())
                    }
                }
            }
            ctx.dns.clone()
        })
        .unwrap_or_default()
}
pub fn clear() {
    RECENT.lock().unwrap().clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_connection_history_is_bounded_and_deduplicated() {
        let trace = Trace::default();
        let viewer = trace.clone();
        for i in 0..10 {
            trace.add(i.to_string());
            trace.add(i.to_string());
        }
        assert_eq!(
            viewer.entries(),
            (2..10).map(|i| i.to_string()).collect::<Vec<_>>()
        );
    }
}
