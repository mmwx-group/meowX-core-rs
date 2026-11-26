use crate::{
    config::{Config, Target},
    ingress::{self, DelayMode},
};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock, Mutex, Weak,
    },
    time::{Duration, Instant},
};
#[derive(Clone)]
pub struct Probe {
    pub via: usize,
    pub exit: usize,
    used: Arc<AtomicBool>,
}
impl Probe {
    pub fn parent(&self, exit: usize) -> Option<Target> {
        if exit != self.exit {
            return None;
        }
        self.used.store(true, Ordering::Relaxed);
        Some(Target::Proxy(self.via))
    }
}
struct Failure {
    next: Instant,
    since: Instant,
    delay: Duration,
}
#[derive(Default)]
pub struct Paths(Mutex<HashMap<(usize, usize), Failure>>);
impl Paths {
    pub fn shared(key: String) -> Arc<Self> {
        static POOL: LazyLock<Mutex<HashMap<String, Weak<Paths>>>> =
            LazyLock::new(Default::default);
        let mut pool = POOL.lock().unwrap();
        pool.retain(|_, v| v.strong_count() > 0);
        if let Some(p) = pool.get(&key).and_then(Weak::upgrade) {
            return p;
        }
        let p = Arc::new(Self::default());
        pool.insert(key, Arc::downgrade(&p));
        p
    }
    pub fn failed(&self, via: usize, exit: usize) {
        let mut paths = self.0.lock().unwrap();
        let now = Instant::now();
        if paths.len() >= 2048 {
            paths.retain(|_, v| now - v.since < Duration::from_secs(300));
        }
        if paths.len() < 2048 {
            paths.entry((via, exit)).or_insert(Failure {
                since: now,
                next: now,
                delay: Duration::from_secs(5),
            });
        }
    }
    pub fn blocked(&self, via: usize, exit: usize) -> bool {
        self.0
            .lock()
            .unwrap()
            .get(&(via, exit))
            .is_some_and(|v| v.since.elapsed() < Duration::from_secs(300))
    }
    pub async fn check(cfg: &Arc<Config>) {
        let paths = &cfg.groups.paths;
        let due = {
            let now = Instant::now();
            let mut paths = paths.0.lock().unwrap();
            paths.retain(|_, p| now - p.since < Duration::from_secs(300));
            let mut due = Vec::new();
            for (&(via, exit), p) in paths.iter_mut().filter(|(_, p)| p.next <= now).take(4) {
                p.next = now + p.delay;
                p.delay = (p.delay * 2).min(Duration::from_secs(120));
                due.push((via, exit, p.since));
            }
            due
        };
        futures_util::future::join_all(due.into_iter().map(|(via, exit, since)| async move {
            let Some(group) = cfg.proxies.get(exit).and_then(|p| p.dialer.as_deref()) else {
                return;
            };
            let Some((url, status)) = cfg.groups.probe_spec(group) else {
                return;
            };
            let probe = Probe {
                via,
                exit,
                used: Default::default(),
            };
            let result = ingress::measure_path(
                cfg.clone(),
                Target::Proxy(exit),
                url,
                DelayMode::Full,
                Some(status),
                Duration::from_secs(5),
                Some(probe.clone()),
            )
            .await;
            if result.is_ok() && probe.used.load(Ordering::Relaxed) {
                let mut paths = paths.0.lock().unwrap();
                if paths.get(&(via, exit)).is_some_and(|p| p.since == since) {
                    paths.remove(&(via, exit));
                    drop(paths);
                    crate::event_log::record("代理链整链复测已恢复", group);
                }
            }
        }))
        .await;
    }
}
