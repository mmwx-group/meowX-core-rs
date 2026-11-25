use crate::{
    config::{invalid, Config, Target},
    ingress,
};
use serde_json::Value;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, LazyLock, Mutex, Weak},
    time::{Duration, Instant},
};

#[derive(Default)]
struct Health {
    ms: HashMap<String, Option<u64>>,
    picked: String,
    dropped: String,
    checked: Option<Instant>,
    used: Option<Instant>,
}
static POOL: LazyLock<Mutex<HashMap<String, Weak<Mutex<Health>>>>> =
    LazyLock::new(Default::default);
pub struct Group {
    kind: String,
    members: Vec<String>,
    fixed: Option<String>,
    url: String,
    interval: Duration,
    tolerance: u64,
    lazy: bool,
    status: Vec<(u16, u16)>,
    health: Arc<Mutex<Health>>,
}
#[derive(Default)]
pub struct Groups {
    groups: HashMap<String, Group>,
}
fn expected(value: Option<&str>) -> Vec<(u16, u16)> {
    value
        .unwrap_or("")
        .split('/')
        .filter_map(|v| {
            let (a, b) = v.split_once('-').unwrap_or((v, v));
            let lo = a.trim().parse().ok()?;
            let hi = b.trim().parse().ok()?;
            (lo <= hi).then_some((lo, hi))
        })
        .collect()
}
impl Groups {
    pub fn new(raw: &Value) -> io::Result<Self> {
        let mut pool = POOL.lock().unwrap();
        pool.retain(|_, p| p.strong_count() > 0);
        let nodes = blake3::hash(raw["proxies"].to_string().as_bytes());
        let mut groups = HashMap::new();
        for g in raw["proxy-groups"].as_array().into_iter().flatten() {
            let name = g["name"]
                .as_str()
                .ok_or(invalid("group name missing"))?
                .to_owned();
            let members = g["proxies"]
                .as_array()
                .ok_or(invalid("group has no members"))?
                .iter()
                .filter_map(|p| p.as_str().map(str::to_owned))
                .collect();
            let fixed = raw["selected-map"][&name]
                .as_str()
                .filter(|n| !n.is_empty())
                .map(str::to_string);
            let key = format!(
                "{}:{}:{}",
                nodes,
                blake3::hash(g.to_string().as_bytes()),
                crate::geodata::home().display()
            );
            let health = pool
                .get(&key)
                .and_then(Weak::upgrade)
                .unwrap_or_else(|| Arc::new(Mutex::new(Health::default())));
            pool.insert(key, Arc::downgrade(&health));
            let group = Group {
                kind: g["type"].as_str().unwrap_or("select").to_owned(),
                members,
                fixed,
                url: g["url"]
                    .as_str()
                    .unwrap_or("https://www.gstatic.com/generate_204")
                    .to_owned(),
                interval: Duration::from_secs(
                    g["interval"].as_u64().filter(|n| *n > 0).unwrap_or(300),
                ),
                tolerance: g["tolerance"].as_u64().unwrap_or(0),
                lazy: g["lazy"].as_bool().unwrap_or(true),
                status: expected(g["expected-status"].as_str()),
                health,
            };
            groups.insert(name, group);
        }
        Ok(Self { groups })
    }
    pub fn active(&self) -> bool {
        self.groups.values().any(Group::dynamic)
    }
    pub fn selected(&self, name: &str, mark: bool) -> Option<String> {
        self.groups.get(name).and_then(|g| g.pick(mark))
    }
    pub fn resolve(
        &self,
        mut name: String,
        targets: &HashMap<String, Target>,
        mark: bool,
    ) -> Option<Target> {
        for _ in 0..128 {
            match self.selected(&name, mark) {
                Some(child) => name = child,
                None => return targets.get(&name).copied(),
            }
        }
        None
    }
    pub async fn check(cfg: Arc<Config>) {
        let mut jobs = tokio::task::JoinSet::new();
        let limit = Arc::new(tokio::sync::Semaphore::new(8));
        for group in cfg.groups.groups.values() {
            if !group.dynamic() {
                continue;
            }
            {
                let mut h = group.health.lock().unwrap();
                if group.lazy
                    && h.used
                        .is_none_or(|u| u.elapsed() > group.interval.saturating_mul(2))
                {
                    continue;
                }
                let retry = if group.kind == "fallback" && h.ms.values().any(Option::is_none) {
                    group.interval.min(Duration::from_secs(15))
                } else {
                    group.interval
                };
                if h.checked.is_some_and(|t| t.elapsed() < retry) {
                    continue;
                }
                h.checked = Some(Instant::now());
            }
            for name in &group.members {
                let Some(target) = cfg.target(name) else {
                    continue;
                };
                let (limit, cfg, url, name, health, status) = (
                    limit.clone(),
                    cfg.clone(),
                    group.url.clone(),
                    name.clone(),
                    group.health.clone(),
                    group.status.clone(),
                );
                jobs.spawn(async move {
                    let Ok(_slot) = limit.acquire_owned().await else {
                        return;
                    };
                    let mode = ingress::DelayMode::parse("", cfg.unified_delay);
                    let ms = ingress::measure(cfg, target, &url, mode, Some(&status), Duration::from_secs(5)).await.ok();
                    health.lock().unwrap().ms.insert(name, ms);
                });
            }
        }
        while jobs.join_next().await.is_some() {}
    }
}
impl Group {
    fn dynamic(&self) -> bool {
        matches!(self.kind.as_str(), "url-test" | "fallback")
    }
    fn pick(&self, mark: bool) -> Option<String> {
        let first = self.members.first()?;
        let fixed = self.fixed.as_ref().filter(|n| self.members.contains(n));
        if !self.dynamic() {
            return Some(fixed.unwrap_or(first).clone());
        }
        let mut h = self.health.lock().unwrap();
        if mark {
            h.used = Some(Instant::now())
        }
        if let Some(n) = fixed {
            if h.dropped != *n && h.ms.get(n) != Some(&None) {
                return Some(n.clone());
            }
            h.dropped = n.clone();
        } else {
            h.dropped.clear()
        }
        let available = |n: &&String| h.ms.get(*n) != Some(&None);
        let candidate = if self.kind == "fallback" {
            self.members.iter().find(available)
        } else {
            self.members
                .iter()
                .filter(available)
                .min_by_key(|m| h.ms.get(*m).copied().flatten().unwrap_or(u64::MAX))
        }
        .unwrap_or(first);
        if self.kind == "url-test" {
            if let (Some(Some(old)), Some(Some(new))) = (h.ms.get(&h.picked), h.ms.get(candidate)) {
                if *old <= new.saturating_add(self.tolerance) {
                    return Some(h.picked.clone());
                }
            }
        }
        h.picked = candidate.clone();
        Some(candidate.clone())
    }
}
