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
    cursor: usize,
    // UDP packets belonging to one association must keep their chosen member.
    datagrams: crate::bounded_map::BoundedMap<
        (std::net::SocketAddr, std::net::SocketAddr),
        (usize, Instant),
        4096,
    >,
    ms: HashMap<String, Option<u64>>,
    picked: String,
    failures: HashMap<String, (usize, Instant)>,
    sites: HashMap<String, (String, Instant)>,
    evidence: crate::smart_sites::Evidence,
    dropped: String,
    checked: Option<Instant>,
    recovery: Option<(Instant, Duration)>,
    used: Option<Instant>,
}
static POOL: LazyLock<Mutex<HashMap<String, Weak<Mutex<Health>>>>> =
    LazyLock::new(Default::default);
pub struct Group {
    name:String,
    kind: String,
    members: Vec<String>,
    fixed: Option<String>,
    strategy: String,
    max_failures: usize,
    priority: Vec<(regex::Regex, f64)>,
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
    relays: HashMap<String, RelayStep>,
    pub paths: Arc<crate::chain_health::Paths>,
}
struct RelayStep {
    exit: String,
    via: String,
    nodes: HashMap<usize, usize>,
}
pub(crate) fn expected(value: Option<&str>) -> Vec<(u16, u16)> {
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
fn site_key(flow: &crate::ruleset::Flow<'_>) -> String {
    if flow.host.is_empty() {
        return flow.dst.ip().to_string();
    }
    let host = flow.host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host;
    }
    psl::domain_str(&host).unwrap_or(&host).to_owned()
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
            let mut priority=Vec::new();
            if g["type"]=="smart" {
                for pair in g["policy-priority"].as_str().unwrap_or("").split(';').map(str::trim).filter(|s|!s.is_empty()) {
                    let (pattern,raw)=pair.rsplit_once(':').ok_or(invalid("invalid smart priority pair"))?;
                    let factor=raw.parse::<f64>().ok().filter(|f|f.is_finite()&&*f>0.0).ok_or(invalid("invalid smart priority factor"))?;
                    priority.push((regex::Regex::new(pattern).map_err(|_|invalid("invalid smart priority expression"))?,factor));
                }
            }
            let strategy = g["strategy"].as_str().unwrap_or("consistent-hashing");
            if g["type"] == "load-balance" && !matches!(strategy, "round-robin" | "consistent-hashing" | "sticky-sessions") {
                return Err(invalid("unknown load-balance strategy"));
            }
            let group = Group {
                name:name.clone(),
                strategy: strategy.to_owned(),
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
                max_failures:g["max-failed-times"].as_u64().unwrap_or(3).max(1) as usize,priority,
                health,
            };
            groups.insert(name, group);
        }
        Ok(Self {
            groups,
            relays: HashMap::new(),
            paths:crate::chain_health::Paths::shared(format!("{}:{nodes}",crate::geodata::home().display())),
        })
    }
    pub fn build_relays(
        &mut self,
        raw: &Value,
        targets: &HashMap<String, Target>,
        proxies: &mut Vec<crate::config::Proxy>,
        roots: &[String],
    ) -> io::Result<()> {
        let declarations: HashMap<_, _> = raw["proxies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|n| Some((n["name"].as_str()?, n)))
            .collect();
        let mut steps = HashMap::new();
        let mut generated = 0;
        for (name, group) in self.groups.iter().filter(|(_, g)| g.kind == "relay") {
            if group.members.len() > 16 {
                return Err(invalid("relay exceeds 16 hops"));
            }
            let mut via = group
                .members
                .first()
                .ok_or(invalid("empty relay group"))?
                .clone();
            for (offset, exit) in group.members.iter().enumerate().skip(1) {
                let last = offset + 1 == group.members.len();
                let mut alias = if last {
                    name.clone()
                } else {
                    format!("{}#relay-step-{}", name, offset)
                };
                if !last {
                    while targets.contains_key(&alias) || steps.contains_key(&alias) {
                        alias.push('_');
                    }
                }
                let mut nodes = HashMap::new();
                let mut pending = vec![exit.as_str()];
                let mut seen = std::collections::HashSet::new();
                while let Some(n) = pending.pop() {
                    if !seen.insert(n) {
                        continue;
                    }
                    if let Some(g) = self.groups.get(n) {
                        if g.kind == "relay" {
                            return Err(invalid(
                                "nested relay exit requires an explicit dialer-proxy",
                            ));
                        }
                        pending.extend(g.members.iter().map(String::as_str));
                        continue;
                    }
                    let Some(Target::Proxy(i)) = targets.get(n) else {
                        continue;
                    };
                    let original = &proxies[*i];
                    if original.dialer.is_some()
                        || original.kind.owns_transport()
                        || original.mieru_udp()
                    {
                        return Err(invalid("relay exit cannot accept an additional TCP dialer"));
                    }
                    if generated >= 4096 {
                        return Err(invalid("too many relay variants"));
                    }
                    let mut node = crate::config::Proxy::decode(
                        declarations
                            .get(n)
                            .ok_or(invalid("missing relay node definition"))?,
                        roots,
                    )?;
                    node.dialer = Some(via.clone());
                    nodes.insert(*i, proxies.len());
                    proxies.push(node);
                    generated += 1;
                }
                steps.insert(
                    alias.clone(),
                    RelayStep {
                        exit: exit.clone(),
                        via,
                        nodes,
                    },
                );
                via = alias;
            }
        }
        self.relays = steps;
        Ok(())
    }
    pub fn active(&self) -> bool {
        self.groups.values().any(Group::dynamic)
    }
    /// 换了网络：旧网络上量出的延迟和记下的失败都不作数了（断网那一刻所有节点都会「失败」），
    /// 清掉并让下一轮健康检查全量重测。手动选择、站点粘性不动。
    pub fn network_changed(&self) {
        for group in self.groups.values() {
            let mut health = group.health.lock().unwrap_or_else(|e| e.into_inner());
            health.failures.clear();
            health.ms.clear();
            health.checked = None;
            health.recovery = None;
        }
    }
    pub fn selected(&self, name: &str, mark: bool) -> Option<String> {
        let g = self.groups.get(name)?;
        if g.kind == "relay" {
            return g.members.last().cloned();
        }
        if g.fixed.is_none() && (g.kind == "load-balance" || g.kind == "smart") {
            let h = g.health.lock().unwrap();
            if !h.picked.is_empty() {
                return Some(h.picked.clone());
            }
        }
        g.pick(mark, None)
    }
    pub fn resolve(
        &self,
        name: String,
        targets: &HashMap<String, Target>,
        mark: bool,
    ) -> Option<Target> {
        self.route(name, targets, mark, None).map(|r| r.0)
    }
    pub fn route(
        &self,
        mut name: String,
        targets: &HashMap<String, Target>,
        mark: bool,
        flow: Option<&crate::ruleset::Flow<'_>>,
    ) -> Option<(Target, Vec<String>)> {
        self.route_at(&mut name, targets, mark, flow, 0)
    }
    fn route_at(
        &self,
        name: &mut String,
        targets: &HashMap<String, Target>,
        mark: bool,
        flow: Option<&crate::ruleset::Flow<'_>>,
        mut depth: usize,
    ) -> Option<(Target, Vec<String>)> {
        let mut groups = Vec::new();
        while depth < 128 {
            depth += 1;
            if let Some(step) = self.relays.get(name) {
                let (exit, tail) =
                    self.route_at(&mut step.exit.clone(), targets, mark, flow, depth)?;
                if self.groups.contains_key(name) {
                    groups.push(name.clone());
                }
                groups.extend(tail);
                match exit {
                    Target::Proxy(i) => return Some((Target::Proxy(*step.nodes.get(&i)?), groups)),
                    Target::Direct => {
                        name.clone_from(&step.via);
                        continue;
                    }
                    target @ (Target::Reject | Target::Drop | Target::Pass) => return Some((target, groups)),
                }
            }
            let Some(group) = self.groups.get(name) else {
                return targets.get(name).copied().map(|target| (target, groups));
            };
            let next = group.pick(mark, flow)?;
            groups.push(std::mem::replace(name, next));
        }
        None
    }
    pub fn failed_path(&self, via: usize, exit: usize) {
        self.paths.failed(via,exit)
    }
    pub fn probe_spec(&self,name:&str)->Option<(&str,&[(u16,u16)])>{
        let g=self.groups.get(name)?;
        (g.dynamic() && g.fixed.is_none()).then_some((g.url.as_str(), g.status.as_slice()))
    }
    pub fn dialer(
        &self,
        group: &str,
        exit: usize,
        targets: &HashMap<String, Target>,
    ) -> Option<Target> {
        let initial = self.resolve(group.to_owned(), targets, true)?;
        let Some(g) = self
            .groups
            .get(group)
            .filter(|g| g.dynamic() && g.fixed.is_none())
        else {
            return Some(initial);
        };
        let Target::Proxy(i) = initial else {
            return Some(initial);
        };
        let recently_failed = |i|self.paths.blocked(i,exit);
        if !recently_failed(i) {
            return Some(initial);
        }
        for member in &g.members {
            if g.health.lock().unwrap().ms.get(member) == Some(&None) {
                continue;
            }
            if let Some(Target::Proxy(other)) = self.resolve(member.clone(), targets, false) {
                if !recently_failed(other) {
                    return Some(Target::Proxy(other));
                }
            }
        }
        Some(initial)
    }
    #[cfg(test)]
    pub fn feedback(&self, groups: &[String],exit:&str,success:bool){self.site_feedback(groups,exit,None,success);}
    pub fn site_feedback(&self, groups: &[String], exit: &str, site:Option<&str>, success: bool) {
        for (i, name) in groups.iter().enumerate() {
            if let Some(g) = self.groups.get(name).filter(|g| g.kind == "smart") {
                let member = groups.get(i + 1).map(String::as_str).unwrap_or(exit);
                if !g.members.iter().any(|m| m == member) {
                    continue;
                }
                let mut health = g.health.lock().unwrap();
                if let Some(host)=site.filter(|s|!s.is_empty()){
                    let normalized=host.trim_end_matches('.').to_ascii_lowercase();
                    let site=psl::domain_str(&normalized).unwrap_or(&normalized);
                    health.evidence.report(member,site,success);
                    if success{health.failures.remove(member);}
                    continue;
                }
                if success {
                    health.failures.remove(member);
                } else {
                    let n = health
                        .failures
                        .get(member)
                        .filter(|(_, t)| t.elapsed() < g.interval)
                        .map_or(1, |(n, _)| n + 1);
                    health
                        .failures
                        .insert(member.to_owned(), (n, Instant::now()));
                    health.sites.retain(|_, (s, _)| s != member);
                }
            }
        }
    }
    pub async fn check(cfg: Arc<Config>) {
        let mut jobs = tokio::task::JoinSet::new();
        let limit = Arc::new(tokio::sync::Semaphore::new(8));
        for group in cfg.groups.groups.values() {
            if !group.dynamic() {
                continue;
            }
            if group.kind=="smart" && group.members.len()>1{
                let suspect=group.health.lock().unwrap().evidence.due(Instant::now());
                if let Some(name)=suspect {
                    if let Some(node) = cfg.preview(&name) {
                        let witness = group.members.iter().filter(|n| **n != name)
                            .filter_map(|n| cfg.preview(n).filter(|target| *target != node).map(|t| (n,t)))
                            .max_by_key(|(n,_)| group.health.lock().unwrap().ms.get(*n).is_some_and(Option::is_some));
                        if let Some((_,other)) = witness {
                            let (cfg,limit,url,status,h)=(cfg.clone(),limit.clone(),group.url.clone(),group.status.clone(),group.health.clone());
                            jobs.spawn(async move {
                                let Ok(_slot)=limit.acquire().await else{return;};
                                let probe=|t|ingress::measure(cfg.clone(),t,&url,ingress::DelayMode::Full,Some(&status),Duration::from_secs(5));
                                let (suspect,witness)=tokio::join!(probe(node),probe(other));
                                if witness.is_err(){return;}
                                let mut h=h.lock().unwrap();
                                let sites=h.evidence.confirm(&name);
                                if sites>0 && (sites>=2 || suspect.is_err()){
                                    let n=h.failures.get(&name).filter(|(_,at)|at.elapsed()<Duration::from_secs(120)).map_or(1,|(n,_)|n+1);
                                    h.failures.insert(name,(n,Instant::now()));
                                }
                            });
                        }
                    }
                }
            }
            for name in group.due_probes(Instant::now()) {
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
        crate::chain_health::Paths::check(&cfg).await;
        while jobs.join_next().await.is_some() {}
    }
}
impl Group {
    fn due_probes(&self, now: Instant) -> Vec<&String> {
        let mut health = self.health.lock().unwrap();
        if self.lazy
            && health
                .used
                .is_none_or(|t| now.saturating_duration_since(t) > self.interval.saturating_mul(2))
        {
            health.recovery = None;
            return vec![];
        }
        if health
            .checked
            .is_none_or(|t| now.saturating_duration_since(t) >= self.interval)
        {
            health.checked = Some(now);
            health.recovery = None;
            return self.members.iter().collect();
        }
        if self.kind != "fallback" {
            return vec![];
        }
        // A live pinned node wins even if an earlier node comes back.
        let pinned = self.fixed.as_ref().is_some_and(|n| {
            self.members.contains(n) && health.dropped != *n && health.ms.get(n) != Some(&None)
        });
        let dead: Vec<_> = self
            .members
            .iter()
            .take_while(|n| health.ms.get(*n) == Some(&None))
            .collect();
        if pinned || dead.is_empty() {
            health.recovery = None;
            return vec![];
        }
        let checked = health.checked.unwrap();
        let (at, delay) = health
            .recovery
            .unwrap_or((checked + Duration::from_secs(3), Duration::from_secs(15)));
        if now < at {
            return vec![];
        }
        health.recovery = Some((
            now + delay.min(self.interval),
            delay.saturating_mul(2).min(self.interval),
        ));
        dead
    }

    fn dynamic(&self) -> bool {
        matches!(
            self.kind.as_str(),
            "url-test" | "fallback" | "load-balance" | "smart"
        )
    }
    fn pick(&self, mark: bool, flow: Option<&crate::ruleset::Flow<'_>>) -> Option<String> {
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
        if self.kind == "smart" {
            let key = flow.map(site_key);
            let failures = |n: &str| {
                h.failures
                    .get(n)
                    .filter(|(_, t)| t.elapsed() < self.interval)
                    .map_or(0, |(n, _)| *n)
            };
            let healthy = |n: &str| h.ms.get(n) != Some(&None) && failures(n) < self.max_failures;
            if let Some((member, _)) = key
                .as_ref()
                .and_then(|k| h.sites.get(k))
                .filter(|(n, t)| healthy(n) && key.as_ref().is_none_or(|s|!h.evidence.avoids(n,s)) && t.elapsed() < Duration::from_secs(3600))
            {
                return Some(member.clone());
            }
            let selected = self
                .members
                .iter()
                .filter(|n| healthy(n))
                .min_by_key(|n| {
                    let scale = self
                        .priority
                        .iter()
                        .find(|(r, _)| r.is_match(n))
                        .map_or(1.0, |(_, f)| *f);
                    let site_penalty=key.as_ref().is_some_and(|s|h.evidence.avoids(n,s));
                    (site_penalty, ((h.ms.get(*n).copied().flatten().unwrap_or(1000) as f64 / scale) as u64).saturating_add((failures(n) as u64).saturating_mul(1000)))
                })?
                .clone();
            if mark {
                if let Some(key) = key {
                    if h.sites.len() >= 2048 {
                        h.sites
                            .retain(|_, (_, t)| t.elapsed() < Duration::from_secs(3600));
                    }
                    if h.sites.len() < 2048 {
                        h.sites.insert(key, (selected.clone(), Instant::now()));
                    }
                }
                h.picked = selected.clone();
            }
            return Some(selected);
        }
        if self.kind == "load-balance" {
            let index = match (self.strategy.as_str(), flow) {
                ("round-robin", _) => {
                    let now = Instant::now();
                    let assoc = flow.filter(|f| f.udp).map(|f| (f.src, f.dst));
                    if let Some(key) = assoc {
                        if let Some(&(i, at)) = h.datagrams.get(&key) {
                            if now.duration_since(at) < Duration::from_secs(120)
                                && h.ms.get(&self.members[i]) != Some(&None)
                            {
                                h.datagrams.insert(key, (i, now));
                                return Some(self.members[i].clone());
                            }
                        }
                    }
                    let i = (0..self.members.len())
                        .map(|n| (h.cursor + n) % self.members.len())
                        .find(|&i| h.ms.get(&self.members[i]) != Some(&None))?;
                    if mark {
                        h.cursor = (i + 1) % self.members.len();
                        if let Some(key) = assoc {
                            h.datagrams.insert(key, (i, now));
                        }
                    }
                    i
                }
                (_, Some(f)) => {
                    // Rendezvous hashing preserves other members' assignments when a member goes away.
                    let destination = site_key(f);
                    let mut key = blake3::Hasher::new();
                    if self.strategy == "sticky-sessions" {
                        key.update(f.src.ip().to_string().as_bytes());
                    }
                    key.update(&[0]);
                    key.update(destination.as_bytes());
                    key.update(&[0]);
                    self.members
                        .iter()
                        .enumerate()
                        .filter(|(_, n)| h.ms.get(*n) != Some(&None))
                        .max_by_key(|(_, n)| {
                            *key.clone().update(n.as_bytes()).finalize().as_bytes()
                        })
                        .map(|(i, _)| i)?
                }
                _ => {
                    return Some(if h.picked.is_empty() {
                        first.clone()
                    } else {
                        h.picked.clone()
                    })
                }
            };
            if mark {
                h.picked = self.members[index].clone();
            }
            return Some(self.members[index].clone());
        }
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
        let changed=mark && !h.picked.is_empty() && h.picked!=*candidate;
        h.picked = candidate.clone();
        drop(h);
        if changed {crate::event_log::record("代理组自动切换",&self.name);}
        Some(candidate.clone())
    }
}

#[cfg(test)]
mod balance_tests {
    use super::*;
    use crate::ruleset::Flow;
    fn group(strategy: &str) -> Groups {
        Groups::new(&serde_json::json!({"proxy-groups":[{"name":"LB","type":"load-balance","strategy":strategy,"proxies":["A","B","C"]}]})).unwrap()
    }
    fn flow(host: &str, udp: bool) -> Flow<'_> {
        Flow {
            host,
            udp,
            src: "192.0.2.1:1357".parse().unwrap(),
            dst: "192.0.2.2:443".parse().unwrap(),
            original_ip: true,
            http: None,
        }
    }
    #[test]
    fn fallback_rechecks_only_higher_priority_failures_with_backoff() {
        let groups = Groups::new(&serde_json::json!({"proxy-groups":[{"name":"FB","type":"fallback","lazy":false,"interval":300,"proxies":["A","B","C","D"]}]})).unwrap();
        let g = &groups.groups["FB"];
        let start = Instant::now();
        let due = |seconds| {
            g.due_probes(start + Duration::from_secs(seconds))
                .into_iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        };
        assert_eq!(due(0), ["A", "B", "C", "D"]);
        g.health.lock().unwrap().ms.extend([
            ("A".into(), None),
            ("B".into(), None),
            ("C".into(), Some(20)),
            ("D".into(), None),
        ]);
        assert!(due(2).is_empty());
        assert_eq!(due(3), ["A", "B"]);
        g.health.lock().unwrap().ms.insert("B".into(), Some(10));
        assert!(due(17).is_empty());
        assert_eq!(due(18), ["A"]);
        assert!(due(47).is_empty());
        assert_eq!(due(48), ["A"]);
        g.health.lock().unwrap().ms.insert("A".into(), Some(12));
        assert!(due(120).is_empty());
        assert_eq!(due(300), ["A", "B", "C", "D"]);
    }
    #[test]
    fn round_robin_preserves_udp_associations_and_skips_failed_members() {
        let groups = group("round-robin");
        let g = &groups.groups["LB"];
        let pick = |udp| g.pick(true, Some(&flow("example.test", udp))).unwrap();
        assert_eq!([pick(false), pick(false), pick(false)], ["A", "B", "C"]);
        assert_eq!([pick(true), pick(false), pick(true)], ["A", "B", "A"]);
        g.health.lock().unwrap().ms.insert("A".into(), None);
        assert_eq!(pick(true), "C");
        assert_eq!(pick(true), "C");
    }
    #[test]
    fn failing_paths_do_not_demote_a_member_for_other_exits() {
        let g=Groups::new(&serde_json::json!({"proxy-groups":[{"name":"front","type":"fallback","proxies":["a","b"]}]})).unwrap();
        let targets = HashMap::from([
            ("a".into(), Target::Proxy(0)),
            ("b".into(), Target::Proxy(1)),
        ]);
        assert!(matches!(
            g.dialer("front", 2, &targets),
            Some(Target::Proxy(0))
        ));
        g.failed_path(0, 2);
        assert!(matches!(
            g.dialer("front", 2, &targets),
            Some(Target::Proxy(1))
        ));
        assert!(matches!(
            g.dialer("front", 3, &targets),
            Some(Target::Proxy(0))
        ));
    }
    #[test]
    fn smart_uses_priority_and_discards_site_stickiness_on_failure() {
        let groups=Groups::new(&serde_json::json!({"proxy-groups":[{"name":"SMART","type":"smart","proxies":["A","B"],"policy-priority":"^B$:2","max-failed-times":1}]})).unwrap();
        let g = &groups.groups["SMART"];
        g.health
            .lock()
            .unwrap()
            .ms
            .extend([("A".into(), Some(100)), ("B".into(), Some(150))]);
        let pick = || g.pick(true, Some(&flow("site.test", false))).unwrap();
        assert_eq!(pick(), "B");
        g.health.lock().unwrap().ms.insert("A".into(), Some(20));
        assert_eq!(pick(), "B");
        groups.feedback(&["SMART".into()], "B", false);
        assert_eq!(pick(), "A");
        // 换网后失败记录和旧延迟清零；重新量出延迟后，没有粘性的新站点又选回优先级更高的 B
        let other = || g.pick(true, Some(&flow("other.test", false))).unwrap();
        g.health.lock().unwrap().ms.extend([("A".into(), Some(100)), ("B".into(), Some(150))]);
        assert_eq!(other(), "A");
        groups.network_changed();
        {
            let health = g.health.lock().unwrap();
            assert!(health.failures.is_empty() && health.ms.is_empty() && health.checked.is_none());
        }
        g.health.lock().unwrap().ms.extend([("A".into(), Some(100)), ("B".into(), Some(150))]);
        assert_eq!(g.pick(true, Some(&flow("third.test", false))).unwrap(), "B");
    }
    #[test]
    fn consistent_hash_uses_registrable_sites_and_separates_private_suffixes() {
        let groups = group("consistent-hashing");
        let g = &groups.groups["LB"];
        let first = g.pick(true, Some(&flow("login.example.co.uk", false)));
        for n in 0..60 {
            assert_eq!(
                g.pick(true, Some(&flow(&format!("s{n}.EXAMPLE.co.uk."), false))),
                first
            );
        }
        assert_ne!(
            site_key(&flow("a.github.io", false)),
            site_key(&flow("b.github.io", false))
        );
        assert_eq!(site_key(&flow("192.0.2.17", false)), "192.0.2.17");
    }

    #[test]
    fn consistent_hash_only_moves_hosts_from_the_failed_member() {
        let groups = group("consistent-hashing");
        let g = &groups.groups["LB"];
        let hosts = (0..80).map(|i| format!("site{i}.test")).collect::<Vec<_>>();
        let selections = || {
            hosts
                .iter()
                .map(|host| g.pick(true, Some(&flow(host, false))).unwrap())
                .collect::<Vec<_>>()
        };
        let initial = selections();
        assert_eq!(initial, selections());
        assert!(["A", "B", "C"]
            .iter()
            .all(|m| initial.iter().any(|x| x == m)));
        g.health.lock().unwrap().ms.insert("B".into(), None);
        for (before, after) in initial.iter().zip(selections()) {
            assert_ne!(after, "B");
            if before != "B" {
                assert_eq!(*before, after);
            }
        }
    }
}
