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
    checked: Option<Instant>,
    recovery: Option<(Instant, Duration)>,
    used: Option<Instant>,
}
/// 被动摘除：真实连接的连续失败只在这么长的窗口里累计
const PASSIVE_WINDOW: Duration = Duration::from_secs(60);
/// 被动摘除后提前复测全组，两次提前复测至少隔这么久（免得一个打不开的站点引得不停测速）
const RECHECK_GAP: Duration = Duration::from_secs(30);
/// 一次测速的结果：节点（或嵌套组）名、测试地址、期望状态码、延迟（None 为失败）
type Probed = (String, String, Vec<(u16, u16)>, Option<u64>);
static POOL: LazyLock<Mutex<HashMap<String, Weak<Mutex<Health>>>>> =
    LazyLock::new(Default::default);
pub struct Group {
    name:String,
    kind: String,
    members: Vec<String>,
    fixed: Option<String>,
    strategy: String,
    hash_by_user: bool,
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
            let members: Vec<String> = g["proxies"]
                .as_array()
                .ok_or(invalid("group has no members"))?
                .iter()
                .filter_map(|p| p.as_str().map(str::to_owned))
                .collect();
            // 保存的选择不是组里的成员（订阅更新后节点改了名、被去掉）时按没手选算。pick 本来就只认成员，
            // 但别处看的是「有没有手选」：残留的旧名会让这个组跳过链路探测（probe_spec）、不按路径换节点（dialer），
            // load-balance / smart 也不沿用自己挑好的（selected）
            // select 的默认值只在手选失效时生效。按展开后的成员校验，不复活被过滤的节点。
            let default = if g["type"] == "select" {
                g["default-selected"].as_str()
            } else {
                None
            };
            let fixed = raw["selected-map"][&name]
                .as_str()
                .into_iter()
                .chain(default)
                .find(|n| !n.is_empty() && members.iter().any(|m| m == n))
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
            let hash_by_user = g["type"] == "load-balance"
                && match &g["hash-key"] {
                    Value::Null => false,
                    key if key == "" => false,
                    key if key == "in-user" && strategy != "round-robin" => true,
                    _ => return Err(invalid("unsupported load-balance hash-key")),
                };
            let group = Group {
                name:name.clone(),
                strategy: strategy.to_owned(),
                hash_by_user,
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
    /// 编译中转引用时与运行时使用同一个有效选择，避免校验了另一条链路。
    pub(crate) fn fixed_member(&self, name: &str) -> Option<&str> {
        self.groups.get(name)?.fixed.as_deref()
    }
    pub fn active(&self) -> bool {
        self.groups.values().any(Group::dynamic)
    }
    /// 换配置（订阅更新、改设置）后，把上一份配置里同名组的延迟记录和当前选中的成员带过来。
    /// 节点表或组的定义一变，各组就是全新的健康状态：所有成员都没有记录，自动组会落到第一个成员上——
    /// 订阅里新增的节点排在最前时，空闲的组全都变成它；而 lazy 的空闲组不会被定时检查，就一直停在那里
    /// （在用的组几秒后会被重测纠正，所以表现为「空闲的组会跳、在用的不跳」）。
    /// 成员按名字对应；`renamed`（新名 → 旧名，见 Config::renamed_from）里的成员按旧名取记录——主控把外部节点的
    /// 剩余流量拼在节点名后面，用量一变名字就变。新成员没有记录，下一轮检查时测。已有记录不覆盖。
    pub fn inherit(&self, previous: &Groups, renamed: &HashMap<String, String>) {
        for (name, group) in &self.groups {
            let Some(old) = previous.groups.get(name) else { continue };
            if Arc::ptr_eq(&group.health, &old.health) {
                continue;
            }
            let old = old.health.lock().unwrap_or_else(|e| e.into_inner());
            let mut new = group.health.lock().unwrap_or_else(|e| e.into_inner());
            for member in &group.members {
                if let Some(ms) = old.ms.get(renamed.get(member).unwrap_or(member)) {
                    new.ms.entry(member.clone()).or_insert(*ms);
                }
            }
            if new.picked.is_empty() {
                if let Some(picked) = group.members.iter().find(|m| *renamed.get(*m).unwrap_or(m) == old.picked) {
                    new.picked.clone_from(picked);
                }
            }
            if new.used.is_none() {
                new.used = old.used;
            }
        }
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
            if let Some(g) = self.groups.get(name).filter(|g| g.dynamic()) {
                let member = groups.get(i + 1).map(String::as_str).unwrap_or(exit);
                if !g.members.iter().any(|m| m == member) {
                    continue;
                }
                let mut health = g.health.lock().unwrap();
                if g.kind != "smart" {
                    g.passive(&mut health, member, success);
                    continue;
                }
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
    /// 一轮测速的结果。测了两个以上却全部失败，多半是本机这会儿没网（电梯里、切网的瞬间），整轮作废、
    /// 保留原有结果，不把所有节点都记成不可用（同 concord）。
    fn record_round(&self, results: Vec<Probed>) {
        if results.len() >= 2 && results.iter().all(|r| r.3.is_none()) {
            return;
        }
        for (name, url, status, ms) in results {
            self.record_delay(&name, &url, &status, ms);
            // 把内核自己的健康检查结果也发给界面（同 mihomo）。以前只有节点集的健康检查会发，
            // url-test / fallback 组测出来的延迟界面上看不到，没有节点集的订阅连上后节点页一片空白
            crate::observe::push(
                "delay",
                serde_json::json!({"name":name,"url":url,"value":ms.map_or(-1, |v| v as i64)}),
            );
        }
    }
    /// 把一次测速结果写给所有含这个节点、测试地址和期望状态码都相同的自动组：同一节点不必每个组各测一遍，
    /// 各组依据的延迟也一致。手动测速的结果也经这里回写。
    pub(crate) fn record_delay(&self, name: &str, url: &str, status: &[(u16, u16)], ms: Option<u64>) {
        for group in self.groups.values().filter(|g| {
            g.dynamic() && g.url == url && g.status == status && g.members.iter().any(|m| m == name)
        }) {
            group.health.lock().unwrap().ms.insert(name.to_owned(), ms);
        }
    }
    pub async fn check(cfg: Arc<Config>) {
        let mut jobs = tokio::task::JoinSet::new();
        let mut probes = tokio::task::JoinSet::new();
        let mut asked = std::collections::HashSet::new();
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
                // 多个组含同一节点、测试地址也相同时只测一次
                if !asked.insert((name.clone(), group.url.clone(), group.status.clone())) {
                    continue;
                }
                let Some(target) = cfg.target(name) else {
                    continue;
                };
                let (limit, cfg, url, name, status) = (
                    limit.clone(),
                    cfg.clone(),
                    group.url.clone(),
                    name.clone(),
                    group.status.clone(),
                );
                probes.spawn(async move {
                    let _slot = limit.acquire_owned().await.ok()?;
                    let mode = ingress::DelayMode::parse("", cfg.unified_delay);
                    let ms = ingress::measure(cfg, target, &url, mode, Some(&status), Duration::from_secs(5)).await.ok();
                    Some((name, url, status, ms))
                });
            }
        }
        crate::chain_health::Paths::check(&cfg).await;
        while jobs.join_next().await.is_some() {}
        let mut results: Vec<Probed> = Vec::new();
        while let Some(done) = probes.join_next().await {
            results.extend(done.ok().flatten());
        }
        cfg.groups.record_round(results);
    }
}
impl Group {
    /// url-test / fallback / load-balance 根据真实连接的结果摘除成员：窗口内连续失败够 max-failed-times 次
    /// （中间有一次成功就清零），按测速失败处理并尽快复测全组。以前这几种组只看定时测速（默认 300 秒一轮），
    /// 当前节点中途挂掉最多要黑一整轮。用连续次数而不是单次失败，是因为目标站自己打不开也会表现为失败。
    fn passive(&self, health: &mut Health, member: &str, success: bool) {
        if success {
            health.failures.remove(member);
            return;
        }
        let failed = health
            .failures
            .get(member)
            .filter(|(_, at)| at.elapsed() < PASSIVE_WINDOW)
            .map_or(1, |(n, _)| n + 1);
        if failed < self.max_failures {
            health.failures.insert(member.to_owned(), (failed, Instant::now()));
            return;
        }
        health.failures.remove(member);
        health.ms.insert(member.to_owned(), None);
        if health.checked.is_none_or(|at| at.elapsed() >= RECHECK_GAP) {
            health.checked = None;
        }
    }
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
        // 两轮定时检查之间按退避提前复测的成员：fallback 里排在前面却不可用的，以及任何自动组里
        // 用户手选却不可用的（它一恢复就要选回去，不能干等一整轮）。
        // A live pinned node wins even if an earlier node comes back.
        let pinned = self.members.iter().find(|m| self.fixed.as_ref() == Some(*m));
        let pinned_alive = pinned.is_some_and(|n| health.ms.get(n) != Some(&None));
        let mut dead: Vec<_> = if self.kind == "fallback" && !pinned_alive {
            self.members
                .iter()
                .take_while(|n| health.ms.get(*n) == Some(&None))
                .collect()
        } else {
            vec![]
        };
        if let Some(n) = pinned.filter(|n| !pinned_alive && !dead.contains(n)) {
            dead.push(n);
        }
        if dead.is_empty() {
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
    fn balance_key(&self, flow: Option<&crate::ruleset::Flow<'_>>) -> Option<blake3::Hasher> {
        // 与 IN-USER 规则共用已认证的入站身份。中转拨号可能没有原始目标流。
        let mut key = blake3::Hasher::new();
        if self.hash_by_user
            && crate::flow_context::INBOUND
                .try_with(|ctx| {
                    if ctx.user.is_empty() {
                        return false;
                    }
                    key.update(b"in-user\0");
                    key.update(ctx.user.as_bytes());
                    true
                })
                .unwrap_or(false)
        {
            return Some(key);
        }
        // TUN 等无认证的流量仍使用原策略，不能把所有匿名请求固定到同一节点。
        let f = flow?;
        if self.strategy == "sticky-sessions" {
            key.update(f.src.ip().to_string().as_bytes());
        }
        key.update(&[0]);
        key.update(site_key(f).as_bytes());
        Some(key)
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
        // 手选的成员可用就用它；不可用时只是这会儿跳过、按自动的办法选，它恢复后自动选回来
        // （同 mihomo 的 url-test；mihomo 的 fallback 要等重载配置才恢复，这里两种组一致）。
        // 以前一旦判为不可用就永久搁置，直到用户重新选一次。
        if let Some(n) = fixed {
            if h.ms.get(n) != Some(&None) {
                return Some(n.clone());
            }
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
            let score = |n: &&String| {
                let scale = self
                    .priority
                    .iter()
                    .find(|(r, _)| r.is_match(n))
                    .map_or(1.0, |(_, f)| *f);
                let site_penalty=key.as_ref().is_some_and(|s|h.evidence.avoids(n,s));
                (site_penalty, ((h.ms.get(*n).copied().flatten().unwrap_or(1000) as f64 / scale) as u64).saturating_add((failures(n) as u64).saturating_mul(1000)))
            };
            // 全员都被判不可用时仍按同一评分选一个放行（失败最少的优先），不整组拒绝：
            // 多半是本机断过网，真都挂了也不比拒绝更差
            let selected = self
                .members
                .iter()
                .filter(|n| healthy(n))
                .min_by_key(score)
                .or_else(|| self.members.iter().min_by_key(score))?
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
            let index = match self.strategy.as_str() {
                "round-robin" => {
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
                    // 没有可用成员时照轮转顺序放行，不整组拒绝
                    let i = (0..self.members.len())
                        .map(|n| (h.cursor + n) % self.members.len())
                        .find(|&i| h.ms.get(&self.members[i]) != Some(&None))
                        .unwrap_or(h.cursor % self.members.len());
                    if mark {
                        h.cursor = (i + 1) % self.members.len();
                        if let Some(key) = assoc {
                            h.datagrams.insert(key, (i, now));
                        }
                    }
                    i
                }
                _ => {
                    // Rendezvous hashing preserves other members' assignments when a member goes away.
                    let Some(mut key) = self.balance_key(flow) else {
                        return Some(if h.picked.is_empty() {
                            first.clone()
                        } else {
                            h.picked.clone()
                        });
                    };
                    key.update(&[0]);
                    let rank = |(_, n): &(usize, &String)| *key.clone().update(n.as_bytes()).finalize().as_bytes();
                    self.members
                        .iter()
                        .enumerate()
                        .filter(|(_, n)| h.ms.get(*n) != Some(&None))
                        .max_by_key(rank)
                        .or_else(|| self.members.iter().enumerate().max_by_key(rank))
                        .map(|(i, _)| i)?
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
    /// 订阅更新后新增的节点排在组首：同名成员沿用原来的延迟，自动组不落到新节点上
    #[test]
    fn reloaded_groups_inherit_latency_so_idle_auto_groups_do_not_jump_to_a_new_first_member() {
        let profile = |members: &[&str]| serde_json::json!({
            "proxies": members.iter().map(|n| serde_json::json!({"name":n})).collect::<Vec<_>>(),
            "proxy-groups":[
                {"name":"AUTO","type":"url-test","proxies":members,"tolerance":50},
                {"name":"SMART","type":"smart","proxies":members},
                {"name":"PICK","type":"select","proxies":members}]});
        let old = Groups::new(&profile(&["A", "B"])).unwrap();
        for name in ["AUTO", "SMART"] {
            let mut h = old.groups[name].health.lock().unwrap();
            h.ms.extend([("A".into(), Some(120)), ("B".into(), Some(40))]);
            h.picked = "B".into();
        }
        // 新订阅在最前面加了一个节点 N
        let new = Groups::new(&profile(&["N", "A", "B"])).unwrap();
        assert!(!Arc::ptr_eq(&new.groups["AUTO"].health, &old.groups["AUTO"].health));
        // 不沿用的话：没有任何记录，url-test 落在第一个成员上
        assert_eq!(new.groups["AUTO"].pick(false, None).unwrap(), "N");
        new.inherit(&old, &HashMap::new());
        for name in ["AUTO", "SMART"] {
            assert_eq!(new.groups[name].pick(false, None).unwrap(), "B", "{name}");
            let h = new.groups[name].health.lock().unwrap();
            assert_eq!((h.ms.get("A"), h.ms.get("B"), h.ms.get("N")), (Some(&Some(120)), Some(&Some(40)), None));
        }
        // 节点只是改了名（名字里带的剩余流量变了）：按旧名取记录，仍然选它
        let renamed = Groups::new(&profile(&["N", "A", "B 79G"])).unwrap();
        renamed.inherit(&old, &HashMap::from([("B 79G".to_owned(), "B".to_owned())]));
        for name in ["AUTO", "SMART"] {
            assert_eq!(renamed.groups[name].pick(false, None).unwrap(), "B 79G", "{name}");
            assert_eq!(renamed.groups[name].health.lock().unwrap().picked, "B 79G");
        }
        // 已有的记录不被旧值覆盖；手选组不受影响（没选过就是第一个成员，这是 select 的本意）
        new.groups["AUTO"].health.lock().unwrap().ms.insert("A".into(), Some(10));
        new.inherit(&old, &HashMap::new());
        assert_eq!(new.groups["AUTO"].health.lock().unwrap().ms["A"], Some(10));
        assert_eq!(new.groups["PICK"].pick(false, None).unwrap(), "N");
    }

    /// 保存的选择不是组里的成员（订阅更新后节点改了名）：按没手选算，组照常参与链路探测；是成员的仍算手选
    #[test]
    fn a_saved_pick_that_is_not_a_member_does_not_pin_the_group() {
        let groups = |pick: &str| {
            Groups::new(&serde_json::json!({
                "proxy-groups":[{"name":"G","type":"url-test","proxies":["A 79G","B"],"lazy":false}],
                "selected-map":{"G":pick}})).unwrap()
        };
        let stale = groups("A 80G");
        assert!(stale.groups["G"].fixed.is_none());
        assert!(stale.probe_spec("G").is_some());
        let pinned = groups("B");
        assert_eq!(pinned.groups["G"].fixed.as_deref(), Some("B"));
        assert!(pinned.probe_spec("G").is_none());
        assert_eq!(pinned.groups["G"].pick(false, None).unwrap(), "B");
    }

    /// 自动组里用户手选的成员：不可用时临时跳过，恢复后自动选回；失效期间按退避提前复测它
    #[test]
    fn pinned_member_is_skipped_while_dead_and_comes_back_when_alive() {
        for kind in ["url-test", "fallback"] {
            let groups = Groups::new(&serde_json::json!({
                "proxy-groups":[{"name":"G","type":kind,"proxies":["A","B","C"],"lazy":false}],
                "selected-map":{"G":"C"}})).unwrap();
            let g = &groups.groups["G"];
            let now = Instant::now();
            {
                let mut h = g.health.lock().unwrap();
                h.ms.extend([("A".into(), Some(50)), ("B".into(), Some(80)), ("C".into(), Some(200))]);
                h.checked = Some(now);
            }
            let pick = || g.pick(true, None).unwrap();
            // 手选的 C 可用：哪怕它最慢、排最后，也用它
            assert_eq!(pick(), "C", "{kind}");
            // C 不可用：这会儿按自动的办法选
            g.health.lock().unwrap().ms.insert("C".into(), None);
            assert_eq!(pick(), "A", "{kind}");
            // 失效期间不等下一轮定时检查，按退避提前复测 C（fallback 另含排在前面的不可用成员，这里没有）
            assert!(g.due_probes(now + Duration::from_secs(1)).is_empty(), "{kind}");
            assert_eq!(g.due_probes(now + Duration::from_secs(4)), vec!["C"], "{kind}");
            // C 恢复：自动选回手选，不需要用户再点一次
            g.health.lock().unwrap().ms.insert("C".into(), Some(200));
            assert_eq!(pick(), "C", "{kind}");
            assert!(g.due_probes(now + Duration::from_secs(30)).is_empty(), "{kind}");
        }
    }

    /// url-test / fallback 按真实连接的连续失败摘除成员并提前复测；中间有一次成功就清零
    #[test]
    fn auto_groups_evict_a_member_after_consecutive_real_failures() {
        let groups = Groups::new(&serde_json::json!({"proxy-groups":[
            {"name":"AUTO","type":"url-test","proxies":["A","B"],"max-failed-times":3},
            {"name":"FB","type":"fallback","proxies":["A","B"]},
            {"name":"PICK","type":"select","proxies":["A","B"]}]})).unwrap();
        let g = &groups.groups["AUTO"];
        {
            let mut h = g.health.lock().unwrap();
            h.ms.extend([("A".into(), Some(50)), ("B".into(), Some(90))]);
            h.checked = Some(Instant::now() - Duration::from_secs(120));
        }
        let pick = || g.pick(true, None).unwrap();
        assert_eq!(pick(), "A");
        let fail = |n| (0..n).for_each(|_| groups.feedback(&["AUTO".into()], "A", false));
        // 两次失败后来了一次成功：清零，不摘
        fail(2);
        groups.feedback(&["AUTO".into()], "A", true);
        fail(2);
        assert_eq!(pick(), "A");
        // 第三次连续失败：按测速失败处理，换到 B，并让下一轮健康检查立刻重测全组
        fail(1);
        assert_eq!(pick(), "B");
        assert_eq!(g.health.lock().unwrap().ms.get("A"), Some(&None));
        assert!(g.health.lock().unwrap().checked.is_none());
        assert_eq!(g.due_probes(Instant::now()).len(), 2);
        // 手选组不受影响；别的自动组各记各的
        groups.feedback(&["PICK".into()], "A", false);
        assert!(groups.groups["FB"].health.lock().unwrap().ms.is_empty());
    }

    /// 全员都被判不可用时仍放行一个；一轮测速全失败视为本机断网，整轮作废
    #[test]
    fn dead_groups_still_pass_and_an_all_failed_round_is_discarded() {
        // 下面要读内核事件队列，和别的读它的测试串行
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        crate::observe::events();
        let groups = Groups::new(&serde_json::json!({"proxy-groups":[
            {"name":"SMART","type":"smart","proxies":["A","B"]},
            {"name":"RR","type":"load-balance","strategy":"round-robin","proxies":["A","B"]},
            {"name":"HASH","type":"load-balance","strategy":"consistent-hashing","proxies":["A","B"]}]})).unwrap();
        for name in ["SMART", "RR", "HASH"] {
            let g = &groups.groups[name];
            g.health.lock().unwrap().ms.extend([("A".into(), None), ("B".into(), None)]);
            assert!(g.pick(true, Some(&flow("site.test", false))).is_some(), "{name}");
        }
        let url = "https://www.gstatic.com/generate_204".to_owned();
        let probed = |a: Option<u64>, b: Option<u64>| vec![("A".to_owned(), url.clone(), vec![], a), ("B".to_owned(), url.clone(), vec![], b)];
        let ms = |name: &str| groups.groups[name].health.lock().unwrap().ms.clone();
        // 一轮里只要有一个通，结果照常写入，并且写给所有含这些节点、测试地址相同的组（只测一次）
        groups.record_round(probed(Some(40), None));
        for name in ["SMART", "RR", "HASH"] {
            assert_eq!((ms(name)["A"], ms(name)["B"]), (Some(40), None), "{name}");
        }
        // 全失败：保留上一轮的结果
        groups.record_round(probed(None, None));
        assert_eq!(ms("SMART")["A"], Some(40));
        // 写入的那一轮也推给了界面（作废的那一轮不推）
        let delays: Vec<_> = crate::observe::events().as_array().unwrap().iter()
            .filter(|e| e["data"]["type"] == "delay" && e["data"]["data"]["url"] == url.as_str())
            .map(|e| (e["data"]["data"]["name"].as_str().unwrap().to_owned(), e["data"]["data"]["value"].as_i64().unwrap()))
            .collect();
        assert_eq!(delays, vec![("A".to_owned(), 40), ("B".to_owned(), -1)]);
        // 只测了一个且失败：照常写入（不是「全网不通」的证据不足，但单个结果就是它自己的）
        groups.record_round(vec![("A".to_owned(), url.clone(), vec![], None)]);
        assert_eq!(ms("RR")["A"], None);
        // 测试地址或期望状态码不同的组不共用结果
        groups.record_delay("A", "https://other.test/", &[], Some(1));
        groups.record_delay("A", &url, &[(204, 204)], Some(2));
        assert_eq!(ms("RR")["A"], None);
    }

    #[test]
    fn hash_key_in_user_pins_authenticated_routes_and_preserves_anonymous_keys() {
        use crate::flow_context::{Facts, INBOUND};
        let groups = |strategy: &str, key: &str| {
            Groups::new(&serde_json::json!({"proxy-groups":[{
                "name":"LB", "type":"load-balance", "strategy":strategy,
                "hash-key":key, "proxies":["A","B","C"]
            }]}))
        };
        assert!(groups("round-robin", "in-user").is_err());
        assert!(groups("consistent-hashing", "other").is_err());
        for strategy in ["consistent-hashing", "sticky-sessions"] {
            let with_key = groups(strategy, "in-user").unwrap();
            let normal = group(strategy);
            let g = &with_key.groups["LB"];
            let a = flow("one.example", false);
            let mut b = flow("two.test", false);
            b.src = "192.0.2.3:8765".parse().unwrap();
            let mut facts = Facts::new(a.src, a.dst, false, "HTTP");
            let key = |group: &Group, f| group.balance_key(f).unwrap().finalize();
            assert!(g.balance_key(None).is_none());
            INBOUND.sync_scope(Facts::new(a.src, a.dst, false, "Tun"), || {
                for f in [&a, &b] {
                    assert_eq!(key(g, Some(f)), key(&normal.groups["LB"], Some(f)));
                }
            });
            facts.user = "test-a".into();
            let first = INBOUND.sync_scope(facts, || {
                assert_eq!(g.pick(true, Some(&a)), g.pick(true, Some(&b)));
                assert_eq!(key(g, Some(&a)), key(g, None));
                key(g, Some(&a))
            });
            let mut other = Facts::new(a.src, a.dst, false, "HTTP");
            other.user = "test-b".into();
            INBOUND.sync_scope(other, || assert_ne!(first, key(g, Some(&a))));
        }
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
