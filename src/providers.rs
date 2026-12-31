use crate::{
    config::{invalid, Config, Proxy},
    ruleset::{self, Set},
};
use serde_json::{json, Value as V};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, RwLock, Weak},
    time::{Duration, SystemTime},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Rule,
    Proxy,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Load {
    Cached,
    Missing,
    Due,
    Force,
}
enum Contents {
    Rule(Set),
    Proxy(crate::provider_nodes::Nodes),
}
struct Loaded {
    data: Contents,
    count: usize,
    digest: Option<blake3::Hash>,
    updated: SystemTime,
    size: u64,
}
pub struct Provider {
    pub name: String,
    pub kind: Kind,
    default_ua: String,
    pub(crate) cfg: V,
    pub(crate) activity: Arc<crate::providers_health::Activity>,
    pub(crate) health: RwLock<BTreeMap<String,Option<u64>>>,
    path: Option<PathBuf>,
    /// 以前版本的缓存文件（文件名是整份定义的哈希）：新位置还没有文件时挪过来用，升级后不用重新下载
    legacy: Option<PathBuf>,
    root: PathBuf,
    loaded: RwLock<Option<Loaded>>,
    update: Mutex<Option<SystemTime>>,
    /// 连续下载失败的次数（成功清零），决定下次重试前等多久
    failures: std::sync::atomic::AtomicU32,
}
/// 两次下载尝试之间至少隔多久（同 mihomo 的退避）：没失败过 10 秒（只防同一时刻重复拉），连续失败 n 次后
/// 10 秒 × 2^(n-1)，最长到更新间隔（没有间隔的节点集最长 1 小时；mihomo 那种不会再自动重试）。以前失败了也每 10 秒重试一次，
/// 下不下来的网络里一直在拉
fn retry_wait(failures: u32, interval: Duration) -> Duration {
    let min = Duration::from_secs(10);
    let max = if interval.is_zero() {
        Duration::from_secs(3600)
    } else {
        interval.max(min)
    };
    if failures == 0 {
        return min;
    }
    min.checked_mul(1u32 << (failures - 1).min(20)).unwrap_or(max).min(max)
}
pub type List = BTreeMap<String, Arc<Provider>>;
static OBJECTS: LazyLock<Mutex<HashMap<String, Weak<Provider>>>> = LazyLock::new(Default::default);
pub fn definitions(raw: &V, home: &Path, kind: Kind) -> io::Result<List> {
    let field = if kind == Kind::Rule {
        "rule-providers"
    } else {
        "proxy-providers"
    };
    let mut list = List::new();
    let Some(value) = raw.get(field).filter(|v| !v.is_null()) else {
        return Ok(list);
    };
    let dict = value
        .as_object()
        .ok_or(invalid("provider declarations must be a map"))?;
    let mut pool = OBJECTS.lock().unwrap();
    pool.retain(|_, v| v.strong_count() > 0);
    let default_ua = raw["global-ua"].as_str().filter(|v| !v.trim().is_empty()).map(str::to_owned).unwrap_or_else(crate::provider_http::user_agent);
    for (name, cfg) in dict {
        // The control profile and Flutter's TUN export can order YAML keys differently.
        let mut canonical = cfg.clone();
        canonical.sort_all_objects();
        let pool_key =
            serde_json::to_string(&(field, name, &canonical, home, &default_ua)).map_err(io::Error::other)?;
        let key = blake3::hash(
            serde_json::to_string(&(field, name, cfg, home))
                .map_err(io::Error::other)?
                .as_bytes(),
        )
        .to_hex()
        .to_string();
        if let Some(p) = pool.get(&pool_key).and_then(Weak::upgrade) {
            list.insert(name.clone(), p);
            continue;
        }
        let vehicle = cfg["type"].as_str().unwrap_or("");
        let remote = vehicle == "http" && !home.as_os_str().is_empty();
        let path = match vehicle {
            "inline" => None,
            "http" if remote => Some(remote_cache(home, field, cfg)),
            "file" => cfg["path"].as_str().map(|s| home.join(s)),
            _ => None,
        };
        let legacy = remote
            .then(|| home.join("provider-cache").join(format!("{key}.dat")))
            .filter(|old| Some(old) != path.as_ref());
        let p = Arc::new(Provider {
            name: name.clone(),
            kind,
            default_ua: default_ua.clone(),
            cfg: cfg.clone(),
            activity: Default::default(),
            health: Default::default(),
            root: home.to_owned(),
            path,
            legacy,
            loaded: Default::default(),
            update: Default::default(),
            failures: Default::default(),
        });
        list.insert(name.clone(), p.clone());
        pool.insert(pool_key, Arc::downgrade(&p));
    }
    Ok(list)
}
/// 远程提供者的缓存文件。配置里写了 `path`（App 按订阅与网址给的固定路径，同 mihomo）且在数据目录里就用它；
/// 没写的按「字段 + 网址」放进 provider-cache。以前文件名是整份定义（连同键的顺序）的哈希：订阅更新、覆写脚本、
/// 节点过滤补的 exclude-filter 改了定义里任何一项，上次下载的缓存就认不出来、要重新下载，下不来时规则集一直是空的
fn remote_cache(home: &Path, field: &str, cfg: &V) -> PathBuf {
    let given = cfg["path"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| home.join(s))
        .filter(|p| {
            p.starts_with(home)
                && !p.components().any(|c| c == std::path::Component::ParentDir)
        });
    given.unwrap_or_else(|| {
        let url = cfg["url"].as_str().unwrap_or("");
        let key = blake3::hash(format!("{field}\n{url}").as_bytes()).to_hex();
        home.join("provider-cache").join(format!("{key}.dat"))
    })
}
impl Provider {
    fn decode(&self, data: Option<&[u8]>) -> io::Result<(Contents, usize)> {
        match self.kind {
            Kind::Rule => {
                let (set, count) = Set::decode(&self.name, &self.cfg, data)?;
                Ok((Contents::Rule(set), count))
            }
            Kind::Proxy => {
                let nodes = crate::provider_nodes::decode(&self.cfg, data)?;
                let n = nodes.usable.len();
                Ok((Contents::Proxy(nodes), n))
            }
        }
    }
    fn file(&self) -> io::Result<&Path> {
        self.path
            .as_deref()
            .ok_or(invalid("provider file unavailable"))
    }
    fn read_disk(&self) -> io::Result<bool> {
        let file = self.file()?;
        if let Some(old) = self.legacy.as_deref().filter(|old| !file.exists() && old.is_file()) {
            if let Some(dir) = file.parent() {
                let _ = fs::create_dir_all(dir).and_then(|_| fs::rename(old, file));
            }
        }
        let path = file.canonicalize()?;
        if self.root.as_os_str().is_empty() || !path.starts_with(self.root.canonicalize()?) {
            return Err(invalid("provider file outside application directory"));
        }
        let file = fs::File::open(path)?;
        let meta = file.metadata()?;
        let modified = meta.modified()?;
        if self
            .loaded
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|x| x.updated == modified && x.size == meta.len())
        {
            return Ok(false);
        }
        let bytes = ruleset::bounded(file)?;
        let (data, count) = self.decode(Some(&bytes))?;
        *self.loaded.write().unwrap() = Some(Loaded {
            data,
            count,
            digest: Some(blake3::hash(&bytes)),
            updated: modified,
            size: meta.len(),
        });
        Ok(true)
    }
    fn install(&self, bytes: &[u8]) -> io::Result<bool> {
        if bytes.is_empty() {
            return Err(invalid("empty provider response"));
        }
        let digest = blake3::hash(bytes);
        let path = self.file()?;
        let dir = path.parent().ok_or(invalid("missing cache directory"))?;
        fs::create_dir_all(dir)?;
        if self.root.as_os_str().is_empty()
            || !dir.canonicalize()?.starts_with(self.root.canonicalize()?)
        {
            return Err(invalid("provider cache outside application directory"));
        }
        {
            let mut loaded = self.loaded.write().unwrap();
            if let Some(old) = loaded.as_mut().filter(|v| v.digest == Some(digest)) {
                if let Ok(meta) = fs::symlink_metadata(path) {
                    if meta.is_file() && meta.len() == old.size && meta.modified()? == old.updated {
                        let file = fs::OpenOptions::new().write(true).open(path)?;
                        file.set_modified(SystemTime::now())?;
                        old.updated = file.metadata()?.modified()?;
                        return Ok(false);
                    }
                }
            }
        }
        let (data, count) = self.decode(Some(bytes))?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(bytes)?;
        tmp.as_file().sync_all()?;
        let f = tmp.persist(path).map_err(|e| e.error)?;
        let updated = f.metadata()?.modified()?;
        *self.loaded.write().unwrap() = Some(Loaded {
            data,
            count,
            updated,
            size: bytes.len() as u64,
            digest: Some(digest),
        });
        Ok(true)
    }
    pub fn sideload(&self, bytes: &[u8]) -> io::Result<bool> {
        if self.cfg["type"] != "http" {
            return Err(invalid("sideload requires a cached remote provider"));
        }
        if bytes.len() > ruleset::LIMIT {
            return Err(invalid("provider exceeds size limit"));
        }
        let _update = self.update.lock().unwrap();
        self.install(bytes)
    }
    pub fn uses_outbound(&self) -> bool {
        self.cfg["type"] == "http" && self.outbound().is_some()
    }
    fn outbound(&self) -> Option<&str> {
        self.cfg["proxy"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DIRECT"))
    }
    pub fn load(&self, mode: Load) -> io::Result<bool> {
        self.load_with(mode, None)
    }
    pub fn load_with(&self, mode: Load, route: Option<&Arc<Config>>) -> io::Result<bool> {
        let mut last = if mode == Load::Cached {
            match self.update.try_lock() {
                Ok(l) => l,
                Err(_) => return Ok(false),
            }
        } else {
            self.update.lock().unwrap()
        };
        if self.cfg["type"] == "inline" {
            if self.loaded.read().unwrap().is_none() {
                let (data, count) = self.decode(None)?;
                *self.loaded.write().unwrap() = Some(Loaded {
                    data,
                    count,
                    digest: None,
                    updated: SystemTime::UNIX_EPOCH,
                    size: 0,
                })
            }
            return Ok(false);
        }
        let disk = self.read_disk();
        if self.cfg["type"] == "file" {
            return disk;
        }
        if self.cfg["type"] != "http" {
            return Err(invalid("unknown provider vehicle"));
        }
        if mode == Load::Cached {
            return disk;
        }
        if mode != Load::Force {
            let interval = if self.kind == Kind::Rule {
                self.cfg["interval"].as_u64().unwrap_or(86400).max(60)
            } else {
                self.cfg["interval"].as_u64().unwrap_or(0)
            };
            if let Some(old) = self.loaded.read().unwrap().as_ref() {
                if mode == Load::Missing
                    || interval == 0
                    || old.updated.elapsed().unwrap_or_default().as_secs() < interval
                {
                    return Ok(false);
                }
            }
            let wait = retry_wait(
                self.failures.load(std::sync::atomic::Ordering::Relaxed),
                Duration::from_secs(interval),
            );
            if last
                .as_ref()
                .is_some_and(|time| time.elapsed().unwrap_or_default() < wait)
            {
                return Ok(false);
            }
        }
        *last = Some(SystemTime::now());
        let result = self.download(route);
        if result.is_ok() {
            if self.failures.swap(0, std::sync::atomic::Ordering::Relaxed)>0 {crate::event_log::record("提供器更新已恢复", &self.name);}
        } else {
            crate::failure_log::note(match self.kind {Kind::Proxy=>"节点提供器更新失败",Kind::Rule=>"规则提供器更新失败"});
            if self.failures.fetch_add(1, std::sync::atomic::Ordering::Relaxed)==0 {crate::event_log::record("提供器更新失败", &self.name);}
        }
        result
    }
    fn download(&self, route: Option<&Arc<Config>>) -> io::Result<bool> {
        let url = self.cfg["url"]
            .as_str()
            .ok_or(invalid("provider URL missing"))?;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(invalid("invalid provider URL scheme"));
        }
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::USER_AGENT,
            http::HeaderValue::from_str(&self.default_ua)
                .map_err(io::Error::other)?,
        );
        if let Some(custom) = self.cfg["header"].as_object() {
            for (k, v) in custom {
                let value = match v {
                    V::String(s) => s.clone(),
                    V::Array(v) => v
                        .iter()
                        .filter_map(V::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
                    _ => continue,
                };
                headers.insert(
                    http::HeaderName::from_bytes(k.as_bytes())
                        .map_err(|_| invalid("invalid provider HTTP header"))?,
                    http::HeaderValue::from_str(&value)
                        .map_err(|_| invalid("invalid provider HTTP header"))?,
                );
            }
        }
        let limit = self.cfg["size-limit"]
            .as_u64()
            .filter(|&n| n > 0)
            .unwrap_or(ruleset::LIMIT as u64)
            .min(ruleset::LIMIT as u64);
        let outbound = self.outbound();
        // Gateway downloads also have to pass through the marked socket factory.
        #[cfg(all(target_os = "linux", feature = "gateway"))]
        let outbound = outbound.or_else(|| crate::gateway::active().then_some("DIRECT"));
        #[cfg(all(target_os = "linux", feature = "gateway"))]
        let bootstrap;
        #[cfg(all(target_os = "linux", feature = "gateway"))]
        let route = if crate::gateway::active() && route.is_none() && outbound == Some("DIRECT") {
            bootstrap = Arc::new(crate::control::compile(&serde_json::json!({}), &V::Null)?);
            Some(&bootstrap)
        } else { route };
        if let Some(outbound) = outbound {
            let config = route.ok_or(invalid("provider routing configuration unavailable"))?;
            let target = config
                .target(outbound)
                .ok_or(invalid("unknown provider outbound"))?;
            if target.rejects() {
                return Err(invalid("provider outbound rejected"));
            }
            let bytes = crate::control::RT.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(20),
                    crate::provider_http::download(
                        config.clone(),
                        target,
                        url,
                        headers,
                        limit as usize,
                    ),
                )
                .await?
            })?;
            return self.install(&bytes);
        }
        let agent = ureq::AgentBuilder::new()
            .tls_config(crate::transport::Tls::plain())
            .timeout(Duration::from_secs(20))
            .build();
        let mut request = agent.get(url);
        for (key, value) in &headers {
            request = request.set(
                key.as_str(),
                value
                    .to_str()
                    .map_err(|_| invalid("invalid provider HTTP header"))?,
            );
        }
        let response = request.call().map_err(|e| match e {
            ureq::Error::Status(code, _) => io::Error::other(format!("provider HTTP {code}")),
            _ => io::Error::other("provider network or TLS error"),
        })?;
        let mut bytes = Vec::new();
        response
            .into_reader()
            .take(limit + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(invalid("provider exceeds size limit"));
        }
        self.install(&bytes)
    }
    pub fn needs_ip(&self) -> bool {
        self.loaded
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|v| matches!(&v.data, Contents::Rule(s) if s.needs_ip()))
    }
    pub fn domain_matches(&self, host: &str) -> bool {
        if self.cfg["behavior"].as_str() == Some("ipcidr") {
            return false;
        }
        let zero = std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0);
        self.matches(&ruleset::Flow {
            host,
            original_ip: false,
            src: zero.into(),
            dst: zero.into(),
            udp: true,
            http: None,
        })
    }
    pub fn matches(&self, f: &ruleset::Flow) -> bool {
        self.loaded
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|v| matches!(&v.data,Contents::Rule(s) if s.matches(f)))
    }
    fn nodes(&self) -> Vec<V> {
        match self.loaded.read().unwrap().as_ref().map(|l| &l.data) {
            Some(Contents::Proxy(nodes)) => nodes.declared.clone(),
            _ => Vec::new(),
        }
    }
    pub fn content(&self) -> io::Result<String> {
        if self.cfg["type"] == "inline" {
            return serde_yaml_ng::to_string(&json!({"payload":self.cfg["payload"]}))
                .map_err(io::Error::other);
        }
        let p = self.file()?.canonicalize()?;
        if !p.starts_with(self.root.canonicalize()?) {
            return Err(invalid("provider file outside application directory"));
        }
        String::from_utf8(ruleset::bounded(fs::File::open(p)?)?)
            .map_err(|_| invalid("binary provider content"))
    }
    pub(crate) fn revision(&self)->String {self.loaded.read().unwrap().as_ref().map(|v|format!("{:?}-{:?}",v.digest,v.updated)).unwrap_or_default()}
    pub fn status(&self) -> V {
        let lock = self.loaded.read().unwrap();
        let v = lock.as_ref();
        let updated = time::OffsetDateTime::from(v.map_or(SystemTime::UNIX_EPOCH, |v| v.updated));
        json!({"name":self.name,"type":if self.kind==Kind::Rule{"Rule"}else{"Proxy"},"count":v.map_or(0,|v|v.count),"health":*self.health.read().unwrap(),"vehicle-type":self.cfg["type"].as_str().unwrap_or("").to_uppercase(),"update-at":updated.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),"path":self.path,"proxies":v.and_then(|v|if let Contents::Proxy(n)=&v.data{Some(&n.usable)}else{None})})
    }
}

#[derive(Default, Clone)]
pub struct Catalog {
    pub rules: List,
    pub proxies: List,
}
impl Catalog {
    pub fn new(raw: &V, home: &Path) -> io::Result<Self> {
        Ok(Self {
            rules: definitions(raw, home, Kind::Rule)?,
            proxies: definitions(raw, home, Kind::Proxy)?,
        })
    }
    pub fn lookup(&self, args: &V, name: &str) -> Option<&Arc<Provider>> {
        match (args["type"].as_str(), args["name"].as_str()) {
            (Some("Rule"), Some(key)) => self.rules.get(key),
            (Some("Proxy"), Some(key)) => self.proxies.get(key),
            _ => self.get(name),
        }
    }
    pub fn get(&self, name: &str) -> Option<&Arc<Provider>> {
        self.proxies.get(name).or_else(|| self.rules.get(name))
    }
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Provider>> {
        self.rules.values().chain(self.proxies.values())
    }
    pub fn load(&self, mode: Load) -> bool {
        self.load_with(mode, None)
    }
    pub fn load_with(&self, mode: Load, route: Option<&Arc<Config>>) -> bool {
        self.load_kind(mode, route, None)
    }
    /// 同 [`load_with`]，`kind` 给定时只加载这一类（规则集 / 节点提供者）
    pub fn load_kind(&self, mode: Load, route: Option<&Arc<Config>>, kind: Option<Kind>) -> bool {
        let entries: Vec<_> = self
            .iter()
            .filter(|p| kind.is_none_or(|k| p.kind == k))
            .filter(|p| mode != Load::Missing || route.is_some() || p.outbound().is_none())
            .collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let changed = std::sync::atomic::AtomicBool::new(false);
        let run = || loop {
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(p) = entries.get(i) else { break };
            match p.load_with(mode, route) {
                Ok(true) if p.kind == Kind::Proxy => {
                    changed.store(true, std::sync::atomic::Ordering::Relaxed)
                }
                Err(e) if mode != Load::Cached => {
                    crate::observe::log("warning", &format!("Provider {} 加载失败：{e}", p.name))
                }
                _ => {}
            }
        };
        if entries.len() < 2 || mode == Load::Cached {
            run()
        } else {
            std::thread::scope(|s| {
                for _ in 0..entries.len().min(4) {
                    s.spawn(run);
                }
            })
        }
        changed.into_inner()
    }
    pub fn expand(&self, raw: &V) -> io::Result<(V, Vec<Proxy>)> {
        self.expand_selected(raw, &raw["selected-map"])
    }
    pub fn expand_selected(&self, raw: &V, selected: &V) -> io::Result<(V, Vec<Proxy>)> {
        if !raw.is_object() {
            return Err(invalid("expected profile mapping"));
        }
        let mut doc = raw.clone();
        let list = |key: &str| -> io::Result<Vec<V>> {
            match doc.get(key) {
                None | Some(V::Null) => Ok(Vec::new()),
                Some(V::Array(list)) => Ok(list.clone()),
                _ => Err(invalid("expected proxies and proxy-groups to be lists")),
            }
        };
        let top = list("proxies")?;
        let names = |v: &[V]| {
            v.iter()
                .filter_map(|n| n["name"].as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        };
        let top_names = names(&top);
        let mut used: HashSet<String> = top_names
            .iter()
            .cloned()
            .chain(["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"].map(String::from))
            .collect();
        let groups = list("proxy-groups")?;
        used.extend(names(&groups));
        let mut all = top;
        let mut by_provider = BTreeMap::new();
        let mut activity = HashMap::new();
        for (pname, p) in &self.proxies {
            let mut members = vec![];
            let mut seen = HashSet::new();
            let filter = crate::provider_nodes::Filter::new(&p.cfg)?;
            for mut node in p.nodes() {
                let original = node["name"].as_str().unwrap_or("").to_owned();
                if original.is_empty()
                    || !seen.insert(original.clone())
                    || !filter.accepts(&original, &node["type"])
                {
                    continue;
                }
                crate::provider_nodes::apply_override(&mut node, &p.cfg["override"])?;
                // Local bindings use the provider's original name, before rename/deduplication.
                // Apply them on every expansion, including a background provider refresh.
                if let Some(via) = p.cfg["x-meowx-dialers"].get(&original).and_then(V::as_str) {
                    if via.is_empty() {
                        node.as_object_mut().unwrap().remove("dialer-proxy");
                    } else {
                        node["dialer-proxy"] = json!(via);
                    }
                }
                let name = node["name"].as_str().unwrap_or("").to_owned();
                let mut unique = name.clone();
                let mut seq = 1;
                while !used.insert(unique.clone()) {
                    unique = if seq == 1 {
                        format!("{name} ({pname})")
                    } else {
                        format!("{name} ({pname}) {seq}")
                    };
                    seq += 1
                }
                node["name"] = json!(unique);
                if p.cfg["health-check"]["enable"] == true && p.cfg["health-check"]["lazy"] != false {
                    activity.insert(unique.clone(), p.activity.clone());
                }
                members.push(unique);
                all.push(node)
            }
            by_provider.insert(pname, members);
        }
        let roots = crate::config::outbound_roots(&doc)?;
        let mut registered: HashSet<String> = names(&groups)
            .into_iter()
            .chain(["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"].map(String::from))
            .collect();
        let mut disabled = std::collections::BTreeSet::new();
        let mut parsed = Vec::new();
        let mut usable = Vec::new();
        let mut direct = Vec::new();
        let mut warnings = crate::profile_fields::inspect(raw);
        let mut first_error = None;
        let types_by_name: HashMap<_, _> = all
            .iter()
            .filter_map(|n| Some((n["name"].as_str()?.to_owned(), n["type"].clone())))
            .collect();
        for mut node in all {
            let name = node["name"].as_str().unwrap_or("").to_owned();
            if !name.is_empty() && !registered.insert(name.clone()) {
                return Err(invalid("reserved or duplicate proxy name"));
            }
            if node.get("client-fingerprint").is_none() {
                if let Some(profile)=doc["global-client-fingerprint"].as_str(){node["client-fingerprint"]=V::String(profile.into());}
            }
            Proxy::normalize(&mut node);
            // mihomo 的 type: direct 节点：一个具名的直连出口，不走协议解析
            if node["type"] == "direct" && !name.is_empty() {
                direct.push(name.clone());
                usable.push(json!({"name":name,"type":"direct"}));
                continue;
            }
            match Proxy::decode_lenient(&node, &roots) {
                Ok((mut p, ignored)) => {
                    if !ignored.is_empty() && warnings.len() < 128 {
                        warnings.push(json!({"code":"ignored-key","node":name,
                            "message":format!("当前内核未实现 {}，已忽略，不影响节点使用", ignored.join("、"))}));
                    }
                    p.provider_activity = activity.remove(&name);
                    parsed.push(p);
                    usable.push(node);
                }
                Err(err) => {
                    if !name.is_empty() {
                        disabled.insert(name.clone());
                    }
                    if warnings.len() < 128 {
                        // Decoder failures can include user-supplied data. Only expose static reasons.
                        let message = err.get_ref().and_then(|e|e.downcast_ref::<crate::config::Diagnostic>())
                            .map(ToString::to_string).unwrap_or_else(||"节点字段、类型或参数不受支持".to_owned());
                        warnings.push(json!({"code":"node-disabled","node":name,"message":message}));
                    }
                    first_error.get_or_insert_with(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "unusable proxy {:?}: {err}",
                                name.chars().take(96).collect::<String>()
                            ),
                        )
                    });
                }
            }
        }
        let mut keeps_disabled_pick = selected["GLOBAL"]
            .as_str()
            .is_some_and(|name| disabled.contains(name));
        let mut expanded = Vec::new();
        for mut group in groups {
            let g = group
                .as_object_mut()
                .ok_or(invalid("invalid proxy group"))?;
            let all = g.remove("include-all") == Some(V::Bool(true));
            let top = all | (g.remove("include-all-proxies") == Some(V::Bool(true)));
            let all_providers = all | (g.remove("include-all-providers") == Some(V::Bool(true)));
            let uses = g.remove("use").unwrap_or(V::Null);
            if top || all_providers || uses.is_array() {
                let filter = crate::provider_nodes::Filter::new(&V::Object(g.clone()))?;
                let mut extra = if top { top_names.clone() } else { vec![] };
                if all_providers {
                    for names in by_provider.values() {
                        extra.extend_from_slice(names)
                    }
                } else if let Some(names) = uses.as_array() {
                    for n in names {
                        if let Some(m) = n.as_str().and_then(|s| by_provider.get(&s.to_owned())) {
                            extra.extend_from_slice(m)
                        }
                    }
                }
                let m = g
                    .entry("proxies")
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .ok_or(invalid("invalid group members"))?;
                let mut seen: HashSet<_> = m
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect();
                for n in extra {
                    if filter.accepts(&n, types_by_name.get(&n).unwrap_or(&V::Null))
                        && seen.insert(n.clone())
                    {
                        m.push(json!(n))
                    }
                }
                if m.is_empty() {
                    m.push(json!("REJECT"))
                }
            }
            let relay = g.get("type").and_then(V::as_str) == Some("relay");
            // Only an explicitly pinned selector keeps a quarantined member. It
            // already maps to REJECT and can recover when its provider refreshes.
            let pinned = if g.get("type").and_then(V::as_str).unwrap_or("select") == "select" {
                g.get("name")
                    .and_then(V::as_str)
                    .and_then(|name| selected[name].as_str())
            } else {
                None
            };
            if let Some(members) = g.get_mut("proxies").and_then(V::as_array_mut) {
                keeps_disabled_pick |=
                    pinned.is_some_and(|n| disabled.contains(n) && members.iter().any(|m| m == n));
                let before = members.len();
                members.retain(|m| {
                    !m.as_str()
                        .is_some_and(|n| disabled.contains(n) && Some(n) != pinned)
                });
                if before != members.len() && (relay || members.is_empty()) {
                    members.clear();
                    members.push(json!("REJECT"));
                }
            }
            for k in ["filter", "exclude-filter", "exclude-type"] {
                g.remove(k);
            }
            expanded.push(group)
        }
        if parsed.is_empty() && !keeps_disabled_pick {
            if let Some(error) = first_error {
                return Err(error);
            }
        }
        doc["disabled-nodes"] = json!(disabled);
        if !direct.is_empty() {
            doc["direct-nodes"] = json!(direct);
        }
        for (index, line) in doc["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(V::as_str)
            .enumerate()
        {
            if warnings.len() >= 128 {
                break;
            }
            let Ok(fields) = crate::ruleset::fields(line) else {
                continue;
            };
            if fields
                .first()
                .is_some_and(|s| s.eq_ignore_ascii_case("RULE-SET"))
                && fields.get(1).is_some_and(|n| !self.rules.contains_key(*n))
            {
                warnings.push(json!({"code":"missing-rule-provider","node":format!("规则 {}",index+1),"message":"引用的 rule-provider 未定义，本条不会命中"}));
            }
        }
        let dns = &doc["dns"];
        let mut check_dns = |label: String, value: &V| {
            let entries = value
                .as_str()
                .into_iter()
                .chain(value.as_array().into_iter().flatten().filter_map(V::as_str));
            if warnings.len() < 128 && entries.into_iter().any(|s| !crate::dns::supported(s)) {
                warnings.push(json!({"code":"dns-transport","node":label,"message":"含不支持的 DNS 传输，请检查可用上游"}));
            }
        };
        for key in [
            "nameserver",
            "fallback",
            "proxy-server-nameserver",
            "direct-nameserver",
            "default-nameserver",
        ] {
            check_dns(format!("dns.{key}"), &dns[key]);
        }
        for key in ["nameserver-policy", "proxy-server-nameserver-policy"] {
            for (pattern, entries) in dns[key].as_object().into_iter().flatten() {
                check_dns(format!("dns.{key} · {pattern}"), entries);
            }
        }
        if warnings.len() < 128 && crate::provider_dns::proxy_server_policy_lacks_nameserver(dns) {
            warnings.push(json!({"code":"dns-proxy-server-policy","node":"dns.proxy-server-nameserver-policy","message":crate::provider_dns::PROXY_SERVER_POLICY_LACKS_NAMESERVER}));
        }
        for g in &expanded {
            if g["type"] == "smart"
                && (g["uselightgbm"] == true || g["collectdata"] == true)
                && warnings.len() < 128
            {
                warnings.push(json!({"code":"smart-model","node":g["name"],"message":"当前使用探测延迟与实际连接反馈评分，模型推理与采集未启用"}));
            }
        }
        doc["provider-members"] = json!(by_provider);
        doc["profile-warnings"] = json!(warnings);
        doc["proxies"] = V::Array(usable);
        doc["proxy-groups"] = json!(expanded);
        Ok((doc, parsed))
    }
}

#[cfg(test)]
mod retry_tests {
    use super::retry_wait;
    use std::time::Duration;

    #[test]
    fn failed_download_waits_before_retrying() {
        use super::{definitions, Kind, Load};
        let home = std::env::temp_dir().join(format!("meow-retry-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        // 1 号端口没人监听：立刻连不上
        let raw = serde_json::json!({"rule-providers": {"dead": {
            "type": "http", "behavior": "domain", "url": "http://127.0.0.1:1/x.yaml", "path": "./dead.yaml"
        }}});
        let list = definitions(&raw, &home, Kind::Rule).unwrap();
        let p = &list["dead"];
        assert!(p.load(Load::Due).is_err());
        assert_eq!(p.failures.load(std::sync::atomic::Ordering::Relaxed), 1);
        // 退避期内不再发请求（不报错、计数不变）
        assert!(matches!(p.load(Load::Due), Ok(false)));
        assert_eq!(p.failures.load(std::sync::atomic::Ordering::Relaxed), 1);
        // 手动更新不受退避限制
        assert!(p.load(Load::Force).is_err());
        assert_eq!(p.failures.load(std::sync::atomic::Ordering::Relaxed), 2);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn backs_off_like_mihomo() {
        let day = Duration::from_secs(86400);
        let secs = |f| retry_wait(f, day).as_secs();
        assert_eq!([secs(0), secs(1), secs(2), secs(3), secs(4)], [10, 10, 20, 40, 80]);
        assert_eq!(secs(14), 81920);
        assert_eq!(secs(15), 86400);
        assert_eq!(secs(40), 86400);
        assert_eq!(retry_wait(5, Duration::from_secs(60)).as_secs(), 60);
        assert_eq!(retry_wait(3, Duration::ZERO).as_secs(), 40);
        assert_eq!(retry_wait(30, Duration::ZERO).as_secs(), 3600);
    }
}
