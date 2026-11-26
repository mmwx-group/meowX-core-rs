use crate::providers::{Catalog, Load};
use crate::{
    config::{invalid, Config},
    ingress, observe,
};
use serde::Serialize;
use serde_json::{json, Map, Value as V};
use std::{
    ffi::{c_char, CStr, CString},
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, LazyLock, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::task::JoinHandle;
pub static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("Rust control runtime")
});
struct Listener {
    address: SocketAddr,
    policy: tokio::sync::watch::Sender<Arc<ingress::Policy>>,
    task: JoinHandle<()>,
}
#[derive(Default)]
struct State {
    home: Option<PathBuf>,
    state: V,
    raw: V,
    selected: V,
    view: V,
    catalog: Catalog,
    generation: u64,
    refresh: Option<JoinHandle<()>>,
    checks: crate::providers_health::Checks,
    config: Option<Arc<Config>>,
    #[cfg(any(target_os="linux", windows))] desktop: Option<crate::desktop::Session>,
    listening: bool,
    listener: Option<Listener>,
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);
static START: AtomicU64 = AtomicU64::new(0);
pub fn started() {
    crate::panel::running(true);
    let _ = START.compare_exchange(
        0,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
}
pub fn stopped() {
    observe::ledger::flush();
    crate::fake_ip::flush();
    crate::xhttp::invalidate();
    crate::carrier::invalidate_grpc();
    crate::panel::running(false);
    START.store(0, Ordering::Relaxed);
}
pub fn config() -> Option<Arc<Config>> {
    STATE.lock().unwrap().config.clone()
}
/// 补下本地还没有的提供者。节点提供者等它下完（没有它就没有节点）；规则集最多等 [`RULE_SET_WAIT`]，
/// 没下完的留在后台接着下，下好即生效（规则匹配时现读规则集内容）。以前整份同步等完才返回：规则集多、
/// 下载源直连不通（GitHub）时每个等满 20 秒，几十个要卡几分钟，界面一直「读取配置中」、连接时也不弹
/// VPN 授权（授权在配置加载好之后才申请）。同 iOS 连接前只补缺的、限时 8 秒
fn missing_providers(catalog: &Catalog, route: Option<Arc<Config>>) {
    use crate::providers::Kind;
    catalog.load_kind(Load::Missing, route.as_ref(), Some(Kind::Proxy));
    let background = catalog.clone();
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        background.load_kind(Load::Missing, route.as_ref(), Some(Kind::Rule));
        let _ = done.send(());
    });
    if wait.recv_timeout(RULE_SET_WAIT).is_err() {
        observe::log("info", "规则集还在下载，先启动，下好后自动生效");
    }
}
const RULE_SET_WAIT: Duration = Duration::from_secs(8);
pub fn nameservers(host: &str) -> Vec<String> {
    let s = STATE.lock().unwrap();
    crate::provider_dns::upstreams(&s.raw["dns"], &s.catalog.rules, host)
}
fn rows<'a>(v: &'a V, k: &str) -> &'a [V] {
    v[k].as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn string<'a>(v: &'a V, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn text(v: V) -> V {
    V::String(v.to_string())
}
pub(crate) fn yaml(data: &[u8]) -> io::Result<V> {
    if data.len() > 4 << 20 {
        return Err(invalid("configuration exceeds 4 MiB"));
    }
    let mut tree: serde_yaml_ng::Value = serde_yaml_ng::from_slice(data).map_err(|e| {
        io::Error::other(format!(
            "invalid YAML near line {}",
            e.location().map_or(0, |l| l.line())
        ))
    })?;
    tree.apply_merge()
        .map_err(|_| invalid("invalid YAML merge key"))?;
    let v = serde_json::to_value(tree).map_err(|_| invalid("invalid YAML mapping key"))?;
    if !v.is_object() {
        return Err(invalid("profile must be a YAML mapping"));
    }
    Ok(v)
}
fn profile(data: &[u8], keys: &str) -> io::Result<V> {
    if crate::subscription::encrypted(data) {
        yaml(&crate::subscription::decrypt(data, keys)?)
    } else {
        yaml(data)
    }
}
fn read(path: &Path, keys: &str) -> io::Result<V> {
    if fs::metadata(path)?.len() > 4 << 20 {
        return Err(invalid("configuration exceeds 4 MiB"));
    }
    profile(&fs::read(path)?, keys)
}
pub fn compile(raw: &V, selections: &V) -> io::Result<Config> {
    let catalog = Catalog::new(raw, &crate::geodata::home())?;
    catalog.load(Load::Cached);
    compiled(raw, selections, &catalog).map(|(cfg, _)| cfg)
}
fn compiled(raw: &V, selections: &V, catalog: &Catalog) -> io::Result<(Config, V)> {
    ingress::Policy::parse(raw)?;
    let (view, proxies) = catalog.expand_selected(raw, selections)?;
    let raw = &view;
    crate::fake_ip::rule_filter(&raw["dns"], &catalog.rules)?;
    let mut doc = json!({});
    for k in [
        "mode",
        "proxies",
        "proxy-groups",
        "rules",
        "disabled-nodes",
        "sniffer",
        "tun",
        "hosts",
        "dns",
        "ipv6",
        "unified-delay",
        "priority-rules",
        "sub-rules",
        "tls",
    ] {
        if !raw[k].is_null() {
            doc[k] = raw[k].clone();
        }
    }
    if let Some(t) = doc.get_mut("tls").and_then(V::as_object_mut) {
        t.retain(|k, _| matches!(k.as_str(), "custom-certificates" | "custom-certifactes"));
    }
    doc["selected-map"] = if selections.is_object() {
        selections.clone()
    } else {
        json!({})
    };
    doc["android-dns-port"] = json!(10053);
    Ok((Config::from_document(&doc, catalog, proxies)?, view))
}
fn proxies(raw: &V, sel: &V) -> V {
    if !raw.is_object() {
        return json!({});
    }
    let mut map = Map::new();
    let mut names = Vec::new();
    for n in ["DIRECT", "REJECT"] {
        map.insert(
            n.into(),
            json!({"name":n,"type":if n=="DIRECT"{"Direct"}else{"Reject"}}),
        );
        names.push(n.to_string());
    }
    for p in rows(raw, "proxies") {
        let n = string(p, "name");
        names.push(n.to_owned());
        let t = match string(p, "type") {
            "ss" => "Shadowsocks",
            "vmess" => "Vmess",
            "vless" => "Vless",
            "http" => "Http",
            "socks5" => "Socks5",
            s => s,
        };
        map.insert(n.into(), json!({"name":n,"type":t}));
    }
    for name in rows(raw, "disabled-nodes").iter().filter_map(V::as_str) {
        map.insert(name.to_owned(), json!({"name":name,"type":"Unavailable"}));
        if sel["GLOBAL"] == name {
            names.push(name.to_owned());
        }
    }
    for g in rows(raw, "proxy-groups") {
        let n = string(g, "name");
        if n != "GLOBAL" {
            names.push(n.into());
        }
        let members = rows(g, "proxies");
        let selected = sel
            .get(n)
            .and_then(V::as_str)
            .filter(|s| members.iter().any(|m| m.as_str() == Some(s)))
            .or_else(|| members.first().and_then(V::as_str))
            .unwrap_or("");
        let t = match string(g, "type") {
            "url-test" => "URLTest",
            "fallback" => "Fallback",
            "load-balance" => "LoadBalance",
            "relay" => "Relay",
            "smart" => "Smart",
            _ => "Selector",
        };
        map.insert(n.into(),json!({"name":n,"type":t,"now":selected,"all":members,"hidden":g["hidden"],"icon":g["icon"],"testUrl":g["url"]}));
    }
    if !map.contains_key("GLOBAL") {
        let first = rows(raw, "proxy-groups")
            .first()
            .map(|x| string(x, "name"))
            .unwrap_or("DIRECT");
        map.insert("GLOBAL".into(),json!({"type":"Selector","name":"GLOBAL","all":names,"now":sel["GLOBAL"].as_str().unwrap_or(first)}));
    }
    V::Object(map)
}
fn configure_listener(s: &mut State, raw: &V) -> io::Result<()> {
    if !s.listening {
        return Ok(());
    }
    let port = u16::try_from(raw["mixed-port"].as_u64().unwrap_or(0))
        .map_err(|_| invalid("invalid mixed-port"))?;
    if port == 0 {
        if let Some(l) = s.listener.take() {
            l.task.abort();
        }
        return Ok(());
    }
    let ip = if raw["allow-lan"] == true {
        match raw["bind-address"].as_str().unwrap_or("*") {
            "*" | "" if raw["ipv6"] != false => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            "*" | "" => Ipv4Addr::UNSPECIFIED.into(),
            v => v.trim_matches(['[',']']).parse().map_err(|_| invalid("unsupported bind-address"))?,
        }
    } else {
        Ipv4Addr::LOCALHOST.into()
    };
    let address = SocketAddr::new(ip, port);
    let policy=Arc::new(ingress::Policy::parse(raw)?);
    if let Some(active) = s.listener.as_ref().filter(|l| l.address == address) {
        active.policy.send_if_modified(|current| {
            if *current == policy {
                return false;
            }
            *current = policy.clone();
            true
        });
        return Ok(());
    }
    match open_listener(address, policy.clone()) {
        Ok(new) => {
            if let Some(old) = s.listener.replace(new) { old.task.abort(); }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AddrInUse &&
            s.listener.as_ref().is_some_and(|old| old.address.port() == port) => {
            // Changing from loopback to a wildcard (or back) needs the old binding released first.
            let old = s.listener.take().unwrap();
            let previous = old.policy.borrow().clone();
            old.task.abort();
            let _ = RT.block_on(old.task);
            match open_listener(address, policy) {
                Ok(new) => { s.listener = Some(new); Ok(()) }
                Err(e) => {
                    s.listener = Some(open_listener(old.address, previous).map_err(|restore|
                        io::Error::other(format!("更新监听失败（{e}），还原原监听失败（{restore}）")))?);
                    Err(e)
                }
            }
        }
        Err(e) => Err(e),
    }
}
fn open_listener(address: SocketAddr, policy: Arc<ingress::Policy>) -> io::Result<Listener> {
    let sock=socket2::Socket::new(socket2::Domain::for_address(address),socket2::Type::STREAM,Some(socket2::Protocol::TCP))?;
    if address.is_ipv6() {sock.set_only_v6(!address.ip().is_unspecified())?;}
    sock.bind(&address.into())?;
    sock.listen(128)?;
    let tcp=std::net::TcpListener::from(sock);
    tcp.set_nonblocking(true)?;
    let _enter = RT.enter();
    let socket = tokio::net::TcpListener::from_std(tcp)?;
    let (policy, updates) = tokio::sync::watch::channel(policy);
    Ok(Listener {
        address,
        policy,
        task: RT.spawn(ingress::listen(socket, updates)),
    })
}
fn apply(s: &mut State, raw: V, selected: V) -> io::Result<()> {
    let catalog = Catalog::new(&raw, s.home.as_deref().unwrap_or(Path::new("")))?;
    catalog.load(Load::Cached);
    let (cfg, view) = compiled(&raw, &selected, &catalog)?;
    configure_listener(s, &raw)?;
    crate::fake_ip::configure_sets(
        &raw["dns"],
        &catalog.rules,
        s.home.as_deref(),
        raw["profile"]["store-fake-ip"].as_bool(),
    )?;
    // 换配置后 default-nameserver 可能变了，上游域名的引导解析结果作废
    crate::dns::clear_bootstrap();
    #[cfg(any(target_os="linux",windows))]
    let cfg = {let mut cfg=cfg;
        if let Some(home)=&s.home {for p in &mut cfg.proxies {if let Some(mesh)=p.tailscale.as_mut(){mesh.load_identity(home)?;}}}
        cfg
    };
    let cfg = Arc::new(cfg);
    #[cfg(any(target_os="linux", windows))] crate::desktop::configure(&mut s.desktop, &raw, &cfg, s.listening, &RT)?;
    observe::ledger::enabled(raw["traffic-ledger"]["enable"] != false);
    s.checks.update(&cfg,&catalog,&view);
    if let Some(old)=s.config.replace(cfg) {old.dns_cache.clear();}
    crate::dns_trace::clear();
    s.catalog = catalog;
    if view["disabled-nodes"] != s.view["disabled-nodes"] {
        for name in rows(&view, "disabled-nodes")
            .iter()
            .filter_map(V::as_str)
            .take(32)
        {
            crate::observe::log(
                "warning",
                &format!(
                    "已跳过不兼容的节点 {}",
                    name.chars().take(96).collect::<String>()
                ),
            );
        }
    }
    s.view = view;
    s.selected = selected;
    s.raw = raw;
    Ok(())
}
static GENERATION: AtomicU64 = AtomicU64::new(1);
fn reapply(generation: u64) -> io::Result<()> {
    let mut s = STATE.lock().unwrap();
    if s.generation != generation {
        return Ok(());
    }
    let raw = s.raw.clone();
    let selected = s.selected.clone();
    apply(&mut s, raw, selected)?;
    #[cfg(target_os = "android")]
    if let Some(home) = &s.home {
        let marker = tempfile::NamedTempFile::new_in(home)?;
        marker
            .persist(home.join("rust-provider-reload"))
            .map_err(|e| e.error)?;
    }
    Ok(())
}
fn update_geo(arg: &V) -> io::Result<()> {
    let name = string(arg, "geo-name");
    let resource = crate::geodata::Resource::parse(string(arg, "geo-type"), name)?;
    let (home, url) = {
        let state = STATE.lock().unwrap();
        let home = state.home.clone().ok_or(invalid("内核尚未初始化"))?;
        let url = state.raw["geox-url"][resource.key()]
            .as_str()
            .ok_or(invalid("缺少地理库下载地址"))?;
        (home, url.to_owned())
    };
    let file = resource.download(&home, &url)?;
    let mut state = STATE.lock().unwrap();
    if state.home.as_ref() != Some(&home) || state.raw["geox-url"][resource.key()] != url {
        return Err(invalid("下载期间地理库来源已变更"));
    }
    let path = home.join(name);
    let backup = tempfile::tempdir_in(&home)?;
    let old = backup.path().join("previous");
    if path.exists() && fs::hard_link(&path, &old).is_err() {
        fs::copy(&path, &old)?;
    }
    file.persist(&path).map_err(|e| e.error)?;
    resource.invalidate();
    let raw = state.raw.clone();
    let selected = state.selected.clone();
    if let Err(error) = apply(&mut state, raw, selected) {
        if old.exists() {
            fs::rename(&old, &path)?;
        } else {
            fs::remove_file(&path)?;
        }
        resource.invalidate();
        return Err(error);
    }
    #[cfg(target_os = "android")]
    tempfile::NamedTempFile::new_in(&home)?
        .persist(home.join("rust-provider-reload"))
        .map_err(|e| e.error)?;
    Ok(())
}
fn kernel_version() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let display = match version.strip_suffix("-r") {
        Some(base) => format!("{base}r"),
        None => version.to_owned(),
    };
    format!("{} {display}", env!("CARGO_PKG_NAME"))
}

fn dispatch(m: &str, data: &V) -> io::Result<V> {
    let arg = match data.as_str() {
        Some(s) => serde_json::from_str(s).unwrap_or_else(|_| data.clone()),
        None => data.clone(),
    };
    if m == "updateGeoData" {
        return Ok(json!(update_geo(&arg)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()));
    }
    if m == "meowDirectFetch" {
        return Ok(text(RT.block_on(crate::direct_fetch::fetch(&arg))));
    }
    if m == "meowPo0Report" {
        return Ok(text(RT.block_on(crate::firewall::report(&arg))));
    }
    if m == "meowAkile" {
        return Ok(text(RT.block_on(crate::akile::action(&arg))?));
    }
    match m {
        "meowSpeedTestStart" => return Ok(json!(crate::speedtest::start(&arg))),
        "meowSpeedTestStatus" => return Ok(text(crate::speedtest::status())),
        "meowSpeedTestStop" => { crate::speedtest::stop(); return Ok(json!("")); }
        "meowSpeedTestBoard" => return Ok(text(RT.block_on(crate::speedtest::board(&arg)))),
        _ => {}
    }
    if m == "asyncTestDelay" {
        let (cfg, target) = {
            let s = STATE.lock().unwrap();
            let cfg = s.config.clone().ok_or(invalid("no active profile"))?;
            let t = cfg
                .target(string(&arg, "proxy-name"))
                .ok_or(invalid("unknown node"))?;
            (cfg, t)
        };
        let url = string(&arg, "test-url");
        let delay = RT.block_on(async {
            let mode = ingress::DelayMode::parse(string(&arg, "mode"), cfg.unified_delay);
            ingress::measure(cfg, target, url, mode, None,
                Duration::from_millis(arg["timeout"].as_u64().unwrap_or(5000).clamp(100, 10000)))
            .await.ok()
            .map_or(-1, |v| v as i64)
        });
        return Ok(text(
            json!({"name":arg["proxy-name"],"url":url,"value":delay}),
        ));
    }
    if m == "events" {
        return Ok(observe::events());
    }
    if m == "setupConfig" {
        let (home, gen) = {
            let mut s = STATE.lock().unwrap();
            let home = s.home.clone().ok_or(invalid("core not initialized"))?;
            s.generation = GENERATION.fetch_add(1, Ordering::Relaxed);
            (home, s.generation)
        };
        let raw = read(&home.join("config.yaml"), "")?;
        let catalog = Catalog::new(&raw, &home)?;
        catalog.load(Load::Cached);
        missing_providers(&catalog, None);
        if catalog.iter().any(|p| p.uses_outbound()) {
            catalog.load(Load::Cached);
            let (bootstrap, _) = compiled(&raw, &arg["selected-map"], &catalog)?;
            missing_providers(&catalog, Some(Arc::new(bootstrap)));
        }
        let mut s = STATE.lock().unwrap();
        if s.generation != gen {
            return Err(invalid("profile changed during setup"));
        }
        apply(&mut s, raw, arg["selected-map"].clone())?;
        if let Some(task) = s.refresh.take() {
            task.abort()
        }
        if catalog.iter().next().is_some() || s.config.as_ref().is_some_and(|c| c.groups.active()) {
            s.refresh = Some(RT.spawn(async move {
                loop {
                    let current = {
                        let s = STATE.lock().unwrap();
                        if s.generation != gen {
                            return;
                        }
                        s.config.clone()
                    };
                    if let Some(cfg) = current.clone().filter(|cfg| cfg.groups.active()) {
                        crate::group_health::Groups::check(cfg).await
                    }
                    let c = catalog.clone();
                    let changed = tokio::task::spawn_blocking(move || {
                        c.load_with(Load::Due, current.as_ref())
                    })
                    .await
                    .unwrap_or(false);
                    if changed {
                        let _ = reapply(gen);
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }))
        }
        crate::event_log::record("订阅配置已加载", "");
        observe::log("info", "Rust 已加载配置");
        return Ok(json!(""));
    }
    if matches!(
        m,
        "updateExternalProvider" | "sideLoadExternalProvider" | "parseExternalProviderContent"
    ) {
        let name = if m == "sideLoadExternalProvider" {
            string(&arg, "providerName")
        } else {
            data.as_str().unwrap_or("")
        };
        let (p, gen, config) = {
            let s = STATE.lock().unwrap();
            (
                s.catalog
                    .lookup(&arg, name)
                    .cloned()
                    .ok_or(invalid("provider not found"))?,
                s.generation,
                s.config.clone(),
            )
        };
        if m == "parseExternalProviderContent" {
            return Ok(json!(p.content()?));
        }
        let result = if m == "sideLoadExternalProvider" {
            p.sideload(string(&arg, "data").as_bytes())
        } else {
            p.load_with(Load::Force, config.as_ref())
        };
        return Ok(json!(match result.and_then(|changed| {
            if changed && p.kind == crate::providers::Kind::Proxy {
                reapply(gen)
            } else {
                Ok(())
            }
        }) {
            Ok(()) => String::new(),
            Err(e) => e.to_string(),
        }));
    }
    let mut s = STATE.lock().unwrap();
    let output = match m {
        "initClash" => {
            let dir = PathBuf::from(
                arg["home-dir"]
                    .as_str()
                    .ok_or(invalid("missing configuration directory"))?,
            );
            if !dir.is_dir() {
                return Err(invalid("configuration directory missing"));
            }
            crate::geodata::set_home(&dir);
            crate::panel::home(&dir)?;
            crate::failure_log::load(&dir);
            crate::event_log::home(&dir);
            observe::ledger::home(&dir);
            s.home = Some(dir);
            json!(true)
        }
        "getCoreVersion" => json!(kernel_version()),
        "getIsInit" => json!(s.home.is_some()),
        "setState" => {
            s.state = arg;
            json!(true)
        }
        "shutdown" => {
            crate::speedtest::stop();
            if let Some(l) = s.listener.take() {
                l.task.abort();
            }
            if let Some(task) = s.refresh.take() {
                task.abort()
            }
            *s = State::default();
            observe::close(None);
            observe::clear_history();
            stopped();
            json!(true)
        }
        "getConfig" => {
            let home = s
                .home
                .as_ref()
                .ok_or(invalid("core not initialized"))?
                .canonicalize()?;
            let p = Path::new(string(&arg, "path")).canonicalize()?;
            if !p.starts_with(&home) {
                return Err(invalid("profile outside application directory"));
            }
            read(&p, string(&arg, "age-secret-key"))?
        }
        "validateConfig" => {
            let raw = profile(
                string(&arg, "data").as_bytes(),
                string(&arg, "age-secret-key"),
            )?;
            if arg["with-warnings"] == true {
                let catalog=Catalog::new(&raw,&crate::geodata::home())?;
                catalog.load(Load::Cached);
                let (_,view)=compiled(&raw,&V::Null,&catalog)?;
                text(view["profile-warnings"].clone())
            } else {
                compile(&raw, &V::Null)?;
                json!("")
            }
        }
        "changeProxy" => {
            let g = string(&arg, "group-name");
            let n = string(&arg, "proxy-name");
            let nodes = proxies(&s.view, &s.selected);
            if nodes[g]["type"]=="Relay" {return Err(invalid("relay hops are fixed by the profile"));}
            let unfix = n.is_empty() && matches!(nodes[g]["type"].as_str(),Some("URLTest"|"Fallback"|"LoadBalance"|"Smart"));
            if !unfix && !rows(&nodes[g], "all").iter().any(|v| v == n) {
                return Err(invalid("unknown proxy group member"));
            }
            let mut selected = s.selected.clone();
            if !selected.is_object() {
                selected = json!({});
            }
            selected[g] = json!(n);
            let raw = s.raw.clone();
            apply(&mut s, raw, selected)?;
            crate::event_log::record(if unfix {"代理组恢复自动选择"}else{"已手动选择代理组成员"},g);
            json!("")
        }
        "updateConfig" => {
            if s.config.is_some() {
                let mut raw = s.raw.clone();
                for k in [
                    "mode",
                    "mixed-port",
                    "allow-lan",
                    "bind-address",
                    "authentication",
                    "lan-allowed-ips",
                    "lan-disallowed-ips",
                    "skip-auth-prefixes",
                    "traffic-ledger",
                    "unified-delay",
                    "ipv6",
                    "tun",
                    "log-level",
                    "geox-url",
                ] {
                    if let Some(v) = arg.get(k) {
                        if k=="tun" {
                            let mut tun=raw[k].clone();
                            if let Some(fields)=v.as_object(){for (key,value) in fields {
                                if matches!(key.as_str(),"route-address"|"route-exclude-address") && value.as_array().is_some_and(Vec::is_empty) && tun[key].is_array(){continue;}
                                tun[key]=value.clone();
                            }}
                            raw[k]=tun;
                        } else { raw[k] = v.clone(); }
                    }
                }
                let sel = s.selected.clone();
                apply(&mut s, raw, sel)?;
            }
            json!("")
        }
        "getProxies" => {
            let mut v = proxies(&s.view, &s.selected);
            if let (Some(cfg), Some(nodes)) = (&s.config, v.as_object_mut()) {
                for (name, item) in nodes {
                    if let Some(now) = cfg.groups.selected(name, false) {
                        item["now"] = json!(now)
                    }
                }
            }
            v
        }
        "getMode" => json!(s.raw["mode"].as_str().unwrap_or("rule")),
        "startListener" => {
            s.listening = true;
            let raw = s.raw.clone();
            configure_listener(&mut s, &raw)?;
            #[cfg(any(target_os="linux", windows))] if let Some(cfg)=s.config.clone() {
                if let Err(e)=crate::desktop::configure(&mut s.desktop,&raw,&cfg,true,&RT) {
                    s.listening=false;
                    if let Some(l)=s.listener.take(){l.task.abort();}
                    return Err(e);
                }
            }
            #[cfg(not(target_os = "android"))]
            if s.config.is_some() {
                started()
            }
            json!(true)
        }
        "stopListener" => {
            #[cfg(any(target_os="linux", windows))] {s.desktop.take();}
            s.listening = false;
            if let Some(l) = s.listener.take() {
                l.task.abort();
            }
            observe::close(None);
            observe::clear_history();
            #[cfg(not(target_os = "android"))]
            stopped();
            json!(true)
        }
        "getCurrentProfileName" => json!(string(&s.state, "current-profile-name")),
        "getRunTime" => {
            let n = START.load(Ordering::Relaxed);
            json!(if n == 0 { String::new() } else { n.to_string() })
        }
        "getAndroidVpnOptions" => {
            let v = &s.state["vpn-props"];
            text(
                json!({"enable":v["enable"].as_bool().unwrap_or(true),"accessControl":v.get("accessControl").cloned().unwrap_or(json!({"enable":false,"mode":"rejectSelected","acceptList":[],"rejectList":[]})),"allowBypass":v["allowBypass"].as_bool().unwrap_or(false),"systemProxy":v["systemProxy"].as_bool().unwrap_or(false),"ipv4Address":"198.51.100.1/30","ipv6Address":if s.raw["ipv6"].as_bool().unwrap_or(true){crate::ip_stack::ADDRESS6}else{""},"routeMode":if v["bypassPrivateRoute"]==true{"bypassPrivate"}else{"config"},"routeAddress":rows(&s.raw["tun"],"route-address"),"routeExcludeAddress":rows(&s.raw["tun"],"route-exclude-address"),"mtu":s.raw["tun"]["mtu"].as_u64().unwrap_or(4064).clamp(1280,65535),"dnsServerAddress":"192.0.0.53","bypassDomain":rows(&s.state,"bypass-domain"),"port":s.raw["mixed-port"].as_u64().unwrap_or(0),"dozeSuspend":v["dozeSuspend"].as_bool().unwrap_or(false)}),
            )
        }
        "getConnections" if arg["closed"] == true => text(observe::closed_connections()),
        "getConnections" => text(observe::connections()),
        "closeConnections" if arg["networkChange"] == true => {
            if let Some(cfg)=&s.config {crate::dns::network_changed(cfg);}
            json!(observe::close_for_handover())
        },
        "closeConnections" | "resetConnections" => json!(observe::close(None)),
        "closeConnection" => json!(data
            .as_str()
            .and_then(|s| s.parse().ok())
            .is_some_and(|n| observe::close(Some(n)))),
        "getTotalTraffic" | "getTraffic" => text(observe::traffic(
            s.state["only-statistics-proxy"] == true,
            m == "getTraffic",
        )),
        "resetTraffic" => {
            observe::reset();
            json!(true)
        }
        "startLog" | "stopLog" => {
            observe::logging(m == "startLog");
            json!(true)
        }
        "getMemory" => json!(memory().to_string()),
        "subscriptionRefreshFailed" => {crate::event_log::record("订阅刷新失败", "");crate::failure_log::note("订阅刷新失败");json!(true)}
        "getCoreStatus" if arg["traffic-history"]==true => text(json!({"traffic":observe::ledger::history()?})),
        "getCoreStatus" if arg["events"]==true => text(json!({"events":crate::event_log::entries()?})),
        "getCoreStatus" => text(
            json!({"kernel":kernel_version(),"physical":memory(),"rules":rows(&s.raw,"rules").len(),"proxies":rows(&s.raw,"proxies").len(),"proxy-groups":rows(&s.raw,"proxy-groups").len(),"rule-providers":s.catalog.rules.len(),"proxy-providers":s.catalog.proxies.len(),"app-rss":process_rss(),"udpQueueDrops":crate::udp::queue_drops(),"failureJournal":crate::failure_log::entries(),"profile-warnings":s.view["profile-warnings"]}),
        ),
        "getExternalProviders" => text(json!(s
            .catalog
            .iter()
            .map(|p| p.status())
            .collect::<Vec<_>>())),
        "getExternalProvider" => s
            .catalog
            .lookup(&arg, data.as_str().unwrap_or(""))
            .map(|p| text(p.status()))
            .unwrap_or(json!("")),
        "getCountryCode" => {
            let ip = data
                .as_str()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .ok_or(invalid("无效 IP"))?;
            json!(crate::geodata::ip_db()
                .map(|db| crate::geodata::country(&db, ip, None))
                .unwrap_or_default())
        }
        "generateAgeKeyPair" => crate::subscription::keys(),
        "convertAgeSecretKeyToPublicKey" => {
            json!(crate::subscription::public(data.as_str().unwrap_or(""))?)
        }
        "decryptAgeConfig" => {
            let decrypted = crate::subscription::decrypt(
                string(&arg, "data").as_bytes(),
                string(&arg, "age-secret-key"),
            )?;
            json!(String::from_utf8(decrypted).map_err(|_| invalid("age 订阅编码无效"))?)
        }
        "flushDnsCache" | "flushFakeIP" => {
            if let Some(cfg) = &s.config { crate::dns::network_changed(cfg); }
            if m == "flushFakeIP" { crate::fake_ip::clear(); }
            json!(true)
        }
        "updateDns" => {
            if crate::dns::set_servers(data.as_str().unwrap_or("")) {
                if let Some(cfg) = &s.config { crate::dns::network_changed(cfg); }
            }
            json!(true)
        }
        "forceGc" => json!(false),
        "meowRealtime" => text(
            crate::panel::action(&arg, s.config.as_deref())
                .unwrap_or_else(|e| json!({"error":e.to_string()})),
        ),
        "meowTailscaleStatus" => {
            let node = s
                .config
                .as_ref()
                .and_then(|c| c.proxies.iter().find(|p| p.name == string(&arg, "name")))
                .and_then(|p| p.tailscale.as_ref());
            text(json!({"status":node.map(crate::tailscale::status)}))
        }
        _ => return Err(io::Error::other(format!("当前 Rust 内核未实现 {m}"))),
    };
    Ok(output)
}
/// 内核自己的堆（见 `heap`）；进程常驻内存把同进程的 Flutter 界面也算进去了
fn memory() -> u64 {
    crate::heap::in_use()
}
/// 整个 App 进程的常驻内存（内核与 Flutter 界面、GPU 在同一个进程里），内存明细里与内核堆并列显示
fn process_rss() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(0)
        * 1024
}
#[derive(Serialize)]
struct Reply<'a> {
    id: &'a str,
    method: &'a str,
    data: V,
    code: i32,
}
fn action(raw: &[u8]) -> String {
    let v: V = serde_json::from_slice(raw).unwrap_or_default();
    let m = string(&v, "method");
    let (id, ret) = (string(&v, "id"), dispatch(m, &v["data"]));
    let (data, code) = match ret {
        Ok(v) => (v, 0),
        Err(e) => (json!(e.to_string()), -1),
    };
    serde_json::to_string(&Reply {
        id,
        method: m,
        data,
        code,
    })
    .unwrap_or_default()
}
#[no_mangle]
pub unsafe extern "C" fn meow_action(input: *const c_char) -> *mut c_char {
    if input.is_null() {
        return std::ptr::null_mut();
    }
    let s = unsafe { CStr::from_ptr(input) };
    if s.to_bytes().len() > 8 << 20 {
        return std::ptr::null_mut();
    }
    CString::new(action(s.to_bytes())).map_or(std::ptr::null_mut(), CString::into_raw)
}
#[no_mangle]
pub unsafe extern "C" fn meow_free(p: *mut c_char) {
    if !p.is_null() {
        drop(unsafe { CString::from_raw(p) })
    }
}

#[cfg(test)]
#[path = "dns/proxy_tests.rs"]
mod dns_proxy_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{TcpListener, TcpStream},
    };

    fn response(socket: TcpStream) -> (String, BufReader<TcpStream>) {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut r = BufReader::new(socket);
        let mut status = String::new();
        r.read_line(&mut status).unwrap();
        loop {
            let mut l = String::new();
            let n = r.read_line(&mut l).unwrap();
            if n == 0 || l == "\r\n" {
                break;
            }
        }
        (status, r)
    }

    #[test]
    fn desktop_control_selects_routes_and_passes_real_socks_and_http_bytes() {
        let _isolation = crate::CONNECTION_TEST.lock().unwrap();
        assert_eq!(
            dispatch("getCoreVersion", &V::Null).unwrap(),
            "meowx-core 0.0.1r"
        );
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = origin.local_addr().unwrap();
        let spare = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = spare.local_addr().unwrap();
        drop(spare);
        let tmp = std::env::temp_dir().join(format!(
            "meow-rust-control-{}-{}",
            std::process::id(),
            proxy.port()
        ));
        fs::create_dir(&tmp).unwrap();
        let group = "Acceptance";
        let raw = json!({"mode":"rule","mixed-port":proxy.port(),"proxy-groups":[{"name":group,"type":"select","proxies":["DIRECT","REJECT"]}],"rules":["MATCH,Acceptance"]});
        fs::write(tmp.join("config.yaml"), serde_json::to_vec(&raw).unwrap()).unwrap();
        let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/data");
        for filename in ["GeoSite.dat", "geoip.metadb"] {
            fs::copy(assets.join(filename), tmp.join(filename)).unwrap();
        }
        dispatch("initClash", &json!({"home-dir":tmp})).unwrap();
        assert!(crate::geodata::sites("private")
            .unwrap()
            .matches("localhost"));
        assert!(!crate::geodata::sites("private")
            .unwrap()
            .matches("www.example.com"));
        let fake = json!({"enhanced-mode":"fake-ip","fake-ip-filter":["*", "geosite:private"]});
        crate::fake_ip::configure(&fake).unwrap();
        let real = "192.0.2.17".parse().unwrap();
        assert_eq!(
            crate::fake_ip::map("a.example.test", real, 30).unwrap(),
            None
        );
        crate::fake_ip::configure(&json!({"enhanced-mode":"fake-ip","fake-ip-filter":["+.lan"]}))
            .unwrap();
        let ip = crate::fake_ip::map("a.example.test", real, 30)
            .unwrap()
            .unwrap();
        assert_eq!(
            crate::fake_ip::resolve(ip).unwrap().unwrap(),
            ("a.example.test".to_owned(), Some(real))
        );

        dispatch("setupConfig", &json!({})).unwrap();
        dispatch("startListener", &V::Null).unwrap();
        let echo = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = origin.accept().unwrap();
                let mut b = [0; 4];
                s.read_exact(&mut b).unwrap();
                assert_eq!(&b, b"ping");
                s.write_all(b"pong").unwrap();
            }
        });
        let mut http = TcpStream::connect(proxy).unwrap();
        write!(http, "CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\n\r\nping").unwrap();
        let (status, mut r) = response(http);
        assert!(status.contains(" 200 "));
        let mut body = [0; 4];
        r.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"pong");
        drop(r);
        let mut socks = TcpStream::connect(proxy).unwrap();
        socks
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socks.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0; 2];
        socks.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
        req.extend_from_slice(&dst.port().to_be_bytes());
        socks.write_all(&req).unwrap();
        let mut code = [0; 10];
        socks.read_exact(&mut code).unwrap();
        assert_eq!(&code[..2], &[5, 0]);
        socks.write_all(b"ping").unwrap();
        socks.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"pong");
        drop(socks);
        echo.join().unwrap();
        dispatch(
            "changeProxy",
            &json!({"group-name":group,"proxy-name":"REJECT"}),
        )
        .unwrap();
        let mut http = TcpStream::connect(proxy).unwrap();
        write!(http, "CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\n\r\n").unwrap();
        assert!(response(http).0.contains(" 403 "));
        dispatch("shutdown", &V::Null).unwrap();
        fs::remove_dir_all(tmp).unwrap();
    }
}
