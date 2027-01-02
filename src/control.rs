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
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    #[cfg(target_os = "linux")]
    runtime.on_thread_start(crate::splice::prepare_thread);
    runtime
        .worker_threads(crate::runtime::worker_threads(2))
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
    /// 每次提交新配置加一；锁外编译的选择变更据此发现期间有别的提交
    revision: u64,
    refresh: Option<JoinHandle<()>>,
    checks: crate::providers_health::Checks,
    config: Option<Arc<Config>>,
    #[cfg(any(target_os="linux", windows))] desktop: Option<crate::desktop::Session>,
    #[cfg(any(target_os="linux", windows))] mixed_mesh: crate::mesh_socket::MixedMeshSessions,
    listening: bool,
    listener: Option<Listener>,
    #[cfg(target_os = "linux")]
    transparent: crate::linux_proxy::Listeners,
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);
/// 某次处理中途 panic 会让锁中毒；照样取出状态，不让之后每条控制命令都失败
fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
/// panic 时记进内核日志。release 改为 unwind 后，单条连接或单次控制命令 panic 只影响它自己，
/// 不再带崩整个 App（同 concord）
pub(crate) fn install_panic_log() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let place = info.location().map(|l| format!(" ({}:{})", l.file(), l.line())).unwrap_or_default();
            let message = info
                .payload()
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| info.payload().downcast_ref::<String>().cloned())
                .unwrap_or_default();
            observe::try_log("error", &format!("内核内部错误：{}{place}", message.chars().take(200).collect::<String>()));
            previous(info);
        }));
    });
}
static START: AtomicU64 = AtomicU64::new(0);
pub fn started() {
    crate::event_log::running(true);
    crate::panel::running(true);
    if START.compare_exchange(
        0,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        Ordering::Relaxed,
        Ordering::Relaxed,
    ).is_ok() {
        observe::log("info", "[内核] 已启动");
    }
}
pub fn stopped() {
    observe::ledger::flush();
    crate::fake_ip::flush();
    crate::panel::running(false);
    crate::event_log::running(false);
    if START.swap(0, Ordering::Relaxed) != 0 {
        observe::log("info", "[内核] 已停止");
    }
}
pub fn config() -> Option<Arc<Config>> {
    state().config.clone()
}
/// 两条编译路径都会用到的顶层键。隧道的配置里这些键的内容和控制面的原始配置一致，编出来的结果才等价
const COMPILED_KEYS: &[&str] = &[
    "mode", "proxies", "proxy-groups", "rules", "priority-rules", "sub-rules", "rule-providers",
    "proxy-providers", "dns", "hosts", "ipv6", "unified-delay", "tcp-concurrent", "global-ua",
    "sniffer", "global-client-fingerprint",
    #[cfg(windows)]
    "find-process-mode",
];
/// Android 上隧道（rust-tun.yaml）和控制面（config.yaml）以前各编译、各持有一份 Config：节点的 TLS 上下文、
/// 规则表、代理组都是两份，切节点时还要编译两次。两份配置由 App 从同一份数据写出，内容通常一致——
/// 一致时隧道直接共用控制面这个 Arc<Config>（桌面端本来就是一份）。任何一项对不上就返回 None，隧道照旧自己解析。
pub(crate) fn shared_config(tun_yaml: &[u8]) -> Option<Arc<Config>> {
    // 没写、null、空对象、空数组算一回事：App 写隧道配置时会省掉空的键
    fn blank(v: Option<&V>) -> bool {
        match v {
            None | Some(V::Null) => true,
            Some(V::Object(m)) => m.is_empty(),
            Some(V::Array(a)) => a.is_empty(),
            _ => false,
        }
    }
    fn same(a: Option<&V>, b: Option<&V>) -> bool {
        (blank(a) && blank(b)) || a == b
    }
    let tun = yaml(tun_yaml).ok()?;
    let s = state();
    let cfg = s.config.clone()?;
    let keys = tun.as_object()?;
    // 隧道配置里出现了这里不认识的键：不敢断定等价
    if keys.keys().any(|k| {
        !COMPILED_KEYS.contains(&k.as_str())
            && !matches!(k.as_str(), "tun" | "tls" | "selected-map" | "android-dns-port")
    }) {
        return None;
    }
    let icmp = |raw: &V| raw["tun"]["disable-icmp-forwarding"].as_bool().unwrap_or(false);
    let equivalent = tun["android-dns-port"] == 10053
        && COMPILED_KEYS.iter().all(|k| same(tun.get(*k), s.raw.get(*k)))
        && icmp(&tun) == icmp(&s.raw)
        && ["custom-certificates", "custom-certifactes"]
            .iter()
            .all(|k| same(tun["tls"].get(*k), s.raw["tls"].get(*k)))
        && same(tun.get("selected-map"), Some(&s.selected));
    equivalent.then_some(cfg)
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
    let s = state();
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
    let tree = crate::yaml::parse(data)?;
    let v = serde_json::to_value(tree).map_err(|_| invalid("invalid YAML mapping key"))?;
    if !v.is_object() {
        return Err(invalid("profile must be a YAML mapping"));
    }
    Ok(v)
}
fn plaintext<'a>(data: &'a [u8], keys: &str) -> io::Result<std::borrow::Cow<'a, [u8]>> {
    if crate::subscription::encrypted(data) {
        Ok(crate::subscription::decrypt(data, keys)?.into())
    } else {
        Ok(data.into())
    }
}
fn read(path: &Path, keys: &str) -> io::Result<V> {
    if fs::metadata(path)?.len() > 4 << 20 {
        return Err(invalid("configuration exceeds 4 MiB"));
    }
    yaml(&plaintext(&fs::read(path)?, keys)?)
}
pub fn compile(raw: &V, selections: &V) -> io::Result<Config> {
    let catalog = Catalog::new(raw, &crate::geodata::home())?;
    catalog.load(Load::Cached);
    compiled(raw, selections, &catalog).map(|(cfg, _)| cfg)
}
#[cfg(any(test, all(target_os = "linux", feature = "gateway")))]
pub(crate) fn compile_view(raw: &V) -> io::Result<V> {
    let catalog = Catalog::new(raw, &crate::geodata::home())?;
    catalog.load(Load::Cached);
    compiled(raw, &json!({}), &catalog).map(|(_, view)| view)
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
        "direct-nodes",
        "sniffer",
        "tun",
        "hosts",
        "dns",
        "ipv6",
        "unified-delay",
        "tcp-concurrent",
        #[cfg(windows)]
        "find-process-mode",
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
    let mut cfg = Config::from_document(&doc, catalog, proxies)?;
    let host = Arc::new(crate::mesh_inbound::Host::from_profile(raw));
    for mesh in cfg.proxies.iter_mut().filter_map(|node| node.tailscale.as_mut()) {
        mesh.inbound_host = host.clone();
    }
    let mut view = view;
    if !cfg.rule_warnings.is_empty() {
        // 被跳过的规则并入订阅告警，界面上和节点告警一起显示
        let mut warnings = view["profile-warnings"].as_array().cloned().unwrap_or_default();
        for (place, reason) in &cfg.rule_warnings {
            if warnings.len() >= 128 {
                break;
            }
            warnings.push(json!({"code":"rule-skipped","node":place,"message":format!("{reason}，本条已跳过")}));
        }
        view["profile-warnings"] = V::Array(warnings);
    }
    Ok((cfg, view))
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
    // 组成员里可能出现这两个内置目标；不进 GLOBAL 的成员列表
    for (n, t) in [("REJECT-DROP", "RejectDrop"), ("PASS", "Pass")] {
        map.insert(n.into(), json!({"name":n,"type":t}));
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
            "xwan" => "Xwan",
            "direct" => "Direct",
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
fn retire_listener(_s: &mut State, listener: Listener) {
    #[cfg(target_os = "linux")]
    _s.transparent.retire(listener.task);
    #[cfg(not(target_os = "linux"))]
    listener.task.abort();
}
fn stop_listeners(s: &mut State) {
    s.listening = false;
    #[cfg(target_os = "linux")]
    s.transparent.stop();
    if let Some(l) = s.listener.take() {
        retire_listener(s, l);
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        s.mixed_mesh = Default::default();
        s.desktop.take();
    }
    observe::close(None);
    observe::clear_history();
    // 电源键重连会直接复用这份配置。关闭活动流不足以丢弃空闲会话和旧网络的解析结果。
    if let Some(cfg) = &s.config {
        crate::dns::network_changed(cfg);
    }
    #[cfg(not(target_os = "android"))]
    stopped();
}

fn configure_listener(s: &mut State, raw: &V) -> io::Result<()> {
    if !s.listening {
        return Ok(());
    }
    let port = u16::try_from(raw["mixed-port"].as_u64().unwrap_or(0))
        .map_err(|_| invalid("invalid mixed-port"))?;
    if port == 0 {
        if let Some(l) = s.listener.take() {
            retire_listener(s, l);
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
            if let Some(old) = s.listener.replace(new) { retire_listener(s, old); }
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
    // 同标准库 / tokio 的 bind：Unix 上设 SO_REUSEADDR，停止时关掉的连接留下的 TIME_WAIT 不挡重新监听同一端口。
    // Windows 上这个选项意味着允许别的程序抢同一端口，不设（那里 TIME_WAIT 本来就不挡 bind）
    #[cfg(not(windows))]
    sock.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    if crate::linux_proxy::active() {crate::linux_proxy::mark(crate::socket::handle(&sock))?;}
    let reserved = crate::mesh_inbound::ListenerPort::reserve(address.port());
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
        task: RT.spawn(async move {
            let _reserved = reserved;
            ingress::listen(socket, updates).await
        }),
    })
}
/// 解析和编译配置：耗时，不需要 STATE 锁
struct Prepared {
    catalog: Catalog,
    cfg: Config,
    view: V,
}
fn prepare(home: &Path, raw: &V, selected: &V) -> io::Result<Prepared> {
    let catalog = Catalog::new(raw, home)?;
    catalog.load(Load::Cached);
    let (cfg, view) = compiled(raw, selected, &catalog)?;
    Ok(Prepared { catalog, cfg, view })
}
fn apply(s: &mut State, raw: V, selected: V) -> io::Result<()> {
    let prepared = prepare(s.home.as_deref().unwrap_or(Path::new("")), &raw, &selected)?;
    commit(s, raw, selected, prepared, false)
}
fn commit(s: &mut State, raw: V, selected: V, prepared: Prepared, close_previous: bool) -> io::Result<()> {
    let Prepared { catalog, mut cfg, view } = prepared;
    #[cfg(target_os = "linux")]
    let transparent = if s.listening { Some(s.transparent.prepare(&raw)?) } else { None };
    // 在发布配置之前决定归属。关闭策略关着时，下一次明确要求关闭仍要覆盖更早的流。
    if !close_previous {
        if let Some(previous) = &s.config {
            cfg.retired = previous.retired.clone();
        }
    }
    crate::socket::configure_keepalive(&raw);
    crate::fake_ip::configure_sets(
        &raw["dns"],
        &catalog.rules,
        s.home.as_deref(),
        raw["profile"]["store-fake-ip"].as_bool(),
    )?;
    // 换配置后 default-nameserver 可能变了，上游域名的引导解析结果作废
    crate::dns::clear_bootstrap();
    #[cfg(any(target_os="linux",windows))]
    {
        if let Some(home)=&s.home {for p in &mut cfg.proxies {if let Some(mesh)=p.tailscale.as_mut(){mesh.load_identity(home)?;}}}
    }
    let cfg = Arc::new(cfg);
    #[cfg(any(target_os = "linux", windows))]
    {
        let had_tun = s.desktop.is_some();
        if let Err(e) = crate::desktop::configure(&mut s.desktop, &raw, &cfg, s.listening, &RT) {
            // A failed first TUN leaves an already running mixed proxy usable.
            // Replacing an active adapter may have removed its routes.
            if had_tun && s.desktop.is_none() {
                stop_listeners(s);
            }
            return Err(e);
        }
    }
    if let Err(e) = configure_listener(s, &raw) {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(previous) = &s.config {
            if let Err(restore) = crate::desktop::configure(&mut s.desktop, &s.raw, previous, s.listening, &RT) {
                stop_listeners(s);
                return Err(io::Error::other(format!("{e}；恢复虚拟网卡失败：{restore}")));
            }
        }
        return Err(e);
    }
    #[cfg(target_os = "linux")]
    if let Some(pending) = transparent { s.transparent.install(pending); }
    #[cfg(any(target_os="linux", windows))] s.mixed_mesh.replace(&cfg, s.listening && s.desktop.is_none());
    observe::set_log_level(raw["log-level"].as_str().unwrap_or("warning"));
    observe::ledger::enabled(raw["traffic-ledger"]["enable"] != false);
    s.checks.update(&cfg,&catalog,&view);
    if let Some(old) = &s.config {
        cfg.groups.inherit(&old.groups, &cfg.renamed_from(old));
    }
    if let Some(old) = s.config.replace(cfg) {
        old.dns_cache.clear();
        // 所有可失败的步骤均已成功。新配置已发布，不能再全局关闭连接。
        if close_previous {
            observe::retire(&old);
        }
    }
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
    s.revision += 1;
    Ok(())
}
/// 切换代理组成员。配置在锁外编译，提交时只短暂持锁；以前整个编译过程都占着 STATE，
/// 期间流量、连接查询都要排队。
fn change_proxy(arg: &V) -> io::Result<V> {
    let g = string(arg, "group-name");
    let n = string(arg, "proxy-name");
    for _ in 0..3 {
        let (home, raw, selected, revision, unfix) = {
            let s = state();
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
            (s.home.clone().unwrap_or_default(), s.raw.clone(), selected, s.revision, unfix)
        };
        let prepared = prepare(&home, &raw, &selected)?;
        let mut s = state();
        if s.revision != revision {
            continue;
        }
        commit(&mut s, raw, selected, prepared, arg["close-previous"] == true)?;
        crate::event_log::record(if unfix {"代理组恢复自动选择"}else{"已手动选择代理组成员"},g);
        return Ok(json!(""));
    }
    Err(invalid("profile changed during proxy selection"))
}
/// 只统计代理流量（setState 的 only-statistics-proxy），流量查询不必为它去拿 STATE 锁
static ONLY_STATISTICS_PROXY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// 高频、不读 STATE 的查询：直接处理，不排在配置编译等长操作后面
fn stateless(m: &str, arg: &V, data: &V) -> Option<V> {
    Some(match m {
        "getCoreName" => json!(crate::DISPLAY_NAME),
        "getCoreVersion" => json!(kernel_version()),
        "getConnections" if arg["closed"] == true => text(observe::closed_connections()),
        "getConnections" if arg["counts"] == true => text(observe::connection_counts()),
        "getConnections" => text(observe::connections()),
        "closeConnections" | "resetConnections" if arg["networkChange"] != true => json!(observe::close(None)),
        "closeConnection" => json!(data
            .as_str()
            .and_then(|s| s.parse().ok())
            .is_some_and(|n| observe::close(Some(n)))),
        "getTotalTraffic" | "getTraffic" => text(observe::traffic(
            ONLY_STATISTICS_PROXY.load(Ordering::Relaxed),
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
        "meowCryptoBench" => text(crate::crypto_bench::run(arg["ms"].as_u64().unwrap_or(300))),
        _ => return None,
    })
}
static GENERATION: AtomicU64 = AtomicU64::new(1);
fn reapply(generation: u64) -> io::Result<()> {
    let mut s = state();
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
        let state = state();
        let home = state.home.clone().ok_or(invalid("内核尚未初始化"))?;
        let url = state.raw["geox-url"][resource.key()]
            .as_str()
            .ok_or(invalid("缺少地理库下载地址"))?;
        (home, url.to_owned())
    };
    let file = resource.download(&home, &url)?;
    let mut state = state();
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

#[cfg(any(target_os = "linux", windows))]
pub(super) fn desktop_disconnected(generation: u64) {
    let mut s = state();
    if s.desktop.as_ref().is_some_and(|tun| tun.generation == generation) {
        stop_listeners(&mut s);
    }
}

/// 手动测一个节点的延迟，失败 / 超时是 -1。单个（asyncTestDelay）与批量（delay_batch）共用
pub(crate) async fn test_delay(cfg: Arc<Config>, target: crate::config::Target, name: &str, url: &str, mode: &str, timeout: Duration) -> i64 {
    let mode = ingress::DelayMode::parse(mode, cfg.unified_delay);
    let measured = ingress::measure(cfg.clone(), target, url, mode, None, timeout).await;
    if let (Err(e), crate::config::Target::Proxy(i)) = (&measured, target) {
        crate::event_log::connection_failed(&cfg.proxies[i].name, &cfg.proxies[i].describe(), "测延迟", e);
    }
    let measured = measured.ok();
    // 手动测速成功的结果回写给自动组（测法、测试地址相同且没设期望状态码的），界面看到的延迟就是它们选节点依据的延迟。
    // 失败不回写：用户可能正好断着网点了「全部测速」
    if let Some(ms) = measured.filter(|_| mode == ingress::DelayMode::parse("", cfg.unified_delay)) {
        cfg.groups.record_delay(name, url, &[], Some(ms));
    }
    measured.map_or(-1, |v| v as i64)
}

fn load_profile(home: PathBuf, gen: u64, raw: V, arg: &V) -> io::Result<V> {
    let catalog = Catalog::new(&raw, &home)?;
    catalog.load(Load::Cached);
    missing_providers(&catalog, None);
    if catalog.iter().any(|p| p.uses_outbound()) {
        catalog.load(Load::Cached);
        let (bootstrap, _) = compiled(&raw, &arg["selected-map"], &catalog)?;
        missing_providers(&catalog, Some(Arc::new(bootstrap)));
    }
    let mut s = state();
    if s.generation != gen {
        return Err(invalid("profile changed during setup"));
    }
    apply(&mut s, raw, arg["selected-map"].clone())?;
    crate::delay_batch::cancel();
    if let Some(task) = s.refresh.take() {
        task.abort()
    }
    if catalog.iter().next().is_some() || s.config.as_ref().is_some_and(|c| c.groups.active()) {
        s.refresh = Some(RT.spawn(async move {
            loop {
                let current = {
                    let s = state();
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
    if observe::log_enabled("info") {
        observe::log("info", &format!("[配置] Rust 已加载配置 · {} 个节点 / {} 个代理组 / {} 条规则",
            rows(&s.view, "proxies").len(), rows(&s.view, "proxy-groups").len(), rows(&s.view, "rules").len()));
    }
    Ok(json!(""))
}

// Gateway already read and checked the requested -f file. Reuse that exact
// document rather than reopening home/config.yaml or allowing REST file reads.
#[cfg(all(target_os = "linux", feature = "gateway"))]
pub(crate) fn install_gateway(raw: V, selected: V) -> io::Result<()> {
    let (home, gen) = {
        let s = state();
        (s.home.clone().ok_or(invalid("core not initialized"))?, s.generation)
    };
    load_profile(home, gen, raw, &json!({"selected-map":selected})).map(|_| ())
}

pub(crate) fn dispatch(m: &str, data: &V) -> io::Result<V> {
    // abort() only requests cancellation. Join after releasing STATE: a TCP
    // accept or UDP receive may itself be waiting to read the active config.
    #[cfg(target_os = "linux")]
    if matches!(m, "startListener" | "stopListener" | "shutdown" | "setupConfig" | "updateConfig") {
        static LIFECYCLE: Mutex<()> = Mutex::new(());
        let _guard = LIFECYCLE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = dispatch_inner(m, data);
        let retired = std::mem::take(&mut state().transparent.retired);
        if !retired.is_empty() {
            RT.block_on(async { for task in retired { let _ = task.await; } });
        }
        return result;
    }
    dispatch_inner(m, data)
}
fn dispatch_inner(m: &str, data: &V) -> io::Result<V> {
    // Independent of the lifecycle lock, including while the broker awaits consent.
    #[cfg(any(windows, target_os = "linux"))]
    if m == "getDesktopRuntime" {
        let start = START.load(Ordering::Relaxed);
        return Ok(json!({"start": start, "tun": start != 0 && crate::desktop::active()}));
    }
    if m == "getRunTime" {
        let n = START.load(Ordering::Relaxed);
        return Ok(json!(if n == 0 { String::new() } else { n.to_string() }));
    }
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
    // 安卓电视用的联网动作，都不碰控制面的状态
    let tv = match m {
        "meowPanelRpc" => Some(RT.block_on(crate::panel_wire::rpc(&arg))),
        "meowPair" => Some(RT.block_on(crate::tv_pair::action(&arg))),
        "meowClock" => Some(RT.block_on(crate::clock::sync(&arg))),
        "meowDownload" => Some(crate::download::action(&arg)),
        "meowQr" => Some(crate::tv_pair::qr(string(&arg, "text"))),
        _ => None,
    };
    if let Some(result) = tv {
        return result.map(text);
    }
    if m == "meowPo0Report" {
        return Ok(text(RT.block_on(crate::firewall::report(&arg))));
    }
    if m == "meowPanelFirewallReport" {
        return Ok(text(RT.block_on(crate::firewall::report_panel(
            arg.as_str().unwrap_or_default(),
        ))));
    }
    // 测本机到入口的延迟要联网（每个入口至多 2 秒），在拿控制面的锁之前做
    if m == "meowRealtime" && arg["op"] == "probe" {
        return Ok(text(
            RT.block_on(crate::panel::probe(&arg)).unwrap_or_else(|e| json!({"error":e.to_string()})),
        ));
    }
    if m == "meowMkcloud" {
        return Ok(text(RT.block_on(crate::mkcloud::action(&arg))));
    }
    if m == "meowAkile" {
        return Ok(text(RT.block_on(crate::akile::action(&arg))?));
    }
    match m {
        "meowSpeedTestStart" => return Ok(json!(crate::speedtest::start(&arg))),
        "meowSpeedTestStatus" => return Ok(text(crate::speedtest::status())),
        "meowSpeedTestStop" => { crate::speedtest::stop(); return Ok(json!("")); }
        "meowDelayBatch" => {
            // 持着锁登记：换配置时要么一起取消掉，要么在新配置生效之后才开始
            let s = state();
            if s.config.is_none() {
                return Err(invalid("no active profile"));
            }
            crate::delay_batch::start(&arg);
            return Ok(json!(""));
        }
        "meowSpeedTestBoard" => return Ok(text(RT.block_on(crate::speedtest::board(&arg)))),
        _ => {}
    }
    if m == "asyncTestDelay" {
        let (cfg, target) = {
            let s = state();
            let cfg = s.config.clone().ok_or(invalid("no active profile"))?;
            let t = cfg
                .target(string(&arg, "proxy-name"))
                .ok_or(invalid("unknown node"))?;
            (cfg, t)
        };
        let (name, url) = (string(&arg, "proxy-name"), string(&arg, "test-url"));
        let delay = RT.block_on(test_delay(cfg, target, name, url, string(&arg, "mode"),
            Duration::from_millis(arg["timeout"].as_u64().unwrap_or(5000).clamp(100, 10000))));
        return Ok(text(
            json!({"name":arg["proxy-name"],"url":url,"value":delay}),
        ));
    }
    if m == "events" {
        return Ok(observe::events());
    }
    if let Some(output) = stateless(m, &arg, data) {
        return Ok(output);
    }
    if m == "changeProxy" {
        return change_proxy(&arg);
    }
    if m == "setupConfig" {
        let (home, gen) = {
            let mut s = state();
            let home = s.home.clone().ok_or(invalid("core not initialized"))?;
            s.generation = GENERATION.fetch_add(1, Ordering::Relaxed);
            (home, s.generation)
        };
        let raw = read(&home.join("config.yaml"), "")?;
        return load_profile(home, gen, raw, &arg);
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
            let s = state();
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
    #[cfg(windows)]
    if m == "closeConnections" && arg["networkChange"] == true {
        // Serialize refreshes without holding the lifecycle lock across PowerShell.
        // Ignore a late result if the user stopped or replaced this TUN meanwhile.
        static REFRESH: Mutex<()> = Mutex::new(());
        let _serial = REFRESH.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let generation = state().desktop.as_ref().map(|tun| tun.generation);
        if let Some(generation) = generation {
            let update = crate::desktop::NetworkUpdate::read();
            let s = state();
            if s.desktop.as_ref().is_some_and(|tun| tun.generation == generation) {
                update.apply();
            }
        }
    }
    let mut s = state();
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
            crate::runtime::set_low_memory(arg["low-memory"] == true);
            crate::geodata::set_home(&dir);
            crate::panel::home(&dir)?;
            crate::failure_log::load(&dir);
            crate::event_log::home(&dir);
            observe::ledger::home(&dir);
            s.home = Some(dir);
            json!(true)
        }
        "getIsInit" => json!(s.home.is_some()),
        "setState" => {
            ONLY_STATISTICS_PROXY.store(arg["only-statistics-proxy"] == true, Ordering::Relaxed);
            s.state = arg;
            json!(true)
        }
        "shutdown" => {
            crate::speedtest::stop();
            crate::delay_batch::cancel();
            if let Some(task) = s.refresh.take() {
                task.abort()
            }
            stop_listeners(&mut s);
            #[cfg(target_os = "linux")]
            let retired = std::mem::take(&mut s.transparent.retired);
            *s = State::default();
            #[cfg(target_os = "linux")]
            { s.transparent.retired = retired; }
            #[cfg(target_os = "android")]
            stopped();
            json!(true)
        }
        "getConfig" => {
            let home = s
                .home
                .as_ref()
                .ok_or(invalid("core not initialized"))?
                .canonicalize()?;
            if let Some(cfg) = arg.get("provider").filter(|v| v.is_object()) {
                let path = string(&arg, "path");
                let data = if path.is_empty() {
                    None
                } else {
                    let file = Path::new(path).canonicalize()?;
                    if !file.starts_with(&home) {
                        return Err(invalid("provider outside application directory"));
                    }
                    Some(fs::read(file)?)
                };
                let filter = crate::provider_nodes::Filter::new(cfg)?;
                let mut seen = std::collections::HashSet::new();
                let mut members = Vec::new();
                for mut node in crate::provider_nodes::decode(cfg, data.as_deref())?.declared {
                    let original = string(&node, "name").to_owned();
                    if seen.insert(original.clone()) && filter.accepts(&original, &node["type"]) {
                        crate::provider_nodes::apply_override(&mut node, &cfg["override"])?;
                        members.push(json!({"original":original,"config":node}));
                    }
                }
                return Ok(json!({"members":members}));
            }
            let p = Path::new(string(&arg, "path")).canonicalize()?;
            if !p.starts_with(&home) {
                return Err(invalid("profile outside application directory"));
            }
            read(&p, string(&arg, "age-secret-key"))?
        }
        "validateConfig" => {
            let data = plaintext(
                string(&arg, "data").as_bytes(),
                string(&arg, "age-secret-key"),
            )?;
            let mut raw = yaml(&data)?;
            // The client validates the original subscription before converting this
            // top-level node marker to dialer-proxy (or removing the node) at runtime.
            if arg["with-warnings"] == true {
                crate::profile_fields::remove_templates(&mut raw, &data);
                if let Some(nodes) = raw.get_mut("proxies").and_then(V::as_array_mut) {
                    for fields in nodes.iter_mut().filter_map(V::as_object_mut) {
                        fields.remove("_mmwx-mesh");
                    }
                }
                let catalog=Catalog::new(&raw,&crate::geodata::home())?;
                catalog.load(Load::Cached);
                let (_, mut view) = compiled(&raw, &V::Null, &catalog)?;
                let mut warnings = view["profile-warnings"].take();
                if let Some(items) = warnings.as_array_mut() {
                    crate::profile_fields::gateway_warnings(&raw, items);
                }
                text(warnings)
            } else {
                compile(&raw, &V::Null)?;
                json!("")
            }
        }
        "updateConfig" => {
            if s.config.is_some() {
                let mut raw = s.raw.clone();
                for k in [
                    "mode",
                    "mixed-port",
                    #[cfg(target_os = "linux")]
                    "tproxy-port",
                    #[cfg(target_os = "linux")]
                    "routing-mark",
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
                                // route-exclude-address 照单全收：App 送来的已经并进了配置里写的网段
                                if key=="route-address" && value.as_array().is_some_and(Vec::is_empty) && tun[key].is_array(){continue;}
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
            let raw = s.raw.clone();
            #[cfg(target_os = "linux")]
            let transparent = s.transparent.prepare(&raw)?;
            #[cfg(any(target_os = "linux", windows))]
            let cfg = s.config.clone().ok_or(invalid("no active profile"))?;
            #[cfg(any(target_os = "linux", windows))]
            if let Err(e) = crate::desktop::configure(&mut s.desktop, &raw, &cfg, true, &RT) {
                stop_listeners(&mut s);
                return Err(e);
            }
            s.listening = true;
            if let Err(e) = configure_listener(&mut s, &raw) {
                stop_listeners(&mut s);
                return Err(e);
            }
            #[cfg(any(target_os = "linux", windows))]
            {
                #[cfg(target_os = "linux")]
                s.transparent.install(transparent);
                let mixed = s.desktop.is_none();
                s.mixed_mesh.replace(&cfg, mixed);
            }
            // 安卓上通常由隧道报「已启动」；电视的本机代理模式没有隧道，由宿主说明
            if s.config.is_some() && (cfg!(not(target_os = "android")) || arg["standalone"] == true) {
                started()
            }
            json!(true)
        }
        "stopListener" => {
            stop_listeners(&mut s);
            #[cfg(target_os = "android")]
            if arg["standalone"] == true {
                stopped()
            }
            json!(true)
        }
        "getCurrentProfileName" => json!(string(&s.state, "current-profile-name")),
        "getAndroidVpnOptions" => {
            let v = &s.state["vpn-props"];
            text(
                json!({"enable":v["enable"].as_bool().unwrap_or(true),"accessControl":v.get("accessControl").cloned().unwrap_or(json!({"enable":false,"mode":"rejectSelected","acceptList":[],"rejectList":[]})),"allowBypass":v["allowBypass"].as_bool().unwrap_or(false),"systemProxy":v["systemProxy"].as_bool().unwrap_or(false),"ipv4Address":"198.51.100.1/30","ipv6Address":if s.raw["ipv6"].as_bool().unwrap_or(true){crate::ip_stack::ADDRESS6}else{""},"routeMode":if v["bypassPrivateRoute"]==true{"bypassPrivate"}else{"config"},"routeAddress":rows(&s.raw["tun"],"route-address"),"routeExcludeAddress":rows(&s.raw["tun"],"route-exclude-address"),"mtu":s.raw["tun"]["mtu"].as_u64().unwrap_or(4064).clamp(1280,65535),"dnsServerAddress":"192.0.0.53","bypassDomain":rows(&s.state,"bypass-domain"),"port":s.raw["mixed-port"].as_u64().unwrap_or(0),"dozeSuspend":v["dozeSuspend"].as_bool().unwrap_or(false)}),
            )
        }
        "closeConnections" if arg["networkChange"] == true => {
            if let Some(cfg)=&s.config {crate::dns::network_changed(cfg);}
            json!(observe::close_for_handover())
        },
        "subscriptionRefreshFailed" => {crate::event_log::record("订阅刷新失败", "");crate::failure_log::note("订阅刷新失败");json!(true)}
        "getCoreStatus" if arg["traffic-history"]==true => text(json!({"traffic":observe::ledger::history()?})),
        "getCoreStatus" if arg["events"]==true => text(json!({"events":crate::event_log::entries()?})),
        "getCoreStatus" => text(
            json!({"kernel":kernel_version(),"physical":memory(),"rules":rows(&s.raw,"rules").len(),"proxies":rows(&s.raw,"proxies").len(),"proxy-groups":rows(&s.raw,"proxy-groups").len(),"rule-providers":s.catalog.rules.len(),"proxy-providers":s.catalog.proxies.len(),"app-rss":match process_pss() {0=>process_rss(),pss=>pss},"udpQueueDrops":crate::udp::queue_drops(),"failureJournal":crate::failure_log::entries(),"profile-warnings":s.view["profile-warnings"]}),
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
            let status = s.config.clone().and_then(|cfg| {
                let index = cfg.proxies.iter().position(|p| p.name == string(&arg, "name"))?;
                let node = cfg.proxies[index].tailscale.as_ref()?;
                #[cfg(any(target_os = "linux", windows))]
                if s.listening && s.desktop.is_none() {
                    s.mixed_mesh.wake(&cfg, index);
                }
                Some(crate::tailscale::status(node))
            });
            text(json!({"status":status}))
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
/// 整个进程按共享折算后的占用（PSS）：和别的进程共用的页按比例摊。常驻内存（RSS）把系统框架、启动镜像、
/// 系统字体这些每个应用都映射的共享文件全算在自己头上，实测比 PSS 多出一百多 MB，拿去和别的客户端比不公平。
/// 读不到（非 Linux / Android）时返回 0。
fn process_pss() -> u64 {
    std::fs::read_to_string("/proc/self/smaps_rollup")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("Pss:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(0)
        * 1024
}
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
pub(crate) fn action(raw: &[u8]) -> String {
    let v: V = serde_json::from_slice(raw).unwrap_or_default();
    let m = string(&v, "method");
    install_panic_log();
    let ret = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch(m, &v["data"])))
        .unwrap_or_else(|_| Err(invalid("内核内部错误，详见日志")));
    let id = string(&v, "id");
    let (data, code) = match ret {
        Ok(v) => (v, 0),
        Err(e) => {
            if matches!(m, "initClash" | "setupConfig" | "updateConfig" | "startListener" | "stopListener") {
                observe::log("warning", &format!("[内核] {m} 失败 · {e}"));
            }
            (json!(e.to_string()), -1)
        }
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
/// 订阅内核事件：`port` 是 Dart ReceivePort 的原生端口号，`post` 是 NativeApi.postCObject。
/// 之后每条事件（日志、延迟结果、连接关闭等）作为一条 JSON 字符串直接投递到该端口。
/// `post` 传空指针取消订阅。
#[no_mangle]
pub unsafe extern "C" fn meow_subscribe(port: i64, post: Option<observe::subscriber::Post>) {
    let _ = std::panic::catch_unwind(|| observe::subscriber::set(post.map(|post| (port, post))));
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
#[path = "yaml_tests.rs"]
mod yaml_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{TcpListener, TcpStream},
    };

    #[test]
    fn damaged_panel_cache_does_not_prevent_cold_start() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let file = home.join("meowx-panel-state.json");
        // 有新格式文件时不能复活旧版曾经排队的请求或登录。
        let legacy = json!({"items":[{"key":"stale","at":i64::MAX}]});
        fs::write(home.join("realtime-pending.json"), legacy.to_string()).unwrap();
        for damaged in ["", r#"{"channels":["#, r#"{"entries":false}"#] {
            fs::write(&file, damaged).unwrap();
            dispatch("initClash", &json!({"home-dir":home})).unwrap();
            assert_eq!(dispatch("getIsInit", &V::Null).unwrap(), true);
            assert_eq!(fs::read_to_string(&file).unwrap(), damaged);
            let pending = crate::panel::action(&json!({"op":"pending"}), None).unwrap();
            assert_eq!(pending["items"], json!([]));
            crate::panel::action(&json!({"op":"configure","channels":[]}), None).unwrap();
            let _: V = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
            dispatch("shutdown", &V::Null).unwrap();
            // 模拟全新进程，不能命中同一路径的内存缓存。
            let other = tempfile::tempdir().unwrap();
            crate::panel::home(other.path()).unwrap();
        }
        crate::event_log::detach_test_home(home);
        observe::ledger::detach_test_home(home);
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert!(dispatch("initClash", &json!({"home-dir":home})).is_err());
        assert_eq!(dispatch("getIsInit", &V::Null).unwrap(), false);
    }

    #[test]
    fn reconnect_preserves_fake_addresses_but_forgets_old_destinations() {
        use crate::fake_ip;
        let _guard = crate::CONNECTION_TEST.lock().unwrap();
        let raw = json!({
            "dns": {"enhanced-mode":"fake-ip","fake-ip-range6":"fd00:1::/96"},
            "rules": ["MATCH,DIRECT"]
        });
        apply(&mut state(), raw, V::Null).unwrap();
        dispatch("startListener", &V::Null).unwrap();
        let name = "reconnect.example.test";
        let v4 = fake_ip::allocate(name).unwrap();
        let v6 = fake_ip::allocate6(name).unwrap();
        let ip4 = "192.0.2.21".parse().unwrap();
        let ip6 = "2001:db8::21".parse().unwrap();
        let epoch = crate::dns::network_epoch();
        fake_ip::set_real(v4, name, ip4, epoch);
        fake_ip::remember6(v6, name, ip6, epoch);
        dispatch("closeConnections", &V::Null).unwrap();
        assert_eq!(fake_ip::resolve(v4).unwrap().unwrap().1, Some(ip4));
        assert_eq!(fake_ip::resolve6(v6).unwrap().unwrap().1, Some(ip6));
        dispatch("stopListener", &V::Null).unwrap();
        dispatch("startListener", &V::Null).unwrap();
        fake_ip::set_real(v4, name, ip4, epoch);
        fake_ip::remember6(v6, name, ip6, epoch);
        let after = (fake_ip::resolve(v4).unwrap(), fake_ip::resolve6(v6).unwrap());
        dispatch("shutdown", &V::Null).unwrap();
        fake_ip::configure(&V::Null).unwrap();
        assert_eq!(after.0, Some((name.to_owned(), None)));
        assert_eq!(after.1, Some((name.to_owned(), None)));
    }

    #[test]
    fn subscription_validation_explains_inactive_gateway_settings() {
        let check = |raw: V| {
            let reply = dispatch("validateConfig", &json!({
                "data":raw.to_string(), "with-warnings":true,
            })).unwrap();
            serde_json::from_str::<Vec<V>>(reply.as_str().unwrap()).unwrap()
        };
        let warnings = check(json!({
            "tproxy-port":9888, "routing-mark":666,
            "dns":{"listen":"127.0.0.1:1054","enable":true},
            "external-controller":"0.0.0.0:9090", "secret":"fixture-only",
            "rules":["MATCH,DIRECT"]
        }));
        let unsupported: &[&str] = if cfg!(target_os = "linux") {
            &["external-controller"]
        } else {
            &["tproxy-port", "routing-mark", "dns.listen", "external-controller"]
        };
        assert_eq!(warnings.len(), unsupported.len());
        for &key in unsupported {
            assert!(warnings.iter().any(|w| w["code"] == "unsupported-key"
                && w["message"].as_str().unwrap().contains(key)));
        }
        assert!(!warnings.iter().any(|w| w.to_string().contains("fixture-only")));
        assert!(check(json!({
            "tproxy-port":0, "routing-mark":"0", "mixed-port":7890,
            "dns":{"enable":false,"listen":"0.0.0.0:1053"},
            "external-controller":"", "rules":["MATCH,DIRECT"]
        })).is_empty());
    }

    #[test]
    fn subscription_validation_recognizes_only_the_client_mesh_marker() {
        let mut raw = json!({
            "proxies":[{"name":"PO0 · 喵窝", "type":"socks5", "server":"127.0.0.1",
                "port":1080, "_mmwx-mesh":true, "future-hint":true}],
            "rules":["MATCH,DIRECT"]
        });
        let result = dispatch("validateConfig", &json!({"data":raw.to_string(),"with-warnings":true})).unwrap();
        let warnings: Vec<V> = serde_json::from_str(result.as_str().unwrap()).unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0]["node"], "PO0 · 喵窝");
        assert_eq!(warnings[0]["code"], "ignored-key");
        let message = warnings[0]["message"].as_str().unwrap();
        assert!(message.contains("future-hint"));
        assert!(!message.contains("_mmwx-mesh"));
        raw["proxies"][0]["future-opts"] = json!({});
        assert!(dispatch("validateConfig", &json!({"data":raw.to_string(),"with-warnings":true})).is_err());
    }

    /// 停止代理时内核先关掉手上的连接，这些连接在本机留 TIME_WAIT（Linux / 安卓约 60 秒）。没设 SO_REUSEADDR 时
    /// 这段时间里再绑同一端口会报「地址已被占用」，用户看到的是停了再开起不来、端口一直被占用（概率出现）
    #[test]
    fn listener_reopens_on_same_port_right_after_stop_with_closed_connections() {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let policy = Arc::new(ingress::Policy::parse(&json!({})).unwrap());
        let first = open_listener(address, policy.clone()).unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        first.task.abort();
        let _ = RT.block_on(first.task);
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = client.read(&mut [0u8; 1]);
        drop(client);
        std::thread::sleep(Duration::from_millis(200));
        let again = open_listener(address, policy).expect("停止后同一端口要能马上重开");
        again.task.abort();
    }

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
        assert_eq!(dispatch("getCoreName", &V::Null).unwrap(), "Trill");
        assert_eq!(
            dispatch("getCoreVersion", &V::Null).unwrap(),
            "meowx-core 0.0.1r"
        );
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = origin.local_addr().unwrap();
        let spare = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = spare.local_addr().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let group = "Acceptance";
        let raw = json!({"mode":"rule","mixed-port":proxy.port(),"proxy-groups":[{"name":group,"type":"select","proxies":["DIRECT","REJECT"]}],"rules":["MATCH,Acceptance"]});
        fs::write(tmp.join("config.yaml"), serde_json::to_vec(&raw).unwrap()).unwrap();
        let assets = crate::geodata::test_data_dir();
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
        // A bind failure must leave no latent listener for future config updates.
        assert!(dispatch("startListener", &V::Null).is_err());
        assert!(!state().listening);
        assert_eq!(dispatch("getRunTime", &V::Null).unwrap(), "");
        drop(spare);
        #[cfg(any(windows, target_os = "linux"))]
        {
            let mut s = state();
            s.raw["tun"] = json!({"enable":true,"route-address":["invalid-route"]});
            drop(s);
            assert!(dispatch("startListener", &V::Null).is_err());
            assert!(!state().listening);
            assert!(state().listener.is_none());
            assert!(TcpStream::connect(proxy).is_err());
            assert_eq!(dispatch("getDesktopRuntime", &V::Null).unwrap(), json!({"start":0,"tun":false}));
            state().raw["tun"] = json!({"enable":false});
        }
        dispatch("startListener", &V::Null).unwrap();
        #[cfg(any(windows, target_os = "linux"))]
        {
            // A rejected hot update keeps the working mixed bind and old profile.
            let other = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            let change = json!({"mixed-port":other.port(),"tun":{"enable":true,"route-address":["invalid-route"]}});
            assert!(dispatch("updateConfig", &change).is_err());
            assert_eq!(state().listener.as_ref().unwrap().address, proxy);
            assert!(state().listening);
        }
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
        // A proxy change queues an event on a separate writer. Shutdown alone
        // leaves that queue and the shared traffic ledger attached to this home.
        crate::event_log::detach_test_home(tmp);
        observe::ledger::detach_test_home(tmp);
        dir.close().unwrap();
    }
}

#[cfg(test)]
mod change_proxy_tests {
    use super::*;

    fn selected(group: &str) -> String {
        state().selected[group].as_str().unwrap_or("").to_owned()
    }

    /// 锁外编译的切换要生效；并发切换不同组时互不覆盖（修订号变了就基于最新状态重算）
    #[test]
    fn change_proxy_compiles_outside_lock_and_keeps_concurrent_selections() {
        let _g = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let node = |name: &str| json!({"name":name,"type":"socks5","server":"127.0.0.1","port":1080});
        let raw = json!({
            "proxies":[node("a"),node("b"),node("c"),node("d"),node("e"),node("f")],
            "proxy-groups":[
                {"name":"G1","type":"select","proxies":["a","b"]},
                {"name":"G2","type":"select","proxies":["c","d"]},
                {"name":"G3","type":"select","proxies":["e","f"]}],
            "rules":["MATCH,G1"]});
        {
            let mut s = state();
            s.home = Some(dir.path().to_owned());
            apply(&mut s, raw, json!({})).unwrap();
        }
        let before = state().revision;
        dispatch("changeProxy", &json!({"group-name":"G1","proxy-name":"b"})).unwrap();
        assert_eq!(selected("G1"), "b");
        assert!(dispatch("changeProxy", &json!({"group-name":"G1","proxy-name":"zzz"})).is_err());

        // 冲突三次才报错，而每次冲突都是因为另一个切换刚提交成功：三个并发切换各自最多冲突两次，必定都能成功。
        // 再多几个线程就可能有切换合理地报错，断言不能依赖它们
        let switches = [("G1", "a"), ("G2", "d"), ("G3", "f")];
        let threads = switches.map(|(group, member)| {
            std::thread::spawn(move || dispatch("changeProxy", &json!({"group-name":group,"proxy-name":member})))
        });
        for t in threads {
            t.join().unwrap().unwrap();
        }
        for (group, member) in switches {
            assert_eq!(selected(group), member);
        }
        assert!(state().revision > before);
        // 无锁快路径：持着 STATE 锁时流量查询照样返回
        let s = state();
        assert!(dispatch("getTraffic", &json!(null)).is_ok());
        drop(s);
        let mut s = state();
        *s = State::default();
    }
}

#[cfg(test)]
mod shared_config_tests {
    use super::*;

    /// 隧道配置与控制面的输入一致时共用同一个 Config；任何一项对不上都不共用
    #[test]
    fn tunnel_shares_the_control_config_only_when_inputs_match() {
        let _g = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let node = |name: &str| json!({"name":name,"type":"socks5","server":"127.0.0.1","port":1080});
        // 控制面读的 config.yaml：比隧道那份多出入站、外部控制器等键
        let control = json!({
            "mixed-port":7890,"allow-lan":false,"mode":"rule","ipv6":false,"unified-delay":true,"tcp-concurrent":true,
            "tun":{"enable":true,"stack":"system","disable-icmp-forwarding":false},
            "dns":{"enable":true,"nameserver":["223.5.5.5"]},
            "hosts":{},
            "proxies":[node("a"),node("b")],
            "proxy-groups":[{"name":"G","type":"select","proxies":["a","b"]}],
            "rules":["DOMAIN-SUFFIX,example.com,G","MATCH,DIRECT"]});
        let selected = json!({"G":"b"});
        // App 写隧道配置时的样子：只挑一部分键、省掉空的，再带上选中表和固定的 DNS 端口
        let tunnel = |edit: &dyn Fn(&mut V)| {
            let mut t = json!({"android-dns-port":10053,"tun":{"disable-icmp-forwarding":false},"selected-map":selected});
            for k in ["mode","proxies","proxy-groups","rules","dns","unified-delay","tcp-concurrent","ipv6"] {
                t[k] = control[k].clone();
            }
            edit(&mut t);
            serde_json::to_vec(&t).unwrap()
        };
        {
            let mut s = STATE.lock().unwrap_or_else(|e| e.into_inner());
            *s = State::default();
            s.home = Some(dir.path().to_owned());
            apply(&mut s, control.clone(), selected.clone()).unwrap();
        }
        let ours = config().unwrap();
        let shared = shared_config(&tunnel(&|_| {})).expect("identical inputs share one Config");
        assert!(Arc::ptr_eq(&shared, &ours));
        // 共用的这份与隧道自己解析出来的分流结果相同
        let private = Config::parse(&tunnel(&|_| {})).unwrap();
        let (src, dst) = ("10.0.0.1:40000".parse().unwrap(), "198.51.100.1:443".parse().unwrap());
        for host in ["www.example.com", "other.test"] {
            let pick = |c: &Config| {
                let d = c.decide_http(src, dst, false, host, None, false, true).unwrap();
                match d.target {
                    crate::config::Target::Proxy(i) => c.proxies[i].name.clone(),
                    crate::config::Target::Direct => "DIRECT".to_owned(),
                    _ => "other".to_owned(),
                }
            };
            assert_eq!(pick(&shared), pick(&private), "{host}");
        }
        assert_eq!(shared.tcp_concurrent, private.tcp_concurrent);
        // 对不上的情况
        for (why, edit) in [
            ("选中的节点不同", (&|t: &mut V| t["selected-map"]["G"] = json!("a")) as &dyn Fn(&mut V)),
            ("规则不同", &|t: &mut V| t["rules"] = json!(["MATCH,DIRECT"])),
            ("节点不同", &|t: &mut V| t["proxies"][0]["port"] = json!(1081)),
            ("ICMP 开关不同", &|t: &mut V| t["tun"]["disable-icmp-forwarding"] = json!(true)),
            ("DNS 端口不是约定值", &|t: &mut V| t["android-dns-port"] = json!(5353)),
            ("带了这里不认识的键", &|t: &mut V| t["something-new"] = json!(1)),
        ] {
            assert!(shared_config(&tunnel(edit)).is_none(), "{why}");
        }
        // 控制面有而隧道配置里没带的键（嗅探、全局指纹）会让两边编出不同的结果：不共用
        {
            let mut s = STATE.lock().unwrap_or_else(|e| e.into_inner());
            let mut with_sniffer = control.clone();
            with_sniffer["sniffer"] = json!({"enable":true,"sniff":{"TLS":{"ports":[443]}}});
            apply(&mut s, with_sniffer, selected.clone()).unwrap();
        }
        assert!(shared_config(&tunnel(&|_| {})).is_none());
        *STATE.lock().unwrap_or_else(|e| e.into_inner()) = State::default();
        assert!(shared_config(&tunnel(&|_| {})).is_none());
    }
}
