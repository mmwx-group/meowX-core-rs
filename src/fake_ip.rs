mod store;
use ipnet::Ipv4Net;
use serde_json::Value;
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{LazyLock, Mutex},
};

use crate::config::invalid;

/// 池里一个假地址对应的域名。`real` 是之后按需解析到的真实地址：fake-ip 应答时不问上游（同 iOS 内核 / mihomo），
/// 只有分流需要 IP（IP 类规则、直连拨号）时才解析，解析到了记在这里供后续连接复用
struct Record {
    host: String,
    real: Option<Ipv4Addr>,
    real6: Option<std::net::Ipv6Addr>,
}

/// 环的容量上限（同一时间最多这么多个域名有假地址）。超出时按分配顺序覆盖最旧的那个（同 iOS FakeIPPool 的环）
const CAPACITY: u32 = 16384;

#[derive(Default)]
struct Cache {
    automatic: bool,
    range: Option<Ipv4Net>,
    range6: Option<ipnet::Ipv6Net>,
    filter: Vec<String>,
    whitelist: bool,
    rules: Option<Vec<(crate::ruleset::Test, bool)>>,
    home: Option<std::path::PathBuf>,
    path: Option<std::path::PathBuf>,
    revision: u64,
    saved: u64,
    sets: crate::providers::List,
    cursor: u32,
    entries: HashMap<Ipv4Addr, Record>,
    by_host: HashMap<String, Ipv4Addr>,
}
static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);
pub fn matches(host: &str, pattern: &str, sets: &crate::providers::List) -> bool {
    if let Some(names) = pattern.strip_prefix("rule-set:") {
        return names
            .split(',')
            .filter_map(|n| sets.get(n.trim()))
            .any(|p| p.domain_matches(host));
    }
    if let Some(sub) = pattern.strip_prefix(".") {
        return host.strip_suffix(sub).is_some_and(|s| s.ends_with('.'));
    }
    if pattern == "*" {
        return true;
    }
    if let Some(tag) = pattern.strip_prefix("geosite:") {
        return crate::geodata::sites(tag).is_ok_and(|s| s.matches(host));
    }
    let suffix = pattern.strip_prefix("+.");
    let p: Vec<_> = suffix.unwrap_or(pattern).split('.').collect();
    let h: Vec<_> = host.split('.').collect();
    h.len() >= p.len()
        && (suffix.is_some() || h.len() == p.len())
        && h.iter()
            .rev()
            .zip(p.iter().rev())
            .all(|(h, p)| *p == "*" || h.eq_ignore_ascii_case(p))
}

fn warn(message: &str) {
    crate::observe::log("warning", message);
}

/// 读 dns 段里 fake-ip 相关的写法。认不出的只告警并跳过那一项，不让整份配置载入失败（同 iOS：range 写错就不建池，
/// 其余照常）：range 写错或太小 = 不开 fake-ip；filter-mode 认不出按 blacklist；filter 条目认不出 / geosite 类别不存在就跳过
fn options(dns: &Value) -> (Option<Ipv4Net>, Vec<String>, bool) {
    if dns["enhanced-mode"] != "fake-ip" && !dns["response-rules"].as_array().is_some_and(|rules|rules.iter().any(|r|r["action"]=="fake-ip")) {
        return (None, vec![], false);
    }
    let range = match dns["fake-ip-range"]
        .as_str()
        .unwrap_or("198.18.0.1/16")
        .parse::<Ipv4Net>()
    {
        Ok(net) if net.prefix_len() <= 29 => Some(net.trunc()),
        _ => {
            warn("fake-ip-range 写法无效或网段太小，不启用 fake-ip");
            None
        }
    };
    let whitelist = match dns["fake-ip-filter-mode"].as_str().unwrap_or("blacklist") {
        "whitelist" | "white-list" => true,
        "rule" => return (range, Vec::new(), false),
        "blacklist" | "black-list" => false,
        other => {
            warn(&format!(
                "不认识的 fake-ip-filter-mode「{other}」，按 blacklist 处理"
            ));
            false
        }
    };
    let mut filter = vec![];
    for p in dns["fake-ip-filter"].as_array().into_iter().flatten() {
        let Some(s) = p.as_str() else {
            warn("fake-ip-filter 里有不是字符串的条目，已跳过");
            continue;
        };
        if let Some(group) = s.strip_prefix("geosite:") {
            if crate::geodata::sites(group).is_err() {
                warn(&format!(
                    "fake-ip-filter 的 {s} 找不到这个 geosite 类别，已跳过"
                ));
                continue;
            }
        } else if !s.starts_with("rule-set:") && (s.contains(':') || s.contains(',')) {
            warn(&format!("不支持的 fake-ip-filter 条目 {s}，已跳过"));
            continue;
        }
        filter.push(if s.starts_with("rule-set:") {
            s.to_owned()
        } else {
            s.to_ascii_lowercase()
        });
    }
    (range, filter, whitelist)
}
type DomainRules = Vec<(crate::ruleset::Test, bool)>;

pub(crate) fn rule_filter(
    dns: &Value,
    sets: &crate::providers::List,
) -> io::Result<Option<DomainRules>> {
    if dns["enhanced-mode"] != "fake-ip" || dns["fake-ip-filter-mode"] != "rule" {
        return Ok(None);
    }
    let mut rules = Vec::new();
    if !dns["fake-ip-filter"].is_null() && !dns["fake-ip-filter"].is_array() {
        return Err(invalid("fake-ip-filter must be a list"));
    }
    for entry in dns["fake-ip-filter"].as_array().into_iter().flatten() {
        let (predicate, action) = entry
            .as_str()
            .and_then(|v| v.rsplit_once(','))
            .ok_or(invalid("fake-ip filter rule requires an action"))?;
        let fake = match action.trim().to_ascii_lowercase().as_str() {
            "fake-ip" => true,
            "real-ip" => false,
            _ => return Err(invalid("unknown fake-ip filter action")),
        };
        let (kind, value) = predicate
            .trim()
            .split_once(',')
            .unwrap_or((predicate.trim(), ""));
        let predicate = match kind.trim().to_ascii_uppercase().as_str() {
            "MATCH" if value.is_empty() => crate::ruleset::Test::Always,
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "DOMAIN-REGEX"
            | "GEOSITE" | "RULE-SET"
                if !value.trim().is_empty() =>
            {
                crate::ruleset::Test::parse_with(predicate.trim(), sets, 0)?
            }
            _ => return Err(invalid("invalid domain predicate in fake-ip filter rule")),
        };
        rules.push((predicate, fake));
    }
    Ok(Some(rules))
}

#[cfg(test)]
pub fn configure(dns: &Value) -> io::Result<()> {
    configure_sets(dns, &Default::default(), None, None)
}
pub fn configure_sets(
    dns: &Value,
    sets: &crate::providers::List,
    home: Option<&std::path::Path>,
    persist: Option<bool>,
) -> io::Result<()> {
    let rules = rule_filter(dns, sets)?;
    let (range, filter, whitelist) = options(dns);
    let range6 = if range.is_some() {
        dns.get("fake-ip-range6")
            .map(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<ipnet::Ipv6Net>().ok())
                    .filter(|n| n.prefix_len() <= 123)
                    .map(|n| n.trunc())
                    .ok_or(invalid("invalid IPv6 fake-ip range"))
            })
            .transpose()?
    } else {
        None
    };
    let file = home.map(|d| d.join("fake-ip-v1.json"));
    let path = file
        .clone()
        .filter(|_| range.is_some() && persist == Some(true));
    let _writer = store::WRITER.lock().unwrap();
    let mut c = CACHE.lock().unwrap();
    let same_pool = c.range == range && c.range6 == range6 && c.home.as_deref() == home;
    let remove = file
        .as_deref()
        .filter(|_| persist == Some(false) && range.is_some());
    if !same_pool || c.path != path {
        if remove.is_none() || remove != c.path.as_deref() {
            store::save_before_replace(&mut c)?;
        }
        if !same_pool {
            *c = Cache::default();
        }
        c.range = range;
        c.range6 = range6;
        c.home = home.map(std::path::Path::to_owned);
        c.path = path;
        if c.path.is_some() {
            if c.entries.is_empty() {
                store::restore(&mut c);
            } else {
                store::changed(&mut c);
            }
        }
    }
    if let Some(disabled_file) = remove {
        match std::fs::remove_file(disabled_file) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    c.rules = rules;
    c.automatic=dns["enhanced-mode"]=="fake-ip";
    c.filter = filter;
    c.whitelist = whitelist;
    c.sets = sets.clone();
    Ok(())
}
pub fn clear() {
    let mut c = CACHE.lock().unwrap();
    c.entries.clear();
    c.by_host.clear();
    c.cursor = 0;
    store::changed(&mut c);
    drop(c);
    flush();
}

pub fn flush() {
    if let Err(error) = store::flush() {
        warn(&format!("保存 Fake-IP 映射失败：{error}"));
    }
}

fn faked(c: &Cache, host: &str) -> bool {
    if !c.automatic || c.range.is_none() || host.is_empty() {
        return false;
    }
    if let Some(rules) = &c.rules {
        let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into();
        let normalized = host.trim_end_matches('.').to_ascii_lowercase();
        let flow = crate::ruleset::Flow {
            src: addr,
            dst: addr,
            original_ip: false,
            udp: true,
            host: &normalized,
            http: None,
        };
        return rules
            .iter()
            .find(|(rule, _)| match rule {
                crate::ruleset::Test::Provider(p) => p.domain_matches(&normalized),
                other => other.matches(&flow),
            })
            .map_or(true, |(_, fake)| *fake);
    }
    c.filter.iter().any(|p| matches(host, p, &c.sets)) == c.whitelist
}

/// 这个域名在 fake-ip 模式下该不该给假地址（开着 fake-ip 且不被 filter 排除）
pub fn wants(host: &str) -> bool {
    faked(&CACHE.lock().unwrap(), host)
}

/// 假地址 → (域名, 已解析到的真实地址)。不在池网段里回 Ok(None)；在网段里却没有记录（被环覆盖了、或进程重启过）回错误
pub fn resolve(ip: Ipv4Addr) -> io::Result<Option<(String, Option<Ipv4Addr>)>> {
    let c = CACHE.lock().unwrap();
    if !c.range.is_some_and(|n| n.contains(&ip)) {
        return Ok(None);
    }
    c.entries
        .get(&ip)
        .map(|r| Some((r.host.clone(), r.real)))
        .ok_or(invalid("unknown fake IP"))
}

/// 记下按需解析到的真实地址（同一个假地址之后的连接直接用）
pub fn set_real(fake: Ipv4Addr, host: &str, real: Ipv4Addr, network: u64) {
    let mut c = CACHE.lock().unwrap();
    // 解析过程中可能已切网或覆盖了这个槽。不能把迟到的结果写入刚清空的新缓存。
    if network != crate::dns::network_epoch() { return; }
    if let Some(r) = c.entries.get_mut(&fake).filter(|r| r.host == host) {
        r.real = Some(real);
    }
}

fn slots(c: &Cache, range: Ipv4Net) -> u32 {
    let size = u32::from(range.broadcast()) - u32::from(range.network()) - 2;
    let limit6 = c.range6.map_or(CAPACITY, |net| {
        let bits = (128 - net.prefix_len()).min(16);
        ((1u32 << bits) - 16).min(CAPACITY)
    });
    size.min(limit6).max(1)
}

fn assign(c: &mut Cache, host: &str, real: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    let range = c.range?;
    if let Some(ip) = c.by_host.get(host).copied() {
        if let Some(r) = c.entries.get_mut(&ip) {
            if real.is_some() {
                r.real = real;
            }
            return Some(ip);
        }
    }
    let slots = slots(c, range);
    c.cursor = (c.cursor % slots) + 1;
    let ip = Ipv4Addr::from(u32::from(range.network()) + 1 + c.cursor);
    // 环：这个位置原来的域名被挤掉（最旧的那个），不回空应答、不报「池满」
    if let Some(old) = c.entries.remove(&ip) {
        c.by_host.remove(&old.host);
    }
    c.by_host.insert(host.to_owned(), ip);
    c.entries.insert(
        ip,
        Record {
            host: host.to_owned(),
            real6: None,
            real,
        },
    );
    store::changed(c);
    Some(ip)
}

/// fake-ip 立即应答：给这个域名一个假地址（已有就复用），不问上游。不该给假地址时回 None
pub fn allocate(host: &str) -> Option<Ipv4Addr> {allocate_v4(host,false)}
pub fn allocate_v4(host:&str,forced:bool)->Option<Ipv4Addr>{
    let mut c = CACHE.lock().unwrap();
    if !forced && !faked(&c, host) {
        return None;
    }
    assign(&mut c, host, None)
}

/// 已经拿到真实地址（hosts、上游应答）时给假地址并记下真实地址。不该给假地址时回 None。`_ttl` 不再决定假地址的寿命
/// （以前按上游 TTL 过期，过期后 App 拿旧假地址连就被拒），只为兼容调用处保留
pub fn map(host: &str, real: Ipv4Addr, _ttl: u32) -> io::Result<Option<Ipv4Addr>> {
    let mut c = CACHE.lock().unwrap();
    if !faked(&c, host) {
        return Ok(None);
    }
    Ok(assign(&mut c, host, Some(real)))
}

/// A and AAAA share the same bounded slots, so eviction removes both aliases together.
pub fn allocate6(host: &str) -> Option<std::net::Ipv6Addr> {allocate_v6(host,false)}
pub fn allocate_v6(host:&str,forced:bool)->Option<std::net::Ipv6Addr>{
    let mut c = CACHE.lock().unwrap();
    let range = c.range6?;
    if !forced && !faked(&c, host) {
        return None;
    }
    let base = u32::from(c.range?.network());
    let slot = u32::from(assign(&mut c, host, None)?) - base - 2;
    Some(std::net::Ipv6Addr::from(
        u128::from(range.network()) + 16 + u128::from(slot),
    ))
}
fn slot6(c: &Cache, ip: std::net::Ipv6Addr) -> io::Result<Option<Ipv4Addr>> {
    let Some(range) = c.range6.filter(|n| n.contains(&ip)) else {
        return Ok(None);
    };
    let offset = u128::from(ip) - u128::from(range.network());
    if offset < 16 {
        return Ok(None);
    }
    let n = u32::try_from(offset - 16)
        .ok()
        .filter(|&n| n < CAPACITY)
        .ok_or(invalid("unknown IPv6 fake IP"))?;
    let base = c.range.ok_or(invalid("missing fake IPv4 pool"))?.network();
    Ok(Some(Ipv4Addr::from(
        u32::from(base)
            .checked_add(n + 2)
            .ok_or(invalid("unknown IPv6 fake IP"))?,
    )))
}
pub fn resolve6(
    ip: std::net::Ipv6Addr,
) -> io::Result<Option<(String, Option<std::net::Ipv6Addr>)>> {
    let c = CACHE.lock().unwrap();
    let Some(slot) = slot6(&c, ip)? else {
        return Ok(None);
    };
    let record = c
        .entries
        .get(&slot)
        .ok_or(invalid("unknown IPv6 fake IP"))?;
    Ok(Some((record.host.clone(), record.real6)))
}
pub fn remember6(fake: std::net::Ipv6Addr, host: &str, real: std::net::Ipv6Addr, network: u64) {
    let mut c = CACHE.lock().unwrap();
    if network != crate::dns::network_epoch() { return; }
    if let Ok(Some(slot)) = slot6(&c, fake) {
        if let Some(r) = c.entries.get_mut(&slot).filter(|r| r.host == host) {
            r.real6 = Some(real);
        }
    }
}
pub fn clear_real() {
    let mut c = CACHE.lock().unwrap();
    for r in c.entries.values_mut() {
        r.real = None;
        r.real6 = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_answers_without_upstream_and_keeps_mapping() {
        // fake_ip 的状态是进程级的，和别的测试共用一把锁串行
        let _g = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        configure(&serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16","fake-ip-filter":["+.lan"]}))
            .unwrap();
        let ip = allocate("www.example.com").unwrap();
        assert!("198.18.0.0/16".parse::<Ipv4Net>().unwrap().contains(&ip));
        // 同一个域名复用同一个假地址；没有真实地址
        assert_eq!(allocate("www.example.com"), Some(ip));
        assert_eq!(
            resolve(ip).unwrap(),
            Some(("www.example.com".to_owned(), None))
        );
        // filter 里的域名不给假地址
        assert_eq!(allocate("printer.lan"), None);
        assert!(!wants("printer.lan"));
        // 按需解析到真实地址后记下
        set_real(ip, "www.example.com", Ipv4Addr::new(192, 0, 2, 1), crate::dns::network_epoch());
        assert_eq!(
            resolve(ip).unwrap(),
            Some((
                "www.example.com".to_owned(),
                Some(Ipv4Addr::new(192, 0, 2, 1))
            ))
        );
        // 不在网段里的地址不归 fake-ip 管
        assert_eq!(resolve(Ipv4Addr::new(8, 8, 8, 8)).unwrap(), None);
        configure(&serde_json::Value::Null).unwrap();
    }

    #[test]
    fn rule_filters_keep_order_and_default_to_fake() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dns = serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range6":"fd00:1::/96",
            "fake-ip-filter-mode":"rule","fake-ip-filter":["DOMAIN,named.lan,fake-ip","DOMAIN-SUFFIX,lan,real-ip"]});
        configure(&dns).unwrap();
        assert!(allocate("named.lan").is_some());
        assert!(allocate6("named.lan").is_some());
        assert!(allocate("nas.lan").is_none());
        assert!(allocate6("nas.lan").is_none());
        assert!(allocate("elsewhere.test").is_some());
        let mut invalid = dns;
        invalid["fake-ip-filter"] = serde_json::json!(["MATCH,typo"]);
        assert!(configure(&invalid).is_err());
        assert!(allocate("nas.lan").is_none());
        configure(&Value::Null).unwrap();
    }

    #[test]
    fn snapshot_recovers_dual_stack_aliases_and_honors_flush() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let dns = serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range6":"fd00:1::/96"});
        configure(&Value::Null).unwrap();
        configure_sets(&dns, &Default::default(), Some(dir.path()), Some(true)).unwrap();
        let first = allocate("first.test").unwrap();
        let v6 = allocate6("first.test").unwrap();
        set_real(first, "first.test", "192.0.2.1".parse().unwrap(), crate::dns::network_epoch());
        let second = allocate("second.test").unwrap();
        configure(&Value::Null).unwrap();
        configure_sets(&dns, &Default::default(), Some(dir.path()), Some(true)).unwrap();
        assert_eq!(
            resolve(first).unwrap().unwrap(),
            ("first.test".to_owned(), None)
        );
        assert_eq!(
            resolve6(v6).unwrap().unwrap(),
            ("first.test".to_owned(), None)
        );
        assert_ne!(allocate("third.test").unwrap(), second);
        clear();
        configure(&Value::Null).unwrap();
        configure_sets(&dns, &Default::default(), Some(dir.path()), Some(true)).unwrap();
        assert!(resolve(first).is_err());
        configure(&Value::Null).unwrap();
    }

    #[test]
    fn ring_overwrites_oldest_instead_of_failing() {
        // fake_ip 的状态是进程级的，和别的测试共用一把锁串行
        let _g = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // /29 去掉网络号、网关（.1）与广播只剩 5 个地址：第 6 个域名把最早的挤掉，而不是报「池满」不回包
        configure(&serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range":"10.250.0.0/29"}))
            .unwrap();
        clear();
        let first = allocate("a0.test").unwrap();
        let ips: Vec<_> = (1..5)
            .map(|i| allocate(&format!("a{i}.test")).unwrap())
            .collect();
        assert!(!ips.contains(&first));
        let sixth = allocate("a5.test").unwrap();
        assert_eq!(sixth, first);
        assert_eq!(resolve(first).unwrap(), Some(("a5.test".to_owned(), None)));
        // 映射不按时间过期：没被挤掉的还在
        assert_eq!(resolve(ips[3]).unwrap().unwrap().0, "a4.test");
        configure(&serde_json::Value::Null).unwrap();
    }

    #[test]
    fn bad_dns_options_are_skipped_not_fatal() {
        // fake_ip 的状态是进程级的，和别的测试共用一把锁串行
        let _g = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dns = serde_json::json!({
            "enhanced-mode":"fake-ip",
            "fake-ip-filter-mode":"unknown",
            "fake-ip-filter":["+.lan", "DOMAIN,bad.example", 3, "geosite:no-such-category-xyz"]
        });
        assert!(rule_filter(&dns, &Default::default()).is_ok());
        let (range, filter, whitelist) = options(&dns);
        assert!(range.is_some());
        assert!(!whitelist);
        assert_eq!(filter, vec!["+.lan".to_owned()]);
        // range 写错：不开 fake-ip，但不报错
        let (range, _, _) =
            options(&serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range":"oops"}));
        assert!(range.is_none());
        let (range, _, _) =
            options(&serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range":"10.0.0.0/30"}));
        assert!(range.is_none());
    }
}
