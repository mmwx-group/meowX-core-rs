use crate::config::invalid;
use ipnet::Ipv4Net;
use serde_json::Value;
use std::{
    collections::HashMap,
    io,
    net::Ipv4Addr,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

struct Record {
    host: String,
    real: Ipv4Addr,
    until: Instant,
}
#[derive(Default)]
struct Cache {
    range: Option<Ipv4Net>,
    filter: Vec<String>,
    whitelist: bool,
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
fn options(dns: &Value) -> io::Result<(Option<Ipv4Net>, Vec<String>, bool)> {
    if dns["enhanced-mode"] != "fake-ip" {
        return Ok((None, vec![], false));
    }
    let range = dns["fake-ip-range"]
        .as_str()
        .unwrap_or("198.18.0.1/16")
        .parse::<Ipv4Net>()
        .map_err(|_| invalid("invalid fake-ip IPv4 range"))?
        .trunc();
    if range.prefix_len() > 29 {
        return Err(invalid("fake-ip range is too small"));
    }
    let whitelist = match dns["fake-ip-filter-mode"].as_str().unwrap_or("blacklist") {
        "whitelist" => true,
        "blacklist" => false,
        _ => return Err(invalid("unknown fake-ip filter mode")),
    };
    let mut filter = vec![];
    for p in dns["fake-ip-filter"].as_array().into_iter().flatten() {
        let s = p.as_str().ok_or(invalid("invalid fake-ip filter"))?;
        if let Some(group) = s.strip_prefix("geosite:") {
            crate::geodata::sites(group)?;
        } else if !s.starts_with("rule-set:") && (s.contains(':') || s.contains(',')) {
            return Err(invalid("unsupported fake-ip filter rule"));
        }
        filter.push(if s.starts_with("rule-set:") {
            s.to_owned()
        } else {
            s.to_ascii_lowercase()
        });
    }
    Ok((Some(range), filter, whitelist))
}
pub fn validate(dns: &Value) -> io::Result<()> {
    options(dns).map(|_| ())
}
#[cfg(test)]
pub fn configure(dns: &Value) -> io::Result<()> {
    configure_sets(dns, &Default::default())
}
pub fn configure_sets(dns: &Value, sets: &crate::providers::List) -> io::Result<()> {
    let (range, filter, whitelist) = options(dns)?;
    let mut c = CACHE.lock().unwrap();
    if (c.range, &c.filter, c.whitelist) != (range, &filter, whitelist) {
        *c = Cache {
            range,
            filter,
            whitelist,
            ..Cache::default()
        };
    }
    c.sets = sets.clone();
    Ok(())
}
pub fn clear() {
    let mut c = CACHE.lock().unwrap();
    c.entries.clear();
    c.by_host.clear();
}
pub fn resolve(ip: Ipv4Addr) -> io::Result<Option<(String, Ipv4Addr)>> {
    let c = CACHE.lock().unwrap();
    if !c.range.is_some_and(|n| n.contains(&ip)) {
        return Ok(None);
    }
    c.entries
        .get(&ip)
        .filter(|r| r.until > Instant::now())
        .map(|r| Some((r.host.clone(), r.real)))
        .ok_or(invalid("unknown or expired fake IP"))
}
pub fn map(host: &str, real: Ipv4Addr, ttl: u32) -> io::Result<Option<Ipv4Addr>> {
    let mut c = CACHE.lock().unwrap();
    let Some(range) = c.range else {
        return Ok(None);
    };
    if c.filter.iter().any(|p| matches(host, p, &c.sets)) != c.whitelist {
        return Ok(None);
    }
    if ttl == 0 {
        return Ok(None);
    }
    let now = Instant::now();
    if let Some(ip) = c.by_host.get(host).copied() {
        if let Some(v) = c.entries.get_mut(&ip) {
            v.real = real;
            v.until = now + Duration::from_secs(ttl.min(3600).into());
            return Ok(Some(ip));
        }
    }
    if c.entries.len() >= 16384 {
        c.entries.retain(|_, r| r.until > now);
        let Cache {
            by_host, entries, ..
        } = &mut *c;
        by_host.retain(|_, ip| entries.contains_key(ip));
        if entries.len() >= 16384 {
            return Err(invalid("fake-ip cache full"));
        }
    }
    let size = u32::from(range.broadcast()) - u32::from(range.network()) - 2;
    for _ in 0..=c.entries.len() {
        c.cursor = (c.cursor % size) + 1;
        let ip = Ipv4Addr::from(u32::from(range.network()) + 1 + c.cursor);
        if c.entries.get(&ip).is_some_and(|v| v.until > now) {
            continue;
        }
        if let Some(old) = c.entries.remove(&ip) {
            c.by_host.remove(&old.host);
        }
        c.by_host.insert(host.to_owned(), ip);
        c.entries.insert(
            ip,
            Record {
                host: host.to_owned(),
                real,
                until: now + Duration::from_secs(ttl.min(3600).into()),
            },
        );
        return Ok(Some(ip));
    }
    Err(invalid("fake-ip range exhausted"))
}
