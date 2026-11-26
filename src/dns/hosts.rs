use crate::config::invalid;
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
};

#[derive(Debug)]
enum Entry {
    Addresses(Vec<IpAddr>),
    Alias(String),
}
#[derive(Debug, Default)]
pub struct Hosts {
    exact: HashMap<String, Entry>,
    children: HashMap<String, Entry>,
    suffix: HashMap<String, Entry>,
}
impl Hosts {
    pub fn new(raw: &Value, dns: &Value) -> io::Result<Self> {
        let mut hosts = Self::default();
        if dns["use-hosts"] == false {
            return Ok(hosts);
        }
        for (pattern, value) in raw.as_object().into_iter().flatten() {
            let key = pattern.trim_end_matches('.').to_ascii_lowercase();
            let (table, domain) = if let Some(d) = key.strip_prefix("+.") {
                (&mut hosts.suffix, d)
            } else if let Some(d) = key.strip_prefix("*.") {
                (&mut hosts.children, d)
            } else {
                (&mut hosts.exact, key.as_str())
            };
            if domain.is_empty() {
                return Err(invalid("empty hosts name"));
            }
            let err =
                || io::Error::other(format!("hosts.{pattern} 需要 IP 地址、IP 列表或域名别名"));
            let entry = if let Some(v) = value.as_str() {
                match v.parse() {
                    Ok(ip) => Entry::Addresses(vec![ip]),
                    Err(_) if crate::config::valid_server(v) => {
                        Entry::Alias(v.trim_end_matches('.').to_ascii_lowercase())
                    }
                    _ => return Err(err()),
                }
            } else {
                let mut ips = Vec::new();
                for item in value.as_array().ok_or_else(err)? {
                    ips.push(item.as_str().and_then(|s| s.parse().ok()).ok_or_else(err)?);
                }
                if ips.is_empty() {
                    return Err(err());
                }
                Entry::Addresses(ips)
            };
            table.insert(domain.to_owned(), entry);
        }
        // Walk each edge once, including wildcard matches, before publishing the new config.
        let mut checked = HashSet::new();
        for entry in hosts
            .exact
            .values()
            .chain(hosts.children.values())
            .chain(hosts.suffix.values())
        {
            if let Entry::Alias(first) = entry {
                let mut next = first.as_str();
                let mut chain = HashSet::new();
                while !checked.contains(next) {
                    if !chain.insert(next) {
                        return Err(io::Error::other(format!("hosts 域名别名循环引用：{next}")));
                    }
                    match hosts.entry(next) {
                        Some(Entry::Alias(target)) => next = target,
                        _ => break,
                    }
                }
                checked.extend(chain);
            }
        }
        Ok(hosts)
    }
    fn entry(&self, name: &str) -> Option<&Entry> {
        if let Some(v) = self.exact.get(name).or_else(|| self.suffix.get(name)) {
            return Some(v);
        }
        let (_, mut rest) = name.split_once('.')?;
        if let Some(v) = self.children.get(rest) {
            return Some(v);
        }
        loop {
            if let Some(v) = self.suffix.get(rest) {
                return Some(v);
            }
            rest = rest.split_once('.')?.1;
        }
    }
    fn resolved(&self, name: &str) -> Option<&Entry> {
        if self.exact.is_empty() && self.children.is_empty() && self.suffix.is_empty() {
            return None;
        }
        let mut entry = self.entry(&name.trim_end_matches('.').to_ascii_lowercase())?;
        while let Entry::Alias(next) = entry {
            match self.entry(next) {
                Some(v) => entry = v,
                None => break,
            }
        }
        Some(entry)
    }
    pub fn get(&self, name: &str) -> Option<&[IpAddr]> {
        match self.resolved(name)? {
            Entry::Addresses(v) => Some(v),
            _ => None,
        }
    }
    pub fn alias(&self, name: &str) -> Option<&str> {
        match self.resolved(name)? {
            Entry::Alias(v) => Some(v),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn aliases_and_pattern_precedence() {
        let h=Hosts::new(&json!({"+.test":"192.0.2.1","*.test":"192.0.2.2","exact.test":"2001:db8::1","nas.home":"exact.test","external.home":"origin.example"}), &Value::Null).unwrap();
        for (name, ip) in [
            ("a.test", "192.0.2.2"),
            ("test", "192.0.2.1"),
            ("b.a.test", "192.0.2.1"),
            ("NAS.Home.", "2001:db8::1"),
        ] {
            assert_eq!(h.get(name).unwrap(), &[ip.parse::<IpAddr>().unwrap()]);
        }
        assert_eq!(h.alias("external.home"), Some("origin.example"));
        assert!(Hosts::new(
            &json!({"+.test":"alias.home","alias.home":"sub.test"}),
            &Value::Null
        )
        .is_err());
    }
}
