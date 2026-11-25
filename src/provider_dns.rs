use crate::providers::List;
use serde_json::Value;

fn servers(value: &Value) -> Vec<String> {
    if let Some(s) = value.as_str() {
        return vec![s.to_owned()];
    }
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

pub fn upstreams(dns: &Value, sets: &List, name: &str) -> Vec<String> {
    let host = name.trim_end_matches('.').to_ascii_lowercase();
    let mut best: Option<((usize, bool), &Value)> = None;
    if let Some(policies) = dns["nameserver-policy"].as_object() {
        for (key, value) in policies {
            if key.starts_with("geosite:") || key.starts_with("rule-set:") {
                if let Some((_, v)) = best {
                    return servers(v);
                }
                let hit = if let Some(tags) = key.strip_prefix("geosite:") {
                    tags.split(',')
                        .any(|t| crate::geodata::sites(t.trim()).is_ok_and(|s| s.matches(&host)))
                } else {
                    crate::fake_ip::matches(&host, key, sets)
                };
                if hit {
                    return servers(value);
                }
            } else {
                let pattern = key.to_ascii_lowercase();
                if crate::fake_ip::matches(&host, &pattern, sets) {
                    let score = (
                        pattern
                            .split('.')
                            .filter(|s| !s.is_empty() && *s != "*" && *s != "+")
                            .count(),
                        pattern == host,
                    );
                    if best.as_ref().is_none_or(|(s, _)| &score > s) {
                        best = Some((score, value))
                    }
                }
            }
        }
    }
    servers(best.map_or(&dns["nameserver"], |(_, v)| v))
}
