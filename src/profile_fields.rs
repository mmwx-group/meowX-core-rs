use serde_json::{json, Value};

struct Section(&'static str, &'static str);
const TOP: Section = Section("顶层", "name traffic-ledger mode proxies proxy-groups proxy-providers rule-providers rules sub-rules priority-rules hosts dns tun sniffer ipv6 tls authentication skip-auth-prefixes lan-allowed-ips lan-disallowed-ips allow-lan bind-address mixed-port port socks-port redir-port tproxy-port log-level profile geodata-mode geodata-loader geox-url geo-auto-update geo-update-interval find-process-mode global-client-fingerprint global-ua unified-delay keep-alive-interval keep-alive-idle disable-keep-alive tcp-concurrent interface-name routing-mark external-controller external-controller-cors external-ui external-ui-url external-ui-name secret listeners ntp experimental global-allow-insecure selected-map android-dns-port disabled-nodes direct-nodes");
const DNS: Section = Section("dns","enable ipv6 listen use-hosts use-system-hosts default-nameserver nameserver fallback fallback-filter fallback-lazy-query nameserver-policy proxy-server-nameserver direct-nameserver enhanced-mode fake-ip-range fake-ip-range6 fake-ip-filter fake-ip-filter-mode prefer-h3 respect-rules response-rules cache-algorithm cache-max-size ipv6-timeout direct-nameserver-follow-policy proxy-server-nameserver-policy");
const TUN: Section = Section("tun","enable device stack mtu auto-route auto-detect-interface strict-route dns-hijack route-address route-exclude-address route-address-set route-exclude-address-set inet4-route-address inet6-route-address inet4-address inet6-address include-interface exclude-interface include-package exclude-package include-uid exclude-uid gso gso-max-size udp-timeout auto-redirect endpoint-independent-nat disable-icmp-forwarding");
const GROUP: Section = Section("proxy-groups","name type proxies use url interval timeout tolerance lazy expected-status disable-udp filter exclude-filter exclude-type include-all include-all-proxies include-all-providers strategy interrupt-exist-connections icon hidden policy-priority max-failed-times uselightgbm collectdata sample-rate external-controller");
const PROVIDER: Section = Section("proxy-providers","type url path payload interval header proxy size-limit filter exclude-filter exclude-type override health-check format");
const RULE: Section = Section(
    "rule-providers",
    "type url path payload interval header proxy size-limit behavior format",
);
const CHECK: Section = Section(
    "health-check",
    "enable url interval timeout lazy expected-status",
);
const SECTIONS: &[&Section] = &[&TOP, &DNS, &TUN, &GROUP, &PROVIDER, &RULE, &CHECK];

pub fn inspect(raw: &Value) -> Vec<Value> {
    let mut warnings = Vec::new();
    let mut section = |value: &Value, s: &Section, path: &str| {
        for key in value.as_object().into_iter().flatten().map(|(k, _)| k) {
            if warnings.len() >= 128 {
                return;
            }
            let unsupported = match (s.0, key.as_str()) {
                ("顶层", "listeners") => value[key].as_array().is_some_and(|l| !l.is_empty()),
                ("顶层", "ntp") => value[key]["enable"] == true,
                ("dns", "proxy-server-nameserver-policy") => true,
                _ => false,
            };
            let known = |s: &Section| s.1.split_ascii_whitespace().any(|k| k == key);
            if known(s) && !unsupported || key.starts_with("x-") {
                continue;
            }
            let (code, msg) = if unsupported {
                ("unsupported-key", format!("当前内核未实现 {key}"))
            } else if key == "rule-prividers" {
                (
                    "unknown-key",
                    "rule-prividers 拼写错误，请改为 rule-providers".to_owned(),
                )
            } else if let Some(owner) = SECTIONS.iter().find(|other| known(other)) {
                (
                    "misplaced-key",
                    format!("{key} 放错位置，可在 {} 中使用", owner.0),
                )
            } else {
                ("unknown-key", format!("未识别字段 {key}，请核对拼写"))
            };
            warnings.push(json!({"code":code,"node":path,"message":msg}));
        }
    };
    section(raw, &TOP, TOP.0);
    for s in [&DNS, &TUN] {
        section(&raw[s.0], s, s.0);
    }
    for g in raw[GROUP.0].as_array().into_iter().flatten() {
        section(
            g,
            &GROUP,
            &format!("代理组 {}", g["name"].as_str().unwrap_or("?")),
        );
    }
    for s in [&PROVIDER, &RULE] {
        for (name, p) in raw[s.0].as_object().into_iter().flatten() {
            let path = format!("{}.{name}", s.0);
            section(p, s, &path);
            if s.0 == PROVIDER.0 {
                section(&p["health-check"], &CHECK, &format!("{path}.health-check"));
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reports_misplaced_keys_without_warn_on_disabled_defaults() {
        let warnings = inspect(&json!({
            "name":"test", "rule-prividers":{}, "ntp":{"enable":false},
            "tun":{"disable-icmp-forwarding":false, "nameserver":["system"]},
            "proxies":[{"name":"tls","client-fingerprint":"chrome"}]
        }));
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|w| w["code"] == "unknown-key"
            && w["message"].as_str().unwrap().contains("rule-providers")));
        assert!(warnings
            .iter()
            .any(|w| w["code"] == "misplaced-key" && w["node"] == "tun"));
        assert_eq!(
            inspect(&json!({"ntp":{"enable":true}}))[0]["code"],
            "unsupported-key"
        );
    }
    #[test]
    fn implemented_dns_keys_are_not_reported() {
        assert!(inspect(&json!({"dns":{
            "cache-algorithm":"arc", "direct-nameserver":["system"],
            "direct-nameserver-follow-policy":true
        }}))
        .is_empty());
        let rest = inspect(&json!({"dns":{"proxy-server-nameserver-policy":{}}}));
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0]["code"], "unsupported-key");
    }
}
