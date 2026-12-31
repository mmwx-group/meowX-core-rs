use serde_json::{json, Value};

struct Section(&'static str, &'static str);
const TOP: Section = Section("顶层", "name traffic-ledger mode proxies proxy-groups proxy-providers rule-providers rules sub-rules priority-rules hosts dns tun sniffer ipv6 tls authentication skip-auth-prefixes lan-allowed-ips lan-disallowed-ips allow-lan bind-address mixed-port port socks-port redir-port tproxy-port log-level profile geodata-mode geodata-loader geox-url geo-auto-update geo-update-interval find-process-mode global-client-fingerprint global-ua unified-delay keep-alive-interval keep-alive-idle disable-keep-alive tcp-concurrent interface-name routing-mark external-controller external-controller-cors external-ui external-ui-url external-ui-name secret listeners ntp experimental global-allow-insecure selected-map android-dns-port disabled-nodes direct-nodes");
const DNS: Section = Section("dns","enable ipv6 listen use-hosts use-system-hosts default-nameserver nameserver fallback fallback-filter fallback-lazy-query nameserver-policy proxy-server-nameserver direct-nameserver enhanced-mode fake-ip-range fake-ip-range6 fake-ip-filter fake-ip-filter-mode prefer-h3 respect-rules response-rules cache-algorithm cache-max-size ipv6-timeout direct-nameserver-follow-policy proxy-server-nameserver-policy");
const TUN: Section = Section("tun","enable device stack mtu auto-route auto-detect-interface strict-route dns-hijack route-address route-exclude-address route-address-set route-exclude-address-set inet4-route-address inet6-route-address inet4-address inet6-address include-interface exclude-interface include-package exclude-package include-uid exclude-uid gso gso-max-size udp-timeout auto-redirect endpoint-independent-nat disable-icmp-forwarding");
const GROUP: Section = Section("proxy-groups","name type proxies default-selected use url interval timeout tolerance lazy expected-status disable-udp filter exclude-filter exclude-type include-all include-all-proxies include-all-providers strategy hash-key interrupt-exist-connections icon hidden policy-priority max-failed-times uselightgbm collectdata sample-rate external-controller");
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

/// 只在检查配置字段时跳过顶层自定义模板。getConfig 仍把这些字段交给覆写脚本。
/// serde_yaml_ng 展开别名后不保留锚点位置，需从原文检查自定义键下的整个块。
pub(crate) fn remove_templates(raw: &mut Value, source: &[u8]) {
    if !source.contains(&b'&') {
        return;
    }
    let (Some(fields), Ok(text)) = (raw.as_object_mut(), std::str::from_utf8(source)) else {
        return;
    };
    let mut root_indent = None;
    let mut candidate = None;
    let mut scan = AnchorScan::default();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let mut content = line.trim_start();
        if content.is_empty() || (scan.quote.is_none() && content.starts_with(['#', '%'])) {
            continue;
        }
        if root_indent.is_none() && content.starts_with("---") {
            continue;
        }
        let indent = line.len() - content.len();
        // YAML 允许列表的 - 和所属的键同缩进，因此 - name: ... 不是下一个顶层键。
        if indent == *root_indent.get_or_insert(indent)
            && scan.quote.is_none()
            && scan.flow == 0
            && !content
                .strip_prefix('-')
                .is_some_and(|s| s.is_empty() || s.starts_with(char::is_whitespace))
        {
            let Some((key, value)) = content.split_once(':') else {
                continue;
            };
            let key = key.trim_end().trim_matches(['\'', '"']);
            candidate = (fields.contains_key(key)
                && !TOP.1.split_ascii_whitespace().any(|k| k == key))
            .then_some(key);
            scan = AnchorScan::default();
            content = value;
        }
        if let Some(key) = candidate {
            if scan.line(content, indent) {
                fields.shift_remove(key);
                candidate = None;
                scan = AnchorScan::default();
            }
        }
    }
}

/// 输入已经通过 YAML 解析。这里只识别值开头的锚点，跳过字符串、注释和块标量。
#[derive(Default)]
struct AnchorScan {
    quote: Option<u8>,
    flow: usize,
    scalar_indent: Option<usize>,
}

impl AnchorScan {
    fn line(&mut self, text: &str, indent: usize) -> bool {
        if self.scalar_indent.is_some_and(|n| indent > n) {
            return false;
        }
        self.scalar_indent = None;
        let mut start = self.quote.is_none();
        let mut bytes = text.bytes().enumerate().peekable();
        while let Some((i, c)) = bytes.next() {
            let next = bytes.peek().map(|&(_, b)| b);
            if let Some(q) = self.quote {
                if (q == b'"' && c == b'\\') || (q == b'\'' && c == q && next == Some(q)) {
                    bytes.next();
                } else if c == q {
                    self.quote = None;
                }
                continue;
            }
            if c == b'#' && (i == 0 || text.as_bytes()[i - 1].is_ascii_whitespace()) {
                break;
            }
            if c.is_ascii_whitespace() {
                continue;
            }
            match c {
                b'&' if start => {
                    return next
                        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
                }
                b'\'' | b'"' if start => self.quote = Some(c),
                b'|' | b'>' if start => {
                    self.scalar_indent = Some(indent);
                    break;
                }
                b'{' | b'[' if start => {
                    self.flow += 1;
                    continue;
                }
                b'-' if start && next.is_some_and(|b| b.is_ascii_whitespace()) => continue,
                b'}' | b']' => self.flow = self.flow.saturating_sub(1),
                _ => {}
            }
            start = match c {
                // 流式映射里，引号包住的键和它的值之间可以没有空格。
                b':' => {
                    next.is_some_and(|b| b.is_ascii_whitespace())
                        || (self.flow > 0
                            && i > 0
                            && matches!(text.as_bytes()[i - 1], b'"' | b'\''))
                }
                b',' => self.flow > 0,
                _ => false,
            };
        }
        false
    }
}

/// Check the original subscription only. The client also writes its own DNS
/// address into the runtime configuration for internal use.
pub(crate) fn gateway_warnings(raw: &Value, warnings: &mut Vec<Value>) {
    let active = |v: &Value| match v {
        Value::Number(n) => n.as_u64() != Some(0),
        Value::String(s) => !matches!(s.trim(), "" | "0" | "0x0" | "0X0"),
        _ => false,
    };
    let mut warn = |node: &str, message: &str| {
        if warnings.len() < 128 {
            warnings.push(json!({"code":"unsupported-key","node":node,"message":message}));
        }
    };
    let linux_proxy = cfg!(target_os = "linux") && active(&raw["tproxy-port"]);
    if !linux_proxy && active(&raw["tproxy-port"]) {
        warn("顶层", "tproxy-port 不生效，客户端不会监听透明代理的 TCP 或 UDP 流量");
    }
    if !linux_proxy && active(&raw["routing-mark"]) {
        warn("顶层", "routing-mark 不生效，出站连接不会设置 SO_MARK，依赖该标记的网关可能发生路由循环");
    }
    if !linux_proxy && raw["dns"]["enable"] != false && active(&raw["dns"]["listen"]) {
        warn("dns", "dns.listen 不会启动独立的 TCP 或 UDP DNS 服务，无法作为 AdGuard Home 的上游");
    }
    if active(&raw["external-controller"]) {
        warn("顶层", "external-controller 不生效，客户端不会开放外部 REST 控制接口");
    }
}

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
    fn anchors_anywhere_in_a_custom_block_only_remove_that_field() {
        let source = r#"
  templates:
    note: no anchor here
    nested:
      group: &g {type: select, proxies: [DIRECT]}
  keep: {}
  x-anchors:
    - &hk {name: 香港}
  flow: {a: &a {type: http}}
  nested-list: {items: ['# literal', &entry example]}
  nodes:
  - &node {name: local}
  dns:
    nameserver: &ns [1.1.1.1]
    direct-nameserver: *ns
  proxy-group: [*g]
"#;
        let mut raw = crate::control::yaml(source.as_bytes()).unwrap();
        remove_templates(&mut raw, source.as_bytes());
        assert_eq!(
            raw,
            json!({
                "keep": {},
                "dns": {"nameserver":["1.1.1.1"], "direct-nameserver":["1.1.1.1"]},
                "proxy-group": [{"type":"select", "proxies":["DIRECT"]}]
            })
        );
    }

    #[test]
    fn strings_comments_and_urls_are_not_anchor_declarations() {
        let source = r#"
extra:
  quoted: "https://x/?a=1&b=2"
  plain: https://x/?a=1&b=2
  double: "name: \"quoted\" - &fake"
  single: 'it''s a: &fake'
  # entry: &fake
  value: abc # - &fake
other: {text: "a: &fake", label: 'b: &fake'}
compact: {"label":"a: &fake"}
multiline: "text
  - &fake"
literal: |
  key: &fake
  - &fake
proxy-group: [] # &fake
dns: {nameserver: &ns [1.1.1.1]}
"#;
        let mut raw = crate::control::yaml(source.as_bytes()).unwrap();
        let expected = raw.clone();
        remove_templates(&mut raw, source.as_bytes());
        assert_eq!(raw, expected);
    }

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
            "direct-nameserver-follow-policy":true,
            "proxy-server-nameserver-policy":{"+.airport.example":"https://doh.airport.example/dns-query"}
        }}))
        .is_empty());
    }
}
