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

#[derive(Default)]
struct DomainNode {
    labels: std::collections::HashMap<String, DomainNode>,
    exact: Option<usize>,
    descendants: Option<usize>,
}

impl DomainNode {
    fn insert(&mut self, pattern: &str, index: usize) {
        if pattern == "*" {
            self.descendants = Some(index);
            return;
        }
        let pattern = pattern.trim_end_matches('.');
        let suffix = pattern.starts_with("+.") || pattern.starts_with('.');
        let exact = !pattern.starts_with('.');
        let name = pattern
            .strip_prefix("+.")
            .or_else(|| pattern.strip_prefix('.'))
            .unwrap_or(pattern);
        if name.is_empty()
            || name.len() > 253
            || name
                .split('.')
                .any(|label| label.is_empty() || label.len() > 63)
        {
            return;
        }
        let mut node = self;
        for label in name.rsplit('.') {
            node = node.labels.entry(label.to_ascii_lowercase()).or_default();
        }
        if exact {
            node.exact = Some(index);
        }
        if suffix {
            node.descendants = Some(index);
        }
    }

    fn lookup(&self, mut labels: std::str::RSplit<'_, char>) -> Option<usize> {
        let Some(label) = labels.next() else {
            return self.exact;
        };
        self.labels
            .get(label)
            .and_then(|n| n.lookup(labels.clone()))
            .or_else(|| self.labels.get("*").and_then(|n| n.lookup(labels)))
            .or(self.descendants)
    }
}

enum Segment {
    Domains(DomainNode),
    Set(String, usize),
}

#[derive(Default)]
pub struct NameserverPolicy {
    segments: Vec<Segment>,
    servers: Vec<Vec<String>>,
}

impl NameserverPolicy {
    pub fn new(dns: &Value) -> Self {
        Self::from_map(&dns["nameserver-policy"])
    }

    /// `dns.proxy-server-nameserver-policy`：写法与 nameserver-policy 完全一样，只给「解析节点服务器域名」用
    /// （见 dns::proxy_server_upstreams）。没写时是空的，select 一律不命中
    pub fn proxy_server(dns: &Value) -> Self {
        Self::from_map(&dns["proxy-server-nameserver-policy"])
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    fn from_map(map: &Value) -> Self {
        let mut policy = Self::default();
        for (key, value) in map.as_object().into_iter().flatten() {
            let index = policy.servers.len();
            policy.servers.push(servers(value));
            if key.starts_with("geosite:") || key.starts_with("rule-set:") {
                policy.segments.push(Segment::Set(key.clone(), index));
                continue;
            }
            if !matches!(policy.segments.last(), Some(Segment::Domains(_))) {
                policy
                    .segments
                    .push(Segment::Domains(DomainNode::default()));
            }
            if let Some(Segment::Domains(tree)) = policy.segments.last_mut() {
                // 普通域名键可以逗号并列多个模式（'www.a.com,+.b.cn'，同 mihomo）：逐个插进当前这一段，共用同一组上游
                for pattern in key.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                    tree.insert(pattern, index);
                }
            }
        }
        policy
    }

    pub fn select(&self, sets: &List, name: &str) -> Option<&[String]> {
        let host = name.trim_end_matches('.').to_ascii_lowercase();
        for segment in &self.segments {
            let index = match segment {
                Segment::Domains(tree) => tree.lookup(host.rsplit('.')),
                Segment::Set(key, index) => {
                    let matched = if let Some(tags) = key.strip_prefix("geosite:") {
                        tags.split(',').any(|tag| {
                            crate::geodata::sites(tag.trim()).is_ok_and(|s| s.matches(&host))
                        })
                    } else {
                        crate::fake_ip::matches(&host, key, sets)
                    };
                    matched.then_some(*index)
                }
            };
            if let Some(index) = index {
                return Some(&self.servers[index]);
            }
        }
        None
    }
}

/// 写了 proxy-server-nameserver-policy 却没写 proxy-server-nameserver：mihomo 整份配置报错；这里照常载入，策略照样生效，
/// 没命中的节点域名走 DnsServers::proxy_server_chain 剩下的回退，只记一条告警（日志与订阅告警用同一句）
pub fn proxy_server_policy_lacks_nameserver(dns: &Value) -> bool {
    dns["proxy-server-nameserver-policy"]
        .as_object()
        .is_some_and(|map| !map.is_empty())
        && servers(&dns["proxy-server-nameserver"]).is_empty()
}
pub const PROXY_SERVER_POLICY_LACKS_NAMESERVER: &str = "写了 proxy-server-nameserver-policy 但没写 proxy-server-nameserver：没命中策略的节点域名按 direct-nameserver → default-nameserver → nameserver 解析";

pub fn upstreams(dns: &Value, sets: &List, name: &str) -> Vec<String> {
    NameserverPolicy::new(dns)
        .select(sets, name)
        .map(<[_]>::to_vec)
        .unwrap_or_else(|| servers(&dns["nameserver"]))
}

/// dns 段里几组专用上游（同 iOS DNSConfig 的 directVariant / proxyServerVariant）。都不套 nameserver-policy；
/// 节点服务器的域名另有自己的一份策略 proxy-server-nameserver-policy（NameserverPolicy::proxy_server）
#[derive(Default, Clone, Debug, PartialEq)]
pub struct DnsServers {
    pub nameserver: Vec<String>,
    pub default: Vec<String>,
    pub direct: Vec<String>,
    pub proxy_server: Vec<String>,
    /// direct-nameserver-follow-policy：直连解析是否先看 nameserver-policy（只在写了 direct-nameserver 时有用）
    pub direct_follow_policy: bool,
}
impl DnsServers {
    pub fn new(dns: &Value) -> Self {
        Self {
            nameserver: servers(&dns["nameserver"]),
            default: servers(&dns["default-nameserver"]),
            direct: servers(&dns["direct-nameserver"]),
            proxy_server: servers(&dns["proxy-server-nameserver"]),
            direct_follow_policy: dns["direct-nameserver-follow-policy"]
                .as_bool()
                .unwrap_or(false),
        }
    }
    /// 直连要拨的域名用哪组：direct-nameserver → default-nameserver → nameserver
    pub fn direct_chain(&self) -> &[String] {
        [&self.direct, &self.default, &self.nameserver]
            .into_iter()
            .find(|v| !v.is_empty())
            .map_or(&[][..], Vec::as_slice)
    }
    /// 节点服务器的域名用哪组：proxy-server-nameserver → direct-nameserver → default-nameserver → nameserver
    pub fn proxy_server_chain(&self) -> &[String] {
        [
            &self.proxy_server,
            &self.direct,
            &self.default,
            &self.nameserver,
        ]
        .into_iter()
        .find(|v| !v.is_empty())
        .map_or(&[][..], Vec::as_slice)
    }
}

#[cfg(test)]
mod chain_tests {
    use super::{DnsServers, NameserverPolicy};

    /// 普通域名键逗号并列：每个模式各自命中同一组上游，首尾空白去掉、空项丢掉；两份策略共用这套拆法。
    /// 不带逗号的键、geosite: / rule-set: 键照旧（后两者的逗号是并列的类别 / 规则集名，不当域名拆）
    #[test]
    fn plain_domain_keys_split_on_commas() {
        let sets = Default::default();
        let map = serde_json::json!({
            "www.a.test, +.b.test ,,*.c.test,": "10.0.0.1",
            "single.test": ["10.0.0.2", "10.0.0.3"],
            "x.c.test": "10.0.0.7",
            "geosite:no-such-category-xyz,d.test": "10.0.0.4",
            "rule-set:Missing,e.test": "10.0.0.5",
            "+.d.test,.f.test": "10.0.0.6",
            "late.b.test": "10.0.0.8"
        });
        for key in ["nameserver-policy", "proxy-server-nameserver-policy"] {
            let dns = serde_json::json!({ key: map });
            let policy = if key == "nameserver-policy" {
                NameserverPolicy::new(&dns)
            } else {
                NameserverPolicy::proxy_server(&dns)
            };
            let pick = |host: &str| policy.select(&sets, host).map(<[String]>::to_vec);
            let one = |ip: &str| Some(vec![ip.to_owned()]);
            // 并列的每个模式各按自己的写法命中
            assert_eq!(pick("www.a.test"), one("10.0.0.1"));
            assert_eq!(pick("a.test"), None, "www.a.test 是精确匹配");
            assert_eq!(pick("b.test"), one("10.0.0.1"));
            assert_eq!(pick("deep.sub.b.test"), one("10.0.0.1"));
            // 逗号拆出来的 *.c.test 与后面单独写的 x.c.test 在同一段里：精确的那条优先，与不并列时一样
            assert_eq!(pick("y.c.test"), one("10.0.0.1"));
            assert_eq!(pick("x.c.test"), one("10.0.0.7"));
            // 分段顺序不变：隔着 geosite: / rule-set: 条目写在后面的，轮不到
            assert_eq!(pick("late.b.test"), one("10.0.0.1"));
            // 不带逗号的键照旧
            assert_eq!(pick("single.test"), Some(vec!["10.0.0.2".to_owned(), "10.0.0.3".to_owned()]));
            assert_eq!(pick("sub.single.test"), None);
            // 带前缀的键整条是类别 / 规则集名单，逗号后面的不当域名：d.test / e.test 不因它们命中
            assert_eq!(pick("e.test"), None);
            assert_eq!(pick("d.test"), one("10.0.0.6"), "来自后面的 +.d.test，不是 geosite 那条");
            assert_eq!(pick("sub.f.test"), one("10.0.0.6"));
            assert_eq!(pick("f.test"), None, ".f.test 只含子域名");
            // 整个带逗号的键不再被当成一个怪域名
            assert_eq!(pick("www.a.test, +.b.test ,,*.c.test,"), None);
        }
    }

    #[test]
    fn direct_and_proxy_server_chains_follow_ios_priority() {
        let s = |v: serde_json::Value| DnsServers::new(&v);
        let all = s(serde_json::json!({
            "nameserver":["https://8.8.8.8/dns-query#PROXY"],
            "default-nameserver":["223.5.5.5"],
            "direct-nameserver":["https://120.53.53.53/dns-query"],
            "proxy-server-nameserver":"https://1.12.12.12/dns-query"
        }));
        assert_eq!(all.direct_chain(), ["https://120.53.53.53/dns-query"]);
        assert_eq!(all.proxy_server_chain(), ["https://1.12.12.12/dns-query"]);
        let only_default =
            s(serde_json::json!({"nameserver":["1.1.1.1"],"default-nameserver":["223.5.5.5"]}));
        assert_eq!(only_default.direct_chain(), ["223.5.5.5"]);
        assert_eq!(only_default.proxy_server_chain(), ["223.5.5.5"]);
        let only_ns = s(serde_json::json!({"nameserver":["1.1.1.1"]}));
        assert_eq!(only_ns.direct_chain(), ["1.1.1.1"]);
        assert!(s(serde_json::json!({})).direct_chain().is_empty());
        // direct-nameserver-follow-policy：缺省关，只认布尔值
        assert!(!all.direct_follow_policy);
        let follow = |v: serde_json::Value| {
            s(serde_json::json!({"direct-nameserver-follow-policy": v})).direct_follow_policy
        };
        assert!(follow(true.into()));
        assert!(!follow(false.into()));
        assert!(!follow("true".into()));
    }
}
