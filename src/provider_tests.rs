use super::{
    config::{Config, Target},
    providers::{Catalog, Load},
    ruleset::{Flow, Set},
};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::Path,
};

#[test]
fn provider_dialers_track_original_names_on_each_expansion() {
    let node = |name: &str| json!({"name":name,"type":"socks5","server":"127.0.0.1","port":1080});
    let raw = json!({
        "proxies":[node("prefix-exit"),node("front")],
        "proxy-providers":{"source":{"type":"inline",
            "payload":[node("exit"),node("off"),node("untouched")],
            "override":{"additional-prefix":"prefix-","dialer-proxy":"REJECT"},
            "x-meowx-dialers":{"exit":"front","off":""}}},
        "proxy-groups":[{"name":"choice","type":"select","use":["source"]}]
    });
    let dir = tempfile::tempdir().unwrap();
    let catalog = Catalog::new(&raw, dir.path()).unwrap();
    catalog.load(Load::Cached);
    for _ in 0..2 {
        let (doc, _) = catalog.expand(&raw).unwrap();
        let find = |name: &str| doc["proxies"].as_array().unwrap().iter().find(|p| p["name"] == name).unwrap();
        assert_eq!(find("prefix-exit (source)")["dialer-proxy"], "front");
        assert!(find("prefix-off")["dialer-proxy"].is_null());
        assert_eq!(find("prefix-untouched")["dialer-proxy"], "REJECT");
    }
}

fn v4(addr: std::net::SocketAddr) -> std::net::SocketAddrV4 {
    match addr { std::net::SocketAddr::V4(v)=>v,_=>panic!("IPv4 fixture required") }
}
fn flow<'a>(host: &'a str, dst: &str) -> Flow<'a> {
    Flow {
        host,
        original_ip: true,
        src: "198.51.100.1:21235".parse().unwrap(),
        dst: dst.parse().unwrap(),
        udp: false,
        http: None,
    }
}
#[test]
fn same_mrs_fixtures_as_swift() {
    let bytes = include_bytes!("../tests/resources/google.mrs");
    let (binary, _) =
        Set::decode("fixture", &json!({"format":"mrs","behavior":"domain"}), Some(bytes)).unwrap();
    let (text, _) = Set::decode(
        "fixture", &json!({"format":"text","behavior":"domain"}),
        Some(include_bytes!("../tests/resources/google.list")),
    )
    .unwrap();
    for pattern in include_str!("../tests/resources/google.list")
        .lines()
        .filter(|s| !s.is_empty())
    {
        let name = pattern
            .trim()
            .trim_start_matches("+.")
            .trim_start_matches('.');
        for host in [
            name.to_string(),
            format!("deep.{name}"),
            format!("{name}.invalid"),
        ] {
            let f = flow(&host, "127.0.0.1:80");
            assert_eq!(binary.matches(&f), text.matches(&f), "{host}")
        }
    }
    assert!(binary.matches(&flow("firebase.google.com", "127.0.0.1:80")));
    let (ranges, _) = Set::decode(
        "fixture", &json!({"format":"mrs","behavior":"ipcidr"}),
        Some(include_bytes!("../tests/resources/telegram.mrs")),
    )
    .unwrap();
    for cidr in include_str!("../tests/resources/telegram.list")
        .lines()
        .filter_map(|s| s.parse::<ipnet::Ipv4Net>().ok())
    {
        for ip in [cidr.network(), cidr.broadcast()] {
            assert!(ranges.matches(&flow("", &format!("{ip}:443"))))
        }
    }
    assert!(!ranges.matches(&flow("", "8.8.8.8:443")));
    assert!(Set::decode("fixture", &json!({"format":"mrs","behavior":"ipcidr"}), Some(bytes)).is_err());
    assert!(Set::decode(
        "fixture", &json!({"format":"mrs","behavior":"domain"}),
        Some(&bytes[..20])
    )
    .is_err());
}
#[test]
fn domain_classical_subrules_and_order() {
    let raw = json!({"rule-providers":{
        "sites":{"type":"inline","behavior":"domain","payload":["+.example.org",".sub.test","*.one.test","exact.test"]},
        "web":{"type":"inline","behavior":"classical","payload":["AND,((NETWORK,tcp),(DST-PORT,80/400-499))","IP-CIDR,192.0.2.0/24,no-resolve"]}},
        "sub-rules":{"web":[ "RULE-SET,web,REJECT","DOMAIN,own.test,DIRECT"]},
        "rules":["DOMAIN,exception.example.org,DIRECT","SUB-RULE,(RULE-SET,sites),web","RULE-SET,not-loaded,REJECT","MATCH,DIRECT"]});
    let cfg = Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap();
    let select = |host: &str, port: u16| {
        matches!(
            cfg.select_host(
                "127.0.0.1:10000".parse().unwrap(),
                format!("127.0.0.1:{port}").parse().unwrap(),
                false,
                host
            ),
            Target::Reject
        )
    };
    for host in [
        "Example.ORG.",
        "Sub.Example.org",
        "kid.sub.test",
        "a.one.test",
        "exact.test",
    ] {
        assert!(select(host, 443), "{host}")
    }
    for host in [
        "exception.example.org",
        "sub.test",
        "a.b.one.test",
        "a.exact.test",
        "unrelated.test",
    ] {
        assert!(!select(host, 443), "{host}")
    }
    assert!(!select("example.org", 500));
}

#[test]
fn china_company_ip_accepts_classical_cidrs_and_preserves_last_good_cache() {
    let dir = tempfile::tempdir().unwrap();
    let raw = json!({"rule-providers": {"ChinaCompanyIp": {
        "type": "http", "behavior": "ipcidr", "format": "text", "path": "rules/china.list"
    }}});
    let catalog = Catalog::new(&raw, dir.path()).unwrap();
    let provider = catalog.get("ChinaCompanyIp").unwrap();
    let list = b"# ACL4SSR-style list\nIP-CIDR,8.128.0.0/10,no-resolve\n\
        ip-cidr6, 2400:3200::/32 ,no-resolve\n203.0.113.0/24\nDOMAIN,a.test\nbad-cidr\n";
    assert!(provider.sideload(list).unwrap());
    assert_eq!(provider.status()["count"], 3);
    for dst in ["8.128.0.1:443", "[2400:3200::1]:443", "203.0.113.7:443"] {
        assert!(provider.matches(&flow("", dst)), "{dst}");
    }
    assert!(!provider.matches(&flow("", "8.127.255.255:443")));
    let err = provider.sideload(b"garbage\nIP-CIDR,broken,no-resolve").unwrap_err();
    assert!(err.to_string().contains("ChinaCompanyIp"));
    assert_eq!(provider.status()["count"], 3);
    assert!(provider.matches(&flow("", "8.128.0.1:443")));
    assert_eq!(std::fs::read(dir.path().join("rules/china.list")).unwrap(), list);
}

#[test]
fn domain_provider_accepts_typed_rules_without_changing_bare_globs() {
    let cfg = json!({"behavior": "domain"});
    let yaml = br"payload:
  - 'domain, exact.org'
  - 'DOMAIN-SUFFIX,*.example.com'
  - 'DOMAIN,*novelapp.ixigua.com'
  - 'DOMAIN-SUFFIX,*.ad?.net'
  - '*.one.test'
  - '+.plus.net'
  - 'DOMAIN-KEYWORD,ads'
  - 'DOMAIN,'
  - 'IP-CIDR,8.0.0.0/8'
";
    let (set, count) = Set::decode("sites", &cfg, Some(yaml)).unwrap();
    assert_eq!(count, 6);
    for (host, expected) in [
        ("exact.org", true), ("x.exact.org", false),
        ("example.com", true), ("deep.a.example.com", true), ("notexample.com", false),
        ("novelapp.ixigua.com", true), ("deep.a.novelapp.ixigua.com", true),
        ("foo.bar.ad1.net", true), ("x.ad12.net", false),
        ("one.test", false), ("a.one.test", true), ("a.b.one.test", false),
        ("plus.net", true), ("a.b.plus.net", true), ("ads.test", false),
    ] {
        assert_eq!(set.matches(&flow(host, "127.0.0.1:443")), expected, "{host}");
    }
}

#[test]
fn wildcard_predicates_route_in_subscriptions_classical_sets_and_logic() {
    let raw = json!({
        "rule-providers": {"mixed": {"type": "inline", "behavior": "classical", "payload": [
            "FOO-BAR,xyz", "OR,((DOMAIN-SUFFIX,*.group.test),(DOMAIN,api?.set.test))",
            "DOMAIN,*novelapp.ixigua.com", "IP-CIDR,not-a-cidr"
        ]}},
        "rules": [
            "DOMAIN,prefix*.route.test,REJECT",
            "DOMAIN-SUFFIX,*.suffix.test,REJECT",
            "AND,((NETWORK,tcp),(OR,((DOMAIN,?.logic.test),(DOMAIN-SUFFIX,*.nested.test)))),REJECT",
            "RULE-SET,mixed,REJECT", "MATCH,DIRECT"
        ]
    });
    let cfg = Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap();
    let src = "127.0.0.1:10000".parse().unwrap();
    let dst = "127.0.0.1:443".parse().unwrap();
    for (host, reject) in [
        ("prefix.a.b.route.test", true), ("unrelated.route.test", false),
        ("suffix.test", true), ("a.b.suffix.test", true), ("notsuffix.test", false),
        ("a.logic.test", true), ("ab.logic.test", false), ("nested.test", true),
        ("group.test", true), ("x.group.test", true), ("api2.set.test", true),
        ("api12.set.test", false), ("x.y.novelapp.ixigua.com", true),
    ] {
        assert_eq!(matches!(cfg.select_host(src, dst, false, host), Target::Reject), reject, "{host}");
    }
    assert!(!matches!(cfg.select_host(src, dst, true, "a.logic.test"), Target::Reject));
}

#[test]
fn invalid_entries_are_skipped_but_malformed_documents_and_all_invalid_sets_fail() {
    for (behavior, valid) in [("domain", "DOMAIN,good.test"), ("ipcidr", "10.0.0.0/8"), ("classical", "DST-PORT,443")] {
        let cfg = json!({"behavior": behavior});
        let invalid = "UNKNOWN,garbage";
        let mixed = format!("payload: ['{invalid}', {{bad: item}}, '{valid}']");
        let (_, count) = Set::decode("mixed", &cfg, Some(mixed.as_bytes())).unwrap();
        assert_eq!(count, 1, "{behavior}");
        assert!(Set::decode("broken", &cfg, Some(b"payload: [")).is_err());
        assert!(Set::decode("broken", &cfg, Some(b"payload: not-a-list")).is_err());
        let text_cfg = json!({"behavior": behavior, "format": "text"});
        let first_invalid = format!("<bad-entry>\n{valid}");
        assert_eq!(Set::decode("mixed", &text_cfg, Some(first_invalid.as_bytes())).unwrap().1, 1);
        let html = format!("<HTML lang='en'>\n{valid}\n</HTML>");
        assert!(Set::decode("webpage", &text_cfg, Some(html.as_bytes())).is_err());
        let only_invalid = json!({"behavior": behavior, "payload": [invalid, ""]});
        assert!(Set::decode("broken", &only_invalid, None).is_err());
        let empty = json!({"behavior": behavior, "payload": []});
        assert_eq!(Set::decode("empty", &empty, None).unwrap().1, 0);
    }
}

#[test]
fn http_refresh_preserves_last_good_file_offline() {
    let dir = tempfile::tempdir().unwrap();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let raw = json!({"rule-providers":{"sites":{"type":"http","behavior":"domain","url":format!("http://{addr}/list"),"interval":3600,"header":{"X-Meow-Test":["fixture"]}}},"rules":["RULE-SET,sites,REJECT","MATCH,DIRECT"]});
    let serve = std::thread::spawn(move || {
        for body in [
            "payload: ['+.old.example']",
            "<html>login</html>",
            "payload: ['+.new.example']",
        ] {
            let (mut s, _) = server.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut headers = String::new();
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                headers.push_str(&line)
            }
            assert!(headers
                .to_ascii_lowercase()
                .contains("x-meow-test: fixture"));
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let c = Catalog::new(&raw, dir.path()).unwrap();
    let p = c.get("sites").unwrap();
    assert!(p.load(Load::Missing).unwrap());
    assert!(!p.load(Load::Due).unwrap());
    let old = flow("a.old.example", "127.0.0.1:80");
    assert!(p.matches(&old));
    assert!(p.load(Load::Force).is_err());
    assert!(p.matches(&old));
    assert!(p.load(Load::Force).unwrap());
    assert!(!p.matches(&old));
    serve.join().unwrap();
    drop(c);
    let c = Catalog::new(&raw, dir.path()).unwrap();
    let p = c.get("sites").unwrap();
    assert!(!p.load(Load::Missing).unwrap());
    assert!(p.matches(&flow("new.example", "127.0.0.1:443")));
    assert_eq!(p.status()["count"], 1);
}
#[test]
fn file_and_node_providers_filters_names_and_scope() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("nodes.yaml"),"proxies:\n - {name: HK-A, type: http, server: 127.0.0.1, port: 8080}\n - {name: Other, type: http, server: 127.0.0.1, port: 8081}").unwrap();
    let raw = json!({"proxy-providers":{"file":{"type":"file","path":"nodes.yaml","filter":"^HK","override":{"additional-prefix":"Test-"}},"link":{"type":"inline","payload":[{"name":"Test-HK-A","type":"http","server":"127.0.0.1","port":8082}]}},
        "proxy-groups":[{"name":"use","type":"select","include-all-providers":true,"proxies":["REJECT"]}],"rules":["MATCH,use"]});
    let c = Catalog::new(&raw, dir.path()).unwrap();
    c.load(Load::Cached);
    let (expanded, _) = c.expand(&raw).unwrap();
    assert_eq!(
        expanded["proxy-groups"][0]["proxies"],
        json!(["REJECT", "Test-HK-A", "Test-HK-A (link)"])
    );
    let parsed =
        crate::provider_nodes::decode(&Value::Null, Some(b"aHR0cDovLzEyNy4wLjAuMTo4MDgwI1Rlc3Q="))
            .unwrap();
    assert_eq!(parsed.declared[0]["name"], "Test");
    let invalid = json!({"rule-providers":{"outside":{"type":"file","path":Path::new("/"),"behavior":"domain"}}});
    let c = Catalog::new(&invalid, dir.path()).unwrap();
    assert!(c.get("outside").unwrap().load(Load::Cached).is_err());
}

#[test]
fn dns_policy_keeps_declared_order_and_uses_rule_provider() {
    let raw = json!({"rule-providers":{"Office":{"type":"inline","behavior":"domain","payload":["+.office.test"]}}});
    let c = Catalog::new(&raw, Path::new("")).unwrap();
    c.load(Load::Cached);
    let dns = json!({"nameserver-policy":{"exact.office.test":"tcp://127.0.0.1:51","rule-set:Office":["tcp://127.0.0.1:52"],"+.test":"tcp://127.0.0.1:53"},"nameserver":["system"]});
    for (name, port) in [
        ("exact.office.test", 51),
        ("a.office.test", 52),
        ("unrelated.test", 53),
    ] {
        assert_eq!(
            crate::provider_dns::upstreams(&dns, &c.rules, name),
            [format!("tcp://127.0.0.1:{port}")]
        );
    }
    assert_eq!(
        crate::provider_dns::upstreams(&dns, &c.rules, "outside.invalid"),
        ["system"]
    );
    assert!(crate::fake_ip::matches(
        "office.test",
        "rule-set:Office",
        &c.rules
    ));
}
/// proxy-server-nameserver-policy 与 nameserver-policy 同一套写法：按书写顺序分段、值是一个或一组、可引用 rule-set；
/// 两份策略互不相干，没写时是空的
#[test]
fn proxy_server_dns_policy_keeps_declared_order_and_uses_rule_provider() {
    use crate::provider_dns::NameserverPolicy;
    let raw = json!({"rule-providers":{"Office":{"type":"inline","behavior":"domain","payload":["+.office.test"]}}});
    let c = Catalog::new(&raw, Path::new("")).unwrap();
    c.load(Load::Cached);
    let dns = json!({
        "nameserver-policy":{"+.test":"tcp://127.0.0.1:59"},
        "proxy-server-nameserver-policy":{
            "exact.office.test":"tcp://127.0.0.1:51",
            "rule-set:Missing,Office":["tcp://127.0.0.1:52","tcp://127.0.0.1:54"],
            "+.office.test":"tcp://127.0.0.1:53",
            "*":"tcp://127.0.0.1:55"}});
    let policy = NameserverPolicy::proxy_server(&dns);
    assert!(!policy.is_empty());
    for (name, expected) in [
        ("exact.office.test", &["tcp://127.0.0.1:51"][..]),
        ("a.office.test", &["tcp://127.0.0.1:52", "tcp://127.0.0.1:54"]),
        ("unrelated.invalid", &["tcp://127.0.0.1:55"]),
    ] {
        assert_eq!(policy.select(&c.rules, name).unwrap(), expected, "{name}");
    }
    // 规则集还没载入（或没定义）时那一条不命中，落到后面的域名条目
    assert_eq!(
        policy.select(&Default::default(), "a.office.test").unwrap(),
        ["tcp://127.0.0.1:53"]
    );
    // 普通策略不读这个键，节点策略也不读 nameserver-policy
    assert_eq!(
        NameserverPolicy::new(&dns).select(&c.rules, "a.office.test").unwrap(),
        ["tcp://127.0.0.1:59"]
    );
    let absent = NameserverPolicy::proxy_server(&json!({"nameserver-policy":{"+.test":"tcp://127.0.0.1:59"}}));
    assert!(absent.is_empty());
    assert!(absent.select(&c.rules, "a.office.test").is_none());
}
#[tokio::test]
async fn fallback_tests_provider_members_and_switches_actual_route() {
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let origin = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut s, _) = server.accept().await.unwrap();
        let mut b = [0u8; 2048];
        let n = s.read(&mut b).await.unwrap();
        assert!(b[..n].starts_with(b"HEAD "));
        s.write_all(b"HTTP/1.1 418 Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let raw = json!({"proxy-groups":[{"name":"Auto","type":"fallback","proxies":["REJECT","DIRECT"],"lazy":false,"url":format!("http://127.0.0.1:{port}/health"),"expected-status":"418"}],"rules":["MATCH,Auto"]});
    let cfg = std::sync::Arc::new(Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap());
    assert!(matches!(cfg.target("Auto"), Some(Target::Reject)));
    crate::group_health::Groups::check(cfg.clone()).await;
    origin.await.unwrap();
    assert_eq!(
        cfg.groups.selected("Auto", false).as_deref(),
        Some("DIRECT")
    );
    let f = flow("", "127.0.0.1:8080");
    assert!(matches!(
        cfg.select_host(v4(f.src), v4(f.dst), false, ""),
        Target::Direct
    ));
}

#[test]
fn domain_origin_no_resolve_and_disabled_nodes() {
    let cfg = Config::parse(br#"proxies:
  - {name: good, type: http, server: localhost, port: 8080}
  - {name: future, type: unsupported-test}
proxy-groups:
  - {name: mixed, type: select, proxies: [future, good]}
  - {name: unusable, type: select, proxies: [future]}
rule-providers:
  net: {type: inline, behavior: ipcidr, payload: [127.0.0.0/8]}
rules: ['RULE-SET,net,REJECT,no-resolve','DOMAIN,unused.test,future','DOMAIN,empty.test,unusable','DOMAIN,mixed.test,mixed']
"#).unwrap();
    let f = flow("mixed.test", "127.0.0.1:80");
    assert!(matches!(
        cfg.select_with_origin(v4(f.src), v4(f.dst), false, "mixed.test", true),
        Target::Reject
    ));
    assert!(matches!(
        cfg.select_with_origin(v4(f.src), v4(f.dst), false, "mixed.test", false),
        Target::Proxy(_)
    ));
    for name in ["unused.test", "empty.test"] {
        assert!(matches!(
            cfg.select_with_origin(v4(f.src), v4(f.dst), false, name, false),
            Target::Reject
        ));
    }
    assert!(matches!(
        cfg.select_with_origin(v4(f.src), v4(f.dst), false, "other.test", false),
        Target::Direct
    ));
}

#[test]
fn identical_provider_keys_share_live_rules_across_tun_and_control() {
    let dir = tempfile::tempdir().unwrap();
    let mut raw = json!({"rule-providers":{"list":{"type":"http","behavior":"domain","format":"text","url":"http://127.0.0.1/list"}},"rules":["RULE-SET,list,REJECT","MATCH,DIRECT"]});
    let control = Catalog::new(&raw, dir.path()).unwrap();
    raw.sort_all_objects();
    let tun = Catalog::new(&raw, dir.path()).unwrap();
    let provider = &control.rules["list"];
    assert!(std::sync::Arc::ptr_eq(provider, &tun.rules["list"]));
    let cfg = Config::from_document(&json!({"rules":raw["rules"]}), &tun, vec![]).unwrap();
    let f = flow("old.test", "127.0.0.1:443");
    assert!(provider.sideload(b"old.test\n").unwrap());
    assert!(!provider.sideload(b"old.test\n").unwrap());
    assert!(matches!(
        cfg.select_host(v4(f.src), v4(f.dst), false, "old.test"),
        Target::Reject
    ));
    assert!(provider.sideload(b"new.test\n").unwrap());
    assert!(matches!(
        cfg.select_host(v4(f.src), v4(f.dst), false, "old.test"),
        Target::Direct
    ));
    assert!(matches!(
        cfg.select_host(v4(f.src), v4(f.dst), false, "new.test"),
        Target::Reject
    ));
}

#[test]
fn client_fingerprint_survives_profile_and_provider_import() {
    let raw = json!({
        "global-client-fingerprint": "chrome",
        "proxies": [{"name":"local","type":"trojan","server":"localhost","port":443,
                     "password":"fixture","client-fingerprint":"firefox"}],
        "proxy-providers": {"p": {"type":"inline","payload":[
            {"name":"from-provider","type":"http","server":"localhost","port":8080,
             "client-fingerprint":"safari"}
        ]}},
        "proxy-groups":[{"name":"group","type":"select","use":["p"]}],
        "rules":["MATCH,group"]
    });
    let config = Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap();
    assert!(
        matches!(config.target("group"), Some(Target::Proxy(i)) if config.proxies[i].name == "from-provider")
    );
    assert!(crate::control::compile(&raw, &Value::Null).is_ok());
    let link = b"trojan://fixture@localhost:443?fp=firefox#share";
    let nodes = crate::provider_nodes::decode(&Value::Null, Some(link)).unwrap();
    assert_eq!(nodes.declared[0]["client-fingerprint"], "firefox");

    let mut invalid = raw;
    invalid["proxies"][0]["fingerprint"] = json!("unsupported-certificate-pin");
    let mixed = crate::control::compile(&invalid, &Value::Null).unwrap();
    assert!(matches!(mixed.target("local"), Some(Target::Reject)));
    assert!(matches!(mixed.target("group"), Some(Target::Proxy(_))));
    invalid.as_object_mut().unwrap().remove("proxy-providers");
    assert!(crate::control::compile(&invalid, &Value::Null).is_err());
}

#[test]
fn subscription_node_spellings_and_credentials() {
    let cfg = Config::parse(br#"proxies:
  - {name: v, type: ' VLESS ', server: localhost, port: 443, uuid: demo-cn, encryption: none, flow: '', dialer-proxy: ' '}
  - {name: m, type: vmess, server: localhost, port: 443, uuid: demo-cn, dialer-proxy: ' v '}
  - {name: s, type: snell, server: localhost, port: 443, version: ' 5 ', psk: fixture}
"#).unwrap();
    let user = uuid::Uuid::parse_str("12aa1dfc-b844-5ad1-89cc-142fb67ac827").unwrap();
    assert_eq!(cfg.proxies.len(), 3);
    assert_eq!(cfg.proxies[0].uuid, Some(user));
    assert_eq!(cfg.proxies[1].uuid, Some(user));
    assert_eq!(cfg.proxies[0].dialer, None);
    assert_eq!(cfg.proxies[1].dialer.as_deref(), Some("v"));
    assert_eq!(cfg.proxies[2].version, Some(5));
}

#[test]
fn mixed_subscription_routes_reject_unusable_nodes_from_each_source() {
    let raw = json!({
        "proxies":[{"name":"pinned","type":"trojan","server":"localhost","port":443,"password":"fixture","fingerprint":"11"},
                   {"name":"working","type":"http","server":"localhost","port":8080}],
        "proxy-providers":{"nodes":{"type":"inline","payload":[{"name":"grpc","type":"vless","uuid":"test","server":"localhost","port":443,"network":"unavailable-test-transport"}]}},
        "proxy-groups":[{"name":"mixed","type":"select","proxies":["pinned","working"],"use":["nodes"]},
                        {"name":"broken","type":"fallback","use":["nodes"]},
                        {"name":"chain","type":"relay","proxies":["working","pinned"]}],
        "rules":["DOMAIN,fixture.test,grpc","MATCH,mixed"]
    });
    let c = Catalog::new(&raw, Path::new("")).unwrap();
    c.load(Load::Cached);
    let (view, _) = c.expand(&raw).unwrap();
    assert_eq!(view["proxy-groups"][0]["proxies"], json!(["working"]));
    assert_eq!(view["disabled-nodes"], json!(["grpc", "pinned"]));
    let automatic = Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap();
    let pinned = crate::control::compile(&raw, &json!({"mixed":"pinned"})).unwrap();
    assert!(
        matches!(automatic.target("mixed"),Some(Target::Proxy(i)) if automatic.proxies[i].name=="working")
    );
    assert!(matches!(pinned.target("mixed"), Some(Target::Reject)));
    for cfg in [automatic, pinned] {
        for n in ["pinned", "grpc", "broken", "chain"] {
            assert!(matches!(cfg.target(n), Some(Target::Reject)), "{n}");
        }
    }
    for invalid in [
        json!({"proxies":{"oops":1}}),
        json!({"proxy-groups":"bad"}),
        json!({"proxies":[raw["proxies"][0],raw["proxies"][0]]}),
        json!({"proxies":raw["proxies"],"tls":{"custom-certificates":["broken"]}}),
    ] {
        assert!(crate::control::compile(&invalid, &Value::Null).is_err());
    }
}

#[test]
fn share_links_keep_required_transports_and_tls_constraints() {
    use base64::Engine;
    let good = "vless://demo-cn@localhost:443?type=TCP&encryption=none#good";
    let vmess = |extra: Value| {
        let mut raw = json!({"add":"localhost","port":"443","id":"demo-cn","ps":"VM"});
        raw.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(raw.to_string())
        )
    };
    let links = [
        good.to_owned(),
        "vless://demo-cn@localhost:443?security=reality&sni=example.test#NoKey".into(),
        "vless://demo-cn@localhost:443?flow=xtls-rprx-vision#Vision".into(),
        "vless://demo-cn@localhost:443?encryption=other#Encryption".into(),
        "trojan://test@localhost:443?type=grpc&serviceName=Meow#Grpc".into(),
        "hy2://test@localhost:443?pinSHA256=1122#Pin".into(),
        "hy2://test@localhost:443?obfs=salamander#Obfs".into(),
        vmess(json!({"aid":"2"})),
    ];
    let nodes =
        crate::provider_nodes::decode(&Value::Null, Some(links.join("\n").as_bytes())).unwrap();
    // 最后一条带 alterId 2：按 0 处理，节点可用
    assert_eq!(nodes.usable, vec!["good", "Grpc", "VM"]);
    assert_eq!(nodes.declared.len(), links.len());
    assert_eq!(nodes.declared[4]["grpc-opts"]["grpc-service-name"], "Meow");
    for (i, bad) in links.iter().enumerate().skip(1) {
        // 4 是可用的 gRPC 节点，7 是带 alterId 的 VMess（按 0 处理，可用）
        if i == 4 || i == 7 {
            continue;
        }
        assert!(crate::provider_nodes::decode(&Value::Null, Some(bad.as_bytes())).is_err());
    }
    let vm = vmess(json!({"tls":"TLS","host":"vm.test","alpn":"h2, http/1.1","aid":"0"}));
    let nodes = crate::provider_nodes::decode(&Value::Null, Some(vm.as_bytes())).unwrap();
    assert_eq!(nodes.declared[0]["servername"], "vm.test");
    assert_eq!(nodes.declared[0]["alpn"], json!(["h2", "http/1.1"]));
}

#[test]
fn reality_capability_preserves_nodes_and_group_members() {
    let public_key = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let mut nodes = Vec::new();
    for kind in ["vless", "vmess", "trojan", "anytls", "miu"] {
        let mut node = json!({"name":kind,"type":kind,"server":"localhost","port":443,
            "reality-opts":{"public-key":public_key,"short-id":"","support-x25519mlkem768":true}});
        match kind {
            "vless" | "vmess" => node["uuid"] = json!("test-user"),
            "miu" => node["psk"] = json!("test-secret-for-miu"),
            _ => node["password"] = json!("test-password"),
        }
        if kind == "vless" {
            node["flow"] = json!("xtls-rprx-vision");
        }
        nodes.push(node);
    }
    let mut broken = nodes[0].clone();
    broken["name"] = json!("bad-key");
    broken["reality-opts"]["public-key"] = json!("bad");
    let raw = json!({"proxies":[nodes[0],broken],
        "proxy-providers":{"fixture":{"type":"inline","payload":&nodes[1..]}},
        "proxy-groups":[{"name":"Group","type":"select","proxies":["vless","bad-key"],"use":["fixture"]}]});
    let c = Catalog::new(&raw, Path::new("")).unwrap();
    c.load(Load::Cached);
    let (view, _) = c.expand(&raw).unwrap();
    assert_eq!(view["disabled-nodes"], json!(["bad-key"]));
    assert_eq!(view["proxy-groups"][0]["proxies"], json!(["vless","vmess","trojan","anytls","miu"]));

    for (parameter, expected) in [("1",true),("true",true),("0",false),("false",false)] {
        let uri = format!("vless://test-user@localhost:443?security=reality&flow=xtls-rprx-vision&support-x25519mlkem768={parameter}&pbk={public_key}#vision");
        let provider = crate::provider_nodes::decode(&Value::Null, Some(uri.as_bytes())).unwrap();
        assert_eq!(provider.usable, vec!["vision"]);
        assert_eq!(provider.declared[0]["reality-opts"]["support-x25519mlkem768"], expected);
    }
}

#[test]
fn unmodelled_node_keys_are_ignored_with_warning_unless_they_touch_identity_or_wire_format() {
    let node = |name: &str, extra: Value| {
        let mut n = json!({"name":name,"type":"socks5","server":"127.0.0.1","port":1080});
        n.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        n
    };
    let raw = json!({
        "proxies":[
            node("tuned", json!({"tfo":true,"mptcp":true,"ip-version":"ipv4-prefer","interface-name":"wlan0","routing-mark":6666})),
            // mihomo 文档里 AnyTLS 示例自带的三个键
            {"name":"anytls","type":"anytls","server":"127.0.0.1","port":443,"password":"p",
             "idle-session-check-interval":30,"idle-session-timeout":30,"min-idle-session":0},
            // 常见 WARP 配置
            {"name":"warp","type":"wireguard","server":"127.0.0.1","port":51820,"ip":"172.16.0.2","udp":true,
             "private-key":"eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=","public-key":"Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=",
             "remote-dns-resolve":true,"dns":["1.1.1.1"]},
            {"name":"old-vmess","type":"vmess","server":"127.0.0.1","port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff","alterId":64,"cipher":"auto"},
            {"name":"grpc","type":"trojan","server":"127.0.0.1","port":443,"password":"p","network":"grpc",
             "grpc-opts":{"grpc-service-name":"svc","grpc-user-agent":"x","ping-interval":30}},
            node("future", json!({"some-new-tuning-key":"private-value"})),
            // 自定义 CA、未建模的选项块：不能悄悄去掉
            node("custom-ca", json!({"ca-str":"-----BEGIN CERTIFICATE-----"})),
            node("restls", json!({"restls-opts":{"password":"x"}})),
            {"name":"reality","type":"vless","server":"127.0.0.1","port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff",
             "reality-opts":{"public-key":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0","unknown-reality-key":1}}],
        "proxy-groups":[{"name":"G","type":"select","proxies":["tuned","anytls","warp","old-vmess","grpc","future","custom-ca","restls","reality"]}]});
    let catalog = Catalog::new(&raw, Path::new("")).unwrap();
    let view = catalog.expand(&raw).unwrap().0;
    assert_eq!(view["disabled-nodes"], json!(["custom-ca", "reality", "restls"]));
    let warnings = view["profile-warnings"].as_array().unwrap();
    let ignored = |node: &str| {
        warnings
            .iter()
            .find(|w| w["code"] == "ignored-key" && w["node"] == node)
            .map(|w| w["message"].as_str().unwrap().to_owned())
            .unwrap_or_default()
    };
    assert!(ignored("tuned").contains("tfo"));
    for key in ["idle-session-check-interval", "idle-session-timeout", "min-idle-session"] {
        assert!(ignored("anytls").contains(key), "{key}");
    }
    assert!(ignored("warp").contains("remote-dns-resolve") && ignored("warp").contains("dns"));
    assert!(ignored("old-vmess").contains("alterId"));
    assert!(ignored("grpc").contains("grpc-user-agent") && ignored("grpc").contains("ping-interval"));
    assert!(ignored("future").contains("some-new-tuning-key"));
    // 告警只带键名，不带值
    assert!(!warnings.iter().any(|w| w.to_string().contains("private-value")));
    for name in ["custom-ca", "restls", "reality"] {
        assert!(warnings.iter().any(|w| w["code"] == "node-disabled" && w["node"] == name), "{name}");
    }
}

#[test]
fn direct_nodes_route_directly_and_shadow_tls_requires_v3() {
    let ss = |name: &str, opts: Value| json!({"name":name,"type":"ss","server":"127.0.0.1","port":443,"cipher":"aes-128-gcm","password":"p","plugin":"shadow-tls","plugin-opts":opts});
    let raw = json!({
        "proxies":[
            {"name":"直连","type":"direct","interface-name":"wlan0"},
            ss("stls3", json!({"host":"a.com","password":"x","version":3})),
            ss("stls2", json!({"host":"a.com","password":"x","version":2})),
            ss("stls-default", json!({"host":"a.com","password":"x"}))],
        "proxy-groups":[{"name":"G","type":"select","proxies":["直连","stls3","stls2","stls-default"]}],
        "rules":["DOMAIN,direct.test,直连","MATCH,G"]});
    let catalog = Catalog::new(&raw, Path::new("")).unwrap();
    let view = catalog.expand(&raw).unwrap().0;
    assert_eq!(view["disabled-nodes"], json!(["stls-default", "stls2"]));
    assert!(view["profile-warnings"].as_array().unwrap().iter().any(|w| w["node"] == "stls2" && w["message"].as_str().unwrap().contains("ShadowTLS v3")));
    assert_eq!(view["proxy-groups"][0]["proxies"], json!(["直连", "stls3"]));
    let cfg = Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap();
    assert!(matches!(cfg.target("直连"), Some(Target::Direct)));
    // 组默认选第一个成员，即直连节点
    assert!(matches!(cfg.target("G"), Some(Target::Direct)));
    let (src, dst) = ("10.0.0.1:40000".parse().unwrap(), "198.51.100.1:443".parse().unwrap());
    assert!(matches!(cfg.decide_http(src, dst, false, "direct.test", None, false, true).unwrap().target, Target::Direct));
}

#[test]
fn subscription_diagnostics_cover_policy_upstreams_and_hide_field_values() {
    let raw = json!({
        "dns":{"nameserver":"system","nameserver-policy":{"only.test":"unknown://private.internal/query?key=private-value"}},
        "proxies":[
            {"name":"ok","type":"socks5","server":"127.0.0.1","port":1080},
            {"name":"bad","type":"socks5","server":"localhost","port":1080,"unknown-param":"private-value"}]});
    let catalog = Catalog::new(&raw, Path::new("")).unwrap();
    let view = catalog.expand(&raw).unwrap().0;
    let warnings = &view["profile-warnings"];
    assert!(warnings
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["node"] == "dns.nameserver-policy · only.test"));
    let text = warnings.to_string();
    assert!(text.contains("unknown-param"));
    assert!(!text.contains("private-value") && !text.contains("private.internal"));
}

/// 订阅告警：proxy-server-nameserver-policy 不再报「未实现」，里面不认得的上游照样点名；
/// 写了它却没写 proxy-server-nameserver 时提示一条（不让配置失败）
#[test]
fn subscription_diagnostics_cover_proxy_server_policy() {
    let warnings = |dns: Value| {
        let raw = json!({"dns":dns});
        let view = Catalog::new(&raw, Path::new("")).unwrap().expand(&raw).unwrap().0;
        view["profile-warnings"].as_array().unwrap().clone()
    };
    let lacking = warnings(json!({"nameserver":"system",
        "proxy-server-nameserver-policy":{"+.airport.example":"https://1.1.1.1/dns-query","odd.test":"unknown://x"}}));
    assert!(lacking.iter().any(|w| w["code"] == "dns-transport"
        && w["node"] == "dns.proxy-server-nameserver-policy · odd.test"));
    assert!(lacking.iter().any(|w| w["code"] == "dns-proxy-server-policy"));
    assert!(!lacking.iter().any(|w| w["code"] == "unsupported-key"));
    let complete = warnings(json!({"nameserver":"system","proxy-server-nameserver":["223.5.5.5"],
        "proxy-server-nameserver-policy":{"+.airport.example":"https://1.1.1.1/dns-query"}}));
    assert!(complete.is_empty(), "{complete:?}");
    assert!(warnings(json!({"nameserver":"system"})).is_empty());
}

#[test]
fn unavailable_pinned_selector_blocks_until_reselected_or_recovered() {
    let mut raw = json!({
        "proxies":[{"name":"A","type":"future"},{"name":"B","type":"socks5","server":"127.0.0.1","port":1234}],
        "proxy-groups":[{"name":"pick","type":"select","proxies":["A","DIRECT","B"]},
                        {"name":"outer","type":"select","proxies":["pick"]},
                        {"name":"auto","type":"fallback","proxies":["A","B"]}],
        "rules":["MATCH,outer"]});
    let selected = json!({"pick":"A","auto":"A"});
    let cfg = crate::control::compile(&raw, &selected).unwrap();
    assert_eq!(cfg.groups.selected("pick", false).as_deref(), Some("A"));
    assert!(matches!(cfg.target("outer"), Some(Target::Reject)));
    assert!(matches!(cfg.target("auto"), Some(Target::Proxy(_))));
    raw["selected-map"] = selected.clone();
    assert!(matches!(
        Config::parse(&serde_json::to_vec(&raw).unwrap())
            .unwrap()
            .target("outer"),
        Some(Target::Reject)
    ));
    assert!(matches!(
        crate::control::compile(&raw, &json!({"pick":"DIRECT"}))
            .unwrap()
            .target("outer"),
        Some(Target::Direct)
    ));
    let mut only = raw.clone();
    only["proxies"].as_array_mut().unwrap().truncate(1);
    only["proxy-groups"] = json!([{"name":"pick","type":"select","proxies":["A","DIRECT"]}]);
    only["rules"] = json!(["MATCH,pick"]);
    assert!(matches!(
        crate::control::compile(&only, &selected)
            .unwrap()
            .target("pick"),
        Some(Target::Reject)
    ));
    raw["proxies"][0] = json!({"name":"A","type":"socks5","server":"127.0.0.1","port":1235});
    assert!(matches!(
        crate::control::compile(&raw, &selected)
            .unwrap()
            .target("outer"),
        Some(Target::Proxy(0))
    ));
}

#[test]
fn wireguard_private_key_is_decoded_by_wireguard() {
    use base64::Engine;
    let key=base64::engine::general_purpose::STANDARD.encode([13u8;32]);
    let node=serde_json::json!({"name":"private-key-test","type":"wireguard","server":"127.0.0.1",
        "port":51820,"ip":"10.0.0.2/32","public-key":key,"private-key":key,"udp":true});
    assert!(crate::config::Proxy::decode(&node,&[]).unwrap().wg.is_some());
}

/// 规则集缓存文件按 App 给的 path 存（同 mihomo），不随定义里别的项变：以前文件名是整份定义的哈希，
/// 订阅更新、覆写脚本、节点过滤补字段后上次下载的内容认不出来，规则集要重新下载、下不来就是空的
fn remote_rules(provider: Value) -> Value {
    json!({"rule-providers":{"list":provider},"rules":["RULE-SET,list,REJECT","MATCH,DIRECT"]})
}

#[test]
fn remote_provider_cache_uses_the_given_path() {
    let dir = tempfile::tempdir().unwrap();
    let raw = remote_rules(json!({"type":"http","behavior":"domain","format":"text",
        "url":"http://127.0.0.1:1/given","path":"providers/p1/rules/abc"}));
    let c = Catalog::new(&raw, dir.path()).unwrap();
    assert!(c.get("list").unwrap().sideload(b"given.test\n").unwrap());
    assert_eq!(std::fs::read(dir.path().join("providers/p1/rules/abc")).unwrap(), b"given.test\n");
    assert!(!dir.path().join("provider-cache").exists());
}

#[test]
fn remote_provider_cache_survives_definition_changes() {
    let dir = tempfile::tempdir().unwrap();
    let url = "http://127.0.0.1:1/stable";
    for (first, second) in [
        // 没写 path：按字段 + 网址命名，interval / exclude-filter / 键顺序变了还是同一个文件
        (
            json!({"type":"http","behavior":"domain","format":"text","url":url,"interval":3600}),
            json!({"interval":7200,"exclude-filter":"x","url":url,"format":"text","behavior":"domain","type":"http"}),
        ),
        // 写了 path：就用它
        (
            json!({"type":"http","behavior":"domain","format":"text","url":url,"path":"rules/s"}),
            json!({"path":"rules/s","url":url,"format":"text","behavior":"domain","type":"http","proxy":"PROXY"}),
        ),
    ] {
        let c = Catalog::new(&remote_rules(first), dir.path()).unwrap();
        assert!(c.get("list").unwrap().sideload(b"kept.test\n").unwrap());
        drop(c);
        let c = Catalog::new(&remote_rules(second), dir.path()).unwrap();
        let p = c.get("list").unwrap();
        assert!(p.load(Load::Cached).unwrap(), "改过定义后读不到上次的缓存");
        assert!(p.matches(&flow("kept.test", "127.0.0.1:443")));
    }
}

#[test]
fn legacy_provider_cache_is_moved_to_the_new_location() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let url = "http://127.0.0.1:1/legacy";
    let cfg = json!({"type":"http","behavior":"domain","format":"text","url":url});
    // 旧版本的文件名：整份定义 + 名字 + 数据目录的哈希
    let old_key = blake3::hash(
        serde_json::to_string(&("rule-providers", "list", &cfg, home)).unwrap().as_bytes(),
    )
    .to_hex();
    let old = home.join("provider-cache").join(format!("{old_key}.dat"));
    std::fs::create_dir_all(old.parent().unwrap()).unwrap();
    std::fs::write(&old, b"legacy.test\n").unwrap();
    let c = Catalog::new(&remote_rules(cfg), home).unwrap();
    let p = c.get("list").unwrap();
    assert!(p.load(Load::Cached).unwrap(), "升级后没认出旧缓存");
    assert!(p.matches(&flow("legacy.test", "127.0.0.1:443")));
    assert!(!old.exists(), "旧缓存应挪到新位置");
    let new = format!("{}.dat", blake3::hash(format!("rule-providers\n{url}").as_bytes()).to_hex());
    assert_eq!(std::fs::read(home.join("provider-cache").join(new)).unwrap(), b"legacy.test\n");
}

#[test]
fn provider_path_outside_the_data_directory_falls_back_to_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    for path in ["../outside/list".to_owned(), elsewhere.join("list").display().to_string()] {
        let raw = remote_rules(json!({"type":"http","behavior":"domain","format":"text",
            "url":format!("http://127.0.0.1:1/{path}"),"path":path}));
        let c = Catalog::new(&raw, &home).unwrap();
        assert!(c.get("list").unwrap().sideload(b"inside.test\n").unwrap());
    }
    assert!(!dir.path().join("outside").exists());
    assert!(!elsewhere.exists());
    assert_eq!(std::fs::read_dir(home.join("provider-cache")).unwrap().count(), 2);
}

/// 混着 IP 条目的规则集遇上域名来的流量（同 mihomo）：no-resolve / 解析失败时域名条目照样生效，域名命中不等 DNS；
/// no-resolve 的规则用前面已解析出的 IP（排在触发解析那条之前的不用）。用户实报 blackmatrix7 的 China 写成
/// `RULE-SET,China,DIRECT,no-resolve` 时国内网站全走代理（iOS 版同一个问题，Swift 内核 fix/ruleset-no-resolve）。
fn mixed_rules(rules: &str) -> Config {
    Config::parse(format!(r#"proxies:
  - {{name: p, type: http, server: localhost, port: 8080}}
rule-providers:
  China: {{type: inline, behavior: classical, payload: ['DOMAIN-KEYWORD,baidu', 'DOMAIN-SUFFIX,bilibili.com', 'IP-CIDR,203.0.113.0/24', 'IP-CIDR6,2001:db8::/32']}}
rules: {rules}
"#).as_bytes()).unwrap()
}
fn route(cfg: &Config, host: &str, dst: &str, ip_available: bool) -> Option<Target> {
    let src: std::net::SocketAddrV4 = "198.51.100.1:21235".parse().unwrap();
    cfg.decide_http(src, dst.parse().unwrap(), false, host, None, false, ip_available).map(|d| d.target)
}

#[test]
fn rule_set_no_resolve_still_matches_domain_entries() {
    let cfg = mixed_rules("['RULE-SET,China,DIRECT,no-resolve', 'MATCH,p']");
    assert!(matches!(route(&cfg, "www.baidu.com", "0.0.0.0:443", false), Some(Target::Direct)));
    assert!(matches!(route(&cfg, "api.bilibili.com", "0.0.0.0:443", false), Some(Target::Direct)));
    // 域名不在集合里：no-resolve 不要求解析（不是 None），落到 MATCH
    assert!(matches!(route(&cfg, "cdn.example.net", "0.0.0.0:443", false), Some(Target::Proxy(_))));
}

#[test]
fn rule_set_domain_hit_skips_resolution_and_ip_entries_need_it() {
    let cfg = mixed_rules("['RULE-SET,China,DIRECT', 'MATCH,p']");
    // 域名条目命中：第一轮就出结果，不请调用方解析
    assert!(matches!(route(&cfg, "www.baidu.com", "0.0.0.0:443", false), Some(Target::Direct)));
    // 域名不命中：请调用方解析（None），解析出来落在 IP 段里 → 命中
    assert!(route(&cfg, "cdn.example.net", "0.0.0.0:443", false).is_none());
    assert!(matches!(route(&cfg, "cdn.example.net", "203.0.113.5:443", true), Some(Target::Direct)));
    // 解析失败（decide_unresolved）：域名条目照样生效，其余落到 MATCH
    let src: std::net::SocketAddrV4 = "198.51.100.1:21235".parse().unwrap();
    let dst: std::net::SocketAddrV4 = "0.0.0.0:443".parse().unwrap();
    assert!(matches!(cfg.decide_unresolved(src, dst, "m.baidu.com", None).map(|d| d.target), Some(Target::Direct)));
    assert!(matches!(cfg.decide_unresolved(src, dst, "cdn.example.net", None).map(|d| d.target), Some(Target::Proxy(_))));
}

#[test]
fn no_resolve_uses_resolution_only_after_the_triggering_rule() {
    // 前面不带 no-resolve 的规则集触发了解析：后面 no-resolve 的 IP 规则用上解析结果
    let cfg = mixed_rules("['RULE-SET,China,REJECT', 'IP-CIDR,198.51.100.0/24,DIRECT,no-resolve', 'MATCH,p']");
    assert!(route(&cfg, "qq.example", "0.0.0.0:443", false).is_none());
    assert!(matches!(route(&cfg, "qq.example", "198.51.100.7:443", true), Some(Target::Direct)));
    // no-resolve 的规则排在触发解析那条之前：那时还没有 IP，不命中（mihomo 同样到那条才解析）
    let before = mixed_rules("['IP-CIDR,198.51.100.0/24,DIRECT,no-resolve', 'RULE-SET,China,REJECT', 'MATCH,p']");
    assert!(matches!(route(&before, "qq.example", "198.51.100.7:443", true), Some(Target::Proxy(_))));
    // 本来就是 IP 的目标照旧
    let src: std::net::SocketAddrV4 = "198.51.100.1:21235".parse().unwrap();
    assert!(matches!(
        before.decide_http(src, "198.51.100.7:443".parse().unwrap(), false, "", None, true, true).map(|d| d.target),
        Some(Target::Direct)
    ));
}
