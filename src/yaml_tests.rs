use super::*;
use crate::{carrier::Carrier, config::Target, ruleset::Set};

const FIXTURES: &str = "tests/resources/yaml-anchors";

fn fixture(name: &str) -> V {
    read(&Path::new(FIXTURES).join(name), "").unwrap()
}

fn route(cfg: &Config, host: &str) -> Target {
    cfg.select_host(
        "127.0.0.1:20000".parse().unwrap(),
        "192.0.2.1:443".parse().unwrap(),
        false,
        host,
    )
}

#[test]
fn selector_default_survives_import_and_obeys_saved_members() {
    let mut doc = json!({
        "proxy-groups":[{"name":"G","type":"select","proxies":["DIRECT","REJECT"],
                         "default-selected":"REJECT"}],
        "rules":["MATCH,G"]
    });
    let warnings = dispatch(
        "validateConfig",
        &json!({"data":doc.to_string(),"with-warnings":true}),
    )
    .unwrap();
    assert_eq!(warnings, "[]");
    for (saved, default, expected) in [
        (json!({}), "REJECT", Target::Reject),
        (json!({"G":"old"}), "REJECT", Target::Reject),
        (json!({"G":"DIRECT"}), "REJECT", Target::Direct),
        (json!({"G":"old"}), "gone", Target::Direct),
    ] {
        doc["proxy-groups"][0]["default-selected"] = json!(default);
        let cfg = compile(&doc, &saved).unwrap();
        let mut raw = doc.clone();
        raw["selected-map"] = saved;
        let tun = Config::parse(raw.to_string().as_bytes()).unwrap();
        for cfg in [&cfg, &tun] {
            assert!(cfg.target("G") == Some(expected));
            assert!(route(cfg, "test.invalid") == expected);
        }
    }
}

#[test]
fn selector_default_is_checked_for_dialer_cycles() {
    let mut doc = json!({
        "proxies":[{"name":"exit","type":"socks5","server":"test.invalid",
                    "port":1080,"dialer-proxy":"G"}],
        "proxy-groups":[{"name":"G","type":"select","default-selected":"exit",
                         "proxies":["DIRECT","exit"]}]
    });
    let err = compile(&doc, &json!({})).err().expect("cycle was accepted");
    assert!(err.to_string().contains("cyclic"));
    doc["proxy-groups"][0]["default-selected"] = json!("DIRECT");
    assert!(compile(&doc, &json!({})).is_ok());
}

#[test]
fn group_merge_and_list_and_scalar_aliases_survive_export() {
    let raw = fixture("groups.yaml");
    let groups = &raw["proxy-groups"];
    assert_eq!(groups[0]["type"], "select");
    assert_eq!(
        groups[0]["proxies"],
        json!(["节点选择", "香港", "日本", "DIRECT"])
    );
    assert_eq!(groups[1]["proxies"], json!(["美国"]));
    assert_eq!(groups[2]["proxies"], json!(["香港", "日本"]));
    assert_eq!(groups[2]["url"], "https://probe.example/generate_204");
    assert!(groups[0].get("<<").is_none());

    // getConfig 返回的对象、控制面再次读入的 YAML 和 Android 导出的隧道字段应当一致。
    let selected = json!({"节点选择": "日本"});
    let runtime = yaml(serde_yaml_ng::to_string(&raw).unwrap().as_bytes()).unwrap();
    let cfg = compile(&runtime, &selected).unwrap();
    let tunnel = json!({"proxy-groups":groups, "proxies":raw["proxies"], "rules":raw["rules"],
        "selected-map":selected, "android-dns-port":10053});
    let tun = Config::parse(&serde_json::to_vec(&tunnel).unwrap()).unwrap();
    for cfg in [&cfg, &tun] {
        assert!(
            matches!(route(cfg, "ai.example"), Target::Proxy(i) if cfg.proxies[i].name == "美国")
        );
        assert!(
            matches!(route(cfg, "tv.example"), Target::Proxy(i) if cfg.proxies[i].name == "日本")
        );
    }
}

#[test]
fn tunnel_accepts_top_level_templates_but_still_checks_unknown_fields() {
    let data = include_str!("../tests/resources/yaml-anchors/groups.yaml");
    let cfg = Config::parse(data.as_bytes()).unwrap();
    assert!(
        matches!(cfg.target("流媒体"), Some(Target::Proxy(i)) if cfg.proxies[i].name == "香港")
    );
    assert!(Config::parse(format!("{data}\nunknown-setting: {{}}").as_bytes()).is_err());
    let multiline = "---\n# defaults\n'list':  # anchor on the next line\n  &list [DIRECT]\n\
        proxy-groups: [{name: G, type: select, proxies: *list}]";
    assert!(matches!(
        Config::parse(multiline.as_bytes()).unwrap().target("G"),
        Some(Target::Direct)
    ));
}

#[test]
fn tunnel_uses_anchors_inside_custom_maps_lists_and_flow_values() {
    let data = r#"
templates:
  group: &g {type: select, proxies: [香港, 日本]}
  provider: &p {type: http, interval: 86400}
x-anchors:
  - &hk {name: 香港, type: socks5, server: hk.example, port: 1080}
t: {a: &jp {name: 日本, type: socks5, server: jp.example, port: 1080}}
proxies: [*hk, *jp]
proxy-groups: [{name: 线路, <<: *g}]
selected-map: {线路: 日本}
rules: ['MATCH,线路']
"#;
    let cfg = Config::parse(data.as_bytes()).unwrap();
    assert_eq!(cfg.proxies[0].server, "hk.example");
    assert!(
        matches!(route(&cfg, "tv.example"), Target::Proxy(i) if cfg.proxies[i].server == "jp.example")
    );
    let warnings = dispatch(
        "validateConfig",
        &json!({"data":data, "with-warnings":true}),
    )
    .unwrap();
    assert_eq!(warnings, "[]");
}

#[test]
fn tunnel_rejects_typos_and_urls_in_unknown_fields_next_to_templates() {
    for field in [
        "proxy-group: []",
        r#"extra: {url: "https://x/?a=1&b=2"}"#,
        "extra:\n  url: https://x/?a=1&b=2",
    ] {
        let data = format!("{field}\ntemplates:\n  group: &g {{type: select, proxies: [DIRECT]}}\nproxy-groups: [{{name: G, <<: *g}}]");
        let error = Config::parse(data.as_bytes()).err().expect("unknown field");
        let key = field.split_once(':').unwrap().0;
        assert!(
            error
                .to_string()
                .contains(&format!("unknown field `{key}`")),
            "{error}"
        );
    }
}

#[test]
fn subscription_validation_distinguishes_templates_from_typos() {
    let data = include_str!("../tests/resources/yaml-anchors/groups.yaml");
    let validate = |source: &str| -> Vec<V> {
        let warnings = dispatch(
            "validateConfig",
            &json!({"data":source, "with-warnings":true}),
        )
        .unwrap();
        serde_json::from_str(warnings.as_str().unwrap()).unwrap()
    };
    assert!(validate(data).is_empty());
    let warnings = validate(&format!("{data}\nrule-prividers: {{}}"));
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0]["code"], "unknown-key");
    assert!(warnings[0]["message"]
        .as_str()
        .unwrap()
        .contains("rule-prividers"));
    // 检查字段时跳过模板不应改变 getConfig 返回给脚本的原始键。
    assert_eq!(fixture("groups.yaml")["pr"]["type"], "select");
}

#[test]
fn first_merge_source_wins_and_explicit_keys_win_in_any_position() {
    let raw = fixture("priority.yaml");
    let groups = &raw["proxy-groups"];
    assert_eq!(groups[0]["type"], "select");
    assert_eq!(groups[0]["url"], "https://probe.example/");
    assert_eq!(groups[0]["hidden"], true);
    assert_eq!(groups[1]["hidden"], false);
    let cfg = compile(&raw, &V::Null).unwrap();
    assert!(matches!(cfg.target("first"), Some(Target::Direct)));
    assert!(matches!(cfg.target("local"), Some(Target::Reject)));
}

#[test]
fn resolve_each_source_before_combining_templates() {
    let raw = fixture("chain.yaml");
    let groups = &raw["proxy-groups"];
    assert_eq!(groups[0]["type"], "select");
    assert_eq!(groups[1]["proxies"], json!(["DIRECT"]));
    assert_eq!(groups[1]["icon"], "second");
    assert!(!raw.to_string().contains("\"<<\""));
    let cfg = compile(&raw, &V::Null).unwrap();
    assert!(matches!(route(&cfg, "test.example"), Target::Direct));
}

#[test]
fn json_merge_sources_are_shallow_and_do_not_overwrite_null() {
    // 客户端把别名展开后再编码，<< 可能以字符串键留在 YAML 或 JSON 里。
    let raw = yaml(br#"{"dns":{"<<":[{"<<":{"ipv6":true,"nameserver-policy":{"a":"1.1.1.1"}}},
        {"ipv6":false,"fallback":["9.9.9.9"]}],"nameserver-policy":{"b":"8.8.8.8"},"fallback":null}}"#).unwrap();
    assert_eq!(
        raw["dns"],
        json!({"ipv6":true, "nameserver-policy":{"b":"8.8.8.8"}, "fallback":null})
    );
}

#[test]
fn shared_tls_and_nested_ws_options() {
    let raw = fixture("nodes.yaml");
    let cfg = compile(&raw, &V::Null).unwrap();
    assert_eq!(cfg.proxies.len(), 2);
    for (p, path) in cfg.proxies.iter().zip(["/shared", "/jp"]) {
        assert!(p.transport.is_some());
        let Carrier::Ws { uri, .. } = &p.carrier else {
            panic!("expected WebSocket")
        };
        assert_eq!(uri.to_string(), format!("wss://edge.example{path}"));
    }
}

#[test]
fn merged_provider_definitions_and_files_drive_group_members_and_routing() {
    let raw = fixture("providers.yaml");
    let catalog = Catalog::new(&raw, Path::new(FIXTURES)).unwrap();
    let a = &catalog.proxies["a"];
    assert_eq!(a.cfg["interval"], 86400);
    assert_eq!(
        a.cfg["health-check"],
        json!({"enable":true,"url":"https://probe.example/generate_204","interval":300})
    );
    a.load(Load::Cached).unwrap();
    assert_eq!(a.status()["proxies"], json!(["香港", "日本"]));

    let sites = &catalog.rules["sites"];
    assert_eq!(sites.cfg["type"], "http");
    assert_eq!(sites.cfg["interval"], 86400);
    assert_eq!(sites.cfg["behavior"], "domain");
    sites.load(Load::Cached).unwrap();
    assert_eq!(sites.status()["count"], 2);
    let (cfg, view) = compiled(&raw, &V::Null, &catalog).unwrap();
    assert_eq!(view["proxy-groups"][0]["proxies"], json!(["香港", "日本"]));
    assert!(cfg.proxies[0].provider_activity.is_some());
    assert!(
        matches!(route(&cfg, "tv.media.example"), Target::Proxy(i) if cfg.proxies[i].name == "香港")
    );
    assert!(matches!(route(&cfg, "other.example"), Target::Direct));
}

#[test]
fn provider_file_inherits_node_fields_through_an_intermediate_template() {
    let body = b"base: &base {type: socks5, port: 1080}\n\
        node: &node {<<: *base, server: node.example}\n\
        proxies: [{name: A, <<: *node}]";
    let nodes = crate::provider_nodes::decode(&json!({}), Some(body)).unwrap();
    assert_eq!(nodes.usable, ["A"]);
    assert_eq!(nodes.declared[0]["port"], 1080);
    assert!(nodes.declared[0].get("<<").is_none());
}

#[test]
fn aliases_in_dns_rules_and_rule_provider_entries() {
    let data = include_bytes!("../tests/resources/yaml-anchors/dns-rules.yaml");
    let doc = yaml(data).unwrap();
    assert_eq!(doc["rules"][0], doc["rules"][1]);
    let cfg = Config::parse(data).unwrap();
    assert_eq!(cfg.dns_servers.nameserver, ["1.1.1.1", "9.9.9.9"]);
    assert_eq!(cfg.dns_servers.direct, cfg.dns_servers.nameserver);
    assert!(matches!(route(&cfg, "ads.example"), Target::Reject));
    let contents = b"payload:\n  - &entry ads.example\n  - *entry\n";
    let (_, count) = Set::decode("sites", &json!({}), Some(contents)).unwrap();
    assert_eq!(count, 2);
}

#[test]
fn invalid_merges_and_unknown_aliases_fail() {
    for data in [
        "<<: *missing",
        "<<: 42",
        "<<: [{}, false]",
        "<<: [[]]",
        "base: &b {<<: 1}\n<<: *b",
    ] {
        assert!(yaml(data.as_bytes()).is_err(), "{data}");
        let body = format!("{data}\npayload: ['example.org']");
        assert!(
            Set::decode("sites", &json!({}), Some(body.as_bytes())).is_err(),
            "{data}"
        );
    }
}
