use crate::{
    config::{Config, Target},
    nat::{Flow, Nat},
    relay::relay,
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
        .sum()
}
fn complement(mut total: u32) -> u16 {
    while total > 65535 {
        total = (total >> 16) + (total & 65535);
    }
    !(total as u16)
}
fn tcp_checksum(packet: &[u8]) -> u16 {
    let length = packet.len() - 24;
    complement(sum(&packet[12..20]) + 6 + length as u32 + sum(&packet[24..]))
}
fn segment(src: SocketAddrV4, dst: SocketAddrV4) -> Vec<u8> {
    let mut p = vec![0; 51];
    p[0] = 0x46;
    p[2..4].copy_from_slice(&51u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&src.ip().octets());
    p[16..20].copy_from_slice(&dst.ip().octets());
    p[20..24].copy_from_slice(&[1, 1, 0, 0]);
    p[24..26].copy_from_slice(&src.port().to_be_bytes());
    p[26..28].copy_from_slice(&dst.port().to_be_bytes());
    p[36] = 0x60;
    p[37] = 2;
    p[44..48].copy_from_slice(&[2, 4, 5, 180]);
    p[48..].copy_from_slice(b"odd");
    let tcp = tcp_checksum(&p);
    p[40..42].copy_from_slice(&tcp.to_be_bytes());
    let ip = complement(sum(&p[..24]));
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    p
}
#[test]
fn packet_translation_preserves_options_and_checksums_in_both_directions() {
    let src = "10.77.0.1:20000".parse::<SocketAddrV4>().unwrap();
    let dst = "192.0.2.17:443".parse().unwrap();
    let listener = SocketAddrV4::new(*src.ip(), 39000);
    let mut nat = Nat::new(*src.ip(), listener.port());
    let now = Instant::now();
    let mut out = segment(src, dst);
    assert_eq!(nat.rewrite(&mut out, now), Some(51));
    let peer = SocketAddrV4::new(
        Ipv4Addr::new(10, 77, 0, 2),
        u16::from_be_bytes([out[24], out[25]]),
    );
    assert_eq!(nat.accept(peer), Some(Flow { src, dst }));
    let mut back = segment(listener, peer);
    assert_eq!(nat.rewrite(&mut back, now), Some(51));
    assert_eq!(&back[12..16], &dst.ip().octets());
    assert_eq!(&back[16..20], &src.ip().octets());
    assert_eq!(&back[24..26], &dst.port().to_be_bytes());
    assert_eq!(&back[26..28], &src.port().to_be_bytes());
    for p in [out, back] {
        assert_eq!(complement(sum(&p[..24])), 0);
        assert_eq!(tcp_checksum(&p), 0);
        assert_eq!(&p[44..], b"\x02\x04\x05\xb4odd");
    }
    nat.sweep(now + Duration::from_secs(120));
    let mut ack = segment(src, dst);
    ack[37] = 16;
    assert!(nat
        .rewrite(&mut ack, now + Duration::from_secs(121))
        .is_some());
    nat.release(peer.port());
    nat.sweep(now + Duration::from_secs(360));
    assert!(nat.accept(peer).is_none());
}
#[test]
fn unsupported_packets_do_not_create_flows() {
    let src = "10.77.0.1:4200".parse::<SocketAddrV4>().unwrap();
    let dst = "192.0.2.17:80".parse().unwrap();
    let mut nat = Nat::new(*src.ip(), 40000);
    for (pos, value) in [(0, 0x66), (2, 1), (6, 0x20), (9, 17), (36, 0x40), (37, 16)] {
        let mut p = segment(src, dst);
        p[pos] = value;
        assert!(nat.rewrite(&mut p, Instant::now()).is_none());
    }
}
#[test]
fn rule_precedence_and_unknown_fields_fail_closed() {
    let cfg=Config::parse(b"rules: ['NETWORK,UDP,DIRECT','DST-PORT,443,DIRECT','IP-CIDR,192.0.2.0/24,REJECT,no-resolve']").unwrap();
    let src = "10.77.0.1:20000".parse().unwrap();
    assert!(matches!(
        cfg.select(src, "192.0.2.1:443".parse().unwrap()),
        Target::Direct
    ));
    assert!(matches!(
        cfg.select(src, "192.0.2.1:80".parse().unwrap()),
        Target::Reject
    ));
    assert!(matches!(
        cfg.select(src, "127.0.0.1:80".parse().unwrap()),
        Target::Direct
    ));
    // 指向不存在目标的规则跳过并告警，不再让整份配置失败
    let skipped = Config::parse(b"rules: ['MATCH,missing']").unwrap();
    assert_eq!(skipped.rule_warnings, vec![("规则 1".to_owned(), "指向的目标不存在")]);
    assert!(Config::parse(b"unknown-setting: {}\nrules: ['MATCH,DIRECT']").is_err());
}
#[tokio::test]
async fn authenticated_proxies_preserve_pipelined_payload_and_half_close() -> io::Result<()> {
    let _isolation = crate::CONNECTION_TEST.lock().unwrap();
    for (kind, auth) in [
        ("http", "username: u, password: p"),
        ("socks5", "username: u, password: p"),
        ("vless", "uuid: 00000000-0000-0000-0000-000000000001"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let cfg = Config::parse(format!(
            "proxies: [{{name: P, type: {kind}, server: proxy.test, port: {}, {auth}}}]\nrules: ['MATCH,P']",
            listener.local_addr()?.port()
        ).as_bytes())?;
        let peer = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await?;
            if kind == "http" {
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    req.push(s.read_u8().await?);
                }
                assert!(String::from_utf8(req)
                    .unwrap()
                    .contains("Proxy-Authorization: Basic dTpw\r\n"));
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").await?;
            } else if kind == "socks5" {
                let mut greeting = [0; 3];
                s.read_exact(&mut greeting).await?;
                assert_eq!(greeting, [5, 1, 2]);
                s.write_all(&[5, 2]).await?;
                let mut auth = [0; 5];
                s.read_exact(&mut auth).await?;
                assert_eq!(&auth, b"\x01\x01u\x01p");
                s.write_all(&[1, 0]).await?;
                let mut req = [0; 10];
                s.read_exact(&mut req).await?;
                assert_eq!(&req, b"\x05\x01\x00\x01\xc0\x00\x02\x11\x01\xbb");
                s.write_all(b"\x05\x00\x00\x03\x01x\x00\x50hello").await?;
            } else {
                let mut request = [0; 26];
                s.read_exact(&mut request).await?;
                assert_eq!(&request[17..], &[0, 1, 1, 187, 1, 192, 0, 2, 17]);
                // A header split across writes, then extension bytes and payload in the same write.
                s.write_all(&[0]).await?;
                s.write_all(b"\x03exthello").await?;
            }
            let mut response = Vec::new();
            s.read_to_end(&mut response).await?;
            assert_eq!(response, b"client");
            s.write_all(b"after FIN").await?;
            Ok::<_, io::Error>(())
        });
        let ingress = TcpListener::bind("127.0.0.1:0").await?;
        let mut app = TcpStream::connect(ingress.local_addr()?).await?;
        let client = ingress.accept().await?.0;
        let flow = Flow {
            src: "10.77.0.1:2222".parse().unwrap(),
            dst: "192.0.2.17:443".parse().unwrap(),
        };
        let cfg = std::sync::Arc::new(cfg);
        let task = tokio::spawn(async move { relay(client, flow, &cfg, &TestNetwork).await });
        app.write_all(b"client").await?;
        app.shutdown().await?;
        let mut observed = Vec::new();
        app.read_to_end(&mut observed).await?;
        assert_eq!(observed, b"helloafter FIN");
        peer.await??;
        task.await??;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct TestNetwork;
impl crate::relay::Network for TestNetwork {
    fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
        Ok(())
    }
    async fn resolve(&self, host: &str) -> io::Result<Vec<Ipv4Addr>> {
        assert_eq!(host, "proxy.test");
        Ok(vec![Ipv4Addr::LOCALHOST])
    }
}

#[test]
fn udp_handles_odd_payload_checksums_and_rejects_invalid_lengths() {
    let flow = Flow {
        src: "10.77.0.1:53000".parse().unwrap(),
        dst: "192.0.2.17:9001".parse().unwrap(),
    };
    for payload in [&b""[..], &b"x"[..], &b"odd bytes"[..]] {
        let packet = crate::udp::response(flow, payload, 1500).unwrap();
        assert_eq!(complement(sum(&packet[..20])), 0);
        assert_eq!(
            complement(sum(&packet[12..20]) + 17 + (packet.len() - 20) as u32 + sum(&packet[20..])),
            0
        );
        let (reversed, data) = crate::udp::parse(&packet, *flow.dst.ip()).unwrap();
        assert_eq!(reversed.dst, flow.src);
        assert_eq!(data, payload);
        let mut bad = packet.clone();
        bad[25] ^= 1;
        assert!(crate::udp::parse(&bad, *flow.dst.ip()).is_none());
        bad = packet;
        bad[6] |= 0x20;
        assert!(crate::udp::parse(&bad, *flow.dst.ip()).is_none());
    }
    assert!(crate::udp::response(flow, &[0; 48], 75).is_none());
    let cfg = Config::parse(b"rules: ['NETWORK,UDP,REJECT','MATCH,DIRECT']").unwrap();
    assert!(matches!(cfg.select_udp(flow.src, flow.dst), Target::Reject));
    assert!(matches!(cfg.select(flow.src, flow.dst), Target::Direct));
    // 模型里没有的调优键只告警；涉及证书的键仍让节点不可用
    assert!(Config::parse(b"proxies: [{type: http, name: x, server: localhost, port: 80, typo: true}]\nrules: ['MATCH,x']").is_ok());
    assert!(Config::parse(b"proxies: [{type: http, name: x, server: localhost, port: 80, ca-str: pem}]\nrules: ['MATCH,x']").is_err());
}
#[test]
fn groups_modes_and_local_dns_route_independently() {
    let base = "proxy-groups: [{name: child, type: select, proxies: [REJECT, DIRECT]}, {name: GLOBAL, type: select, proxies: [child]}]\nselected-map: {child: DIRECT}\nandroid-dns-port: 10053\npriority-rules: ['DST-PORT,443,REJECT']\nrules: ['MATCH,GLOBAL']\n";
    let src = "10.0.0.1:45321".parse().unwrap();
    let https = "203.0.113.18:443".parse().unwrap();
    let http = "203.0.113.18:80".parse().unwrap();
    let dns = "192.0.0.53:53".parse().unwrap();
    let rule = Config::parse(base.as_bytes()).unwrap();
    assert!(matches!(rule.select(src, https), Target::Reject));
    assert!(matches!(rule.select(src, http), Target::Direct));
    assert_eq!(
        rule.local_dns(dns),
        Some("127.0.0.1:10053".parse().unwrap())
    );
    assert!(rule.local_dns(http).is_none());
    for mode in ["direct", "global"] {
        let cfg = Config::parse(format!("{base}mode: {mode}").as_bytes()).unwrap();
        assert!(matches!(cfg.select_udp(src, https), Target::Reject));
        assert!(matches!(cfg.select_udp(src, http), Target::Direct));
    }
    assert!(Config::parse(b"proxy-groups: [{name: A, type: select, proxies: [A]}]").is_err());
    assert!(Config::parse(b"proxy-groups: [{name: A, type: select, proxies: [missing]}]").is_err());
}
#[test]
fn magic_dns_uses_live_authorized_peer_names_and_withdraws_them() {
    let cfg = Config::parse(b"mode: direct\nipv6: true\ndns: {ipv6: true}\nandroid-dns-port: 10053\nproxies: [{name: mesh, type: tailscale}]\npriority-rules: ['DOMAIN-SUFFIX,fixture.invalid,mesh']\nrules: ['MATCH,REJECT']").unwrap();
    let src = "198.51.100.1:52100".parse().unwrap();
    let dst: SocketAddrV4 = "100.99.0.17:443".parse().unwrap();
    let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x04pEeR\x07fixture\x07invalid\x00\x00\x01\x00\x01");
    let answer = || crate::mesh_dns::answer(&cfg, &q).unwrap();
    assert_eq!(answer()[3], 2);
    let dir = &cfg.proxies[0].tailscale.as_ref().unwrap().directory;
    dir.publish(Some(std::collections::HashMap::from([(
        "peer.fixture.invalid".into(),
        vec![((*dst.ip()).into(), i64::MAX), ("fd7a:115c:a1e0::7".parse().unwrap(), i64::MAX)],
    )])));
    let packet = answer();
    assert_eq!(packet[3], 0);
    assert_eq!(packet[7], 1);
    assert_eq!(&packet[packet.len() - 4..], &[100, 99, 0, 17]);
    assert!(matches!(cfg.select(src, dst), Target::Proxy(0)));
    let mut aaaa = q.clone();
    let pos = aaaa.len() - 3;
    aaaa[pos] = 28;
    let reply = crate::mesh_dns::answer(&cfg, &aaaa).unwrap();
    assert_eq!(reply[7], 1);
    assert_eq!(&reply[reply.len()-16..], &"fd7a:115c:a1e0::7".parse::<std::net::Ipv6Addr>().unwrap().octets());
    aaaa[pos] = 255;
    assert_eq!(crate::mesh_dns::answer(&cfg, &aaaa).unwrap()[7], 2);
    dir.publish(Some(Default::default()));
    assert_eq!(answer()[3], 3);
    assert!(matches!(cfg.select(src, dst), Target::Direct));
    dir.publish(None);
    assert_eq!(answer()[3], 2);
}

#[test]
fn udp_rules_skip_tcp_only_group_members_but_preserve_explicit_reject_and_global_selection() {
    let base = "proxies: [{name: tcp, type: http, server: localhost, port: 8080}]
proxy-groups: [{name: pick, type: select, proxies: [tcp]}]
sub-rules: {nested: ['MATCH,pick']}
rules: ['DST-PORT,123,REJECT', 'SUB-RULE,(NETWORK,UDP),nested', 'MATCH,pick', 'MATCH,DIRECT']
";
    let src = "10.0.0.1:4242".parse().unwrap();
    let dst = "203.0.113.12:53".parse().unwrap();
    let cfg = Config::parse(base.as_bytes()).unwrap();
    assert!(matches!(cfg.select_udp(src, dst), Target::Direct));
    assert!(matches!(cfg.select(src, dst), Target::Proxy(0)));
    assert!(matches!(
        cfg.select_udp(src, "203.0.113.12:123".parse().unwrap()),
        Target::Reject
    ));
    let global = Config::parse(format!("mode: global\n{base}").as_bytes()).unwrap();
    assert!(matches!(global.select_udp(src, dst), Target::Proxy(0)));
}

#[test]
fn anytls_node_with_both_fingerprint_spellings_is_kept() {
    // 妙妙屋X 主控的 AnyTLS 节点同时带 fingerprint 与 tls-fingerprint（同一个值）
    let pin = "dcf2567f2b6b9f8b91d5113bffc45fba742eabdadfadb6c95299808b1520253a";
    let node = serde_json::json!({
        "name": "anytls-hol", "type": "anytls", "server": "2405:84c0:8032:5a00::", "port": 40201,
        "password": "p", "udp": true, "tls": true, "skip-cert-verify": true, "network": "tcp",
        "tls-fingerprint": pin, "fingerprint": pin,
    });
    assert!(crate::config::Proxy::decode(&node, &[]).is_ok());
}

/// 域名规则索引与逐条线性比较的结果必须一致（先命中先得、空域名、前导点等边界）
#[test]
fn domain_rule_index_matches_linear_scan() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let words = ["a", "b", "cn", "com", "x-y", "google"];
    let mut name = |next: &mut dyn FnMut(usize) -> usize| {
        let depth = 1 + next(4);
        (0..depth).map(|_| words[next(words.len())]).collect::<Vec<_>>().join(".")
    };
    let mut rules = Vec::new();
    let mut lines = Vec::new();
    for _ in 0..600 {
        let host = name(&mut next);
        match next(20) {
            0 => {
                // 不会命中的非域名规则，把域名规则切成长短不一的段
                lines.push("'DST-PORT,1,DIRECT'".to_owned());
                rules.push(("DST-PORT".to_owned(), "1".to_owned()));
            }
            1..=8 => {
                lines.push(format!("'DOMAIN,{host},DIRECT'"));
                rules.push(("DOMAIN".to_owned(), host));
            }
            9 => {
                lines.push(format!("'DOMAIN-SUFFIX,.{host},DIRECT'"));
                rules.push(("DOMAIN-SUFFIX".to_owned(), format!(".{host}")));
            }
            _ => {
                lines.push(format!("'DOMAIN-SUFFIX,{host},REJECT'"));
                rules.push(("DOMAIN-SUFFIX".to_owned(), host));
            }
        }
    }
    let yaml = format!("rules: [{}, 'MATCH,DIRECT']", lines.join(", "));
    let cfg = Config::parse(yaml.as_bytes()).unwrap();
    let linear = |host: &str| {
        rules
            .iter()
            .find(|(op, v)| match op.as_str() {
                "DOMAIN" => !host.is_empty() && host == v,
                "DOMAIN-SUFFIX" => !host.is_empty() && (host == v || host.ends_with(&format!(".{v}"))),
                _ => false,
            })
            .cloned()
            .unwrap_or(("MATCH".to_owned(), String::new()))
    };
    let src = "10.0.0.1:40000".parse().unwrap();
    let dst = "198.51.100.1:443".parse().unwrap();
    let mut queries: Vec<String> = (0..3000).map(|_| name(&mut next)).collect();
    queries.extend(["".to_owned(), ".".to_owned(), "a..com".to_owned(), "Google.COM.".to_owned()]);
    for host in queries {
        let decision = cfg.decide_http(src, dst, false, &host, None, false, true).unwrap();
        let normalized = host.trim_end_matches('.').to_ascii_lowercase();
        let got = decision.rule.as_deref().cloned().unwrap();
        assert_eq!(got, linear(&normalized), "host {host:?}");
    }
}

/// IPv6 与 IPv4 的分流走同一个匹配入口：域名同样去掉末尾的点、转小写
#[test]
fn v6_decisions_normalize_host_like_v4() {
    let cfg = Config::parse(b"rules: ['DOMAIN-SUFFIX,example.com,REJECT', 'MATCH,DIRECT']").unwrap();
    let (s4, d4) = ("10.0.0.1:40000".parse().unwrap(), "198.51.100.1:443".parse().unwrap());
    let (s6, d6) = ("[fdfe:dcba:9876::1]:40000".parse().unwrap(), "[2001:db8::1]:443".parse().unwrap());
    for host in ["www.example.com", "WWW.Example.COM.", "example.com."] {
        let v4 = cfg.decide_http(s4, d4, false, host, None, true, true).unwrap().target;
        assert!(matches!(v4, Target::Reject), "{host}");
        assert!(matches!(cfg.decide_v6(s6, d6, false, host).target, Target::Reject), "{host}");
        assert!(matches!(cfg.decide_named6(s6, d6, false, host, true).unwrap().target, Target::Reject), "{host}");
    }
    assert!(matches!(cfg.decide_v6(s6, d6, false, "other.org").target, Target::Direct));
}

/// REJECT-DROP 与 PASS 是内置目标：前者丢弃，后者让命中的规则当作没命中、接着往下匹配
#[test]
fn reject_drop_and_pass_are_builtin_targets() {
    let cfg = Config::parse(
        br#"{"proxies":[{"name":"p","type":"socks5","server":"127.0.0.1","port":1080}],
            "proxy-groups":[{"name":"G","type":"select","proxies":["PASS","p"]},{"name":"Block","type":"select","proxies":["REJECT-DROP","REJECT"]}],
            "rules":["DOMAIN,drop.test,REJECT-DROP","DOMAIN,pass.test,PASS","DOMAIN,pass.test,p","DOMAIN,group.test,G","DOMAIN,group.test,Block","MATCH,PASS"]}"#,
    )
    .unwrap();
    let (src, dst) = ("10.0.0.1:40000".parse().unwrap(), "198.51.100.1:443".parse().unwrap());
    let decide = |host: &str| cfg.decide_http(src, dst, false, host, None, false, true).unwrap();
    assert!(matches!(decide("drop.test").target, Target::Drop));
    // PASS 规则跳过，落到下一条同域名规则
    let passed = decide("pass.test");
    assert!(matches!(passed.target, Target::Proxy(0)));
    assert_eq!(passed.rule.as_deref().unwrap().1, "pass.test");
    // 组选中 PASS 时同样继续往下；下一条指向的组选中了 REJECT-DROP
    assert!(matches!(decide("group.test").target, Target::Drop));
    // 兜底规则也是 PASS：没有规则可继续，按直连
    assert!(matches!(decide("other.test").target, Target::Direct));
    assert!(Target::Drop.rejects() && Target::Reject.rejects() && !Target::Pass.rejects());
    // 按名字直接取目标（dialer-proxy 等）时 PASS 当直连
    assert!(matches!(cfg.target("PASS"), Some(Target::Direct)));
    assert!(matches!(cfg.target("REJECT-DROP"), Some(Target::Drop)));
    // 节点不能占用内置名字
    assert!(Config::parse(br#"{"proxies":[{"name":"PASS","type":"socks5","server":"127.0.0.1","port":1080}]}"#).is_err());
}

/// 写错的、不认识的、指向不存在目标的规则跳过并告警，其余规则照常生效；新增的四种规则可用
#[test]
fn broken_rules_are_skipped_with_warnings_and_new_rule_types_match() {
    let raw = serde_json::json!({
        "rules":[
            "SCRIPT,quic,REJECT",
            "DOMAIN,missing.test,no-such-group",
            "DOMAIN-SUFFIX",
            "IP-SUFFIX,8.8.8.8/24,REJECT",
            "SRC-IP-SUFFIX,0.0.0.9/8,REJECT-DROP",
            "IP-SUFFIX,::1/16,REJECT",
            "PROCESS-NAME-WILDCARD,*.exe,REJECT",
            "SUB-RULE,(NETWORK,TCP),sub",
            "MATCH,DIRECT"],
        "sub-rules":{"sub":["BOGUS-TYPE,x,REJECT","DOMAIN,sub.test,REJECT"]}});
    let cfg = Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap();
    assert_eq!(
        cfg.rule_warnings,
        vec![
            ("规则 1".to_owned(), "规则类型不受支持"),
            ("规则 2".to_owned(), "指向的目标不存在"),
            ("规则 3".to_owned(), "写法有误"),
            ("子规则 sub 1".to_owned(), "规则类型不受支持"),
        ]
    );
    let decide = |src: &str, dst: &str, host: &str| {
        cfg.decide_http(src.parse().unwrap(), dst.parse().unwrap(), false, host, None, true, true).unwrap().target
    };
    // IP-SUFFIX 看地址的低位（/24 即后三个字节）：x.8.8.8 命中，x.8.8.9 不命中
    assert!(matches!(decide("10.0.0.1:1", "1.8.8.8:443", ""), Target::Reject));
    assert!(matches!(decide("10.0.0.1:1", "1.8.8.9:443", ""), Target::Direct));
    assert!(matches!(decide("10.0.0.9:1", "1.2.3.4:443", ""), Target::Drop));
    // 子规则里坏的那条跳过，后面那条照常
    assert!(matches!(decide("10.0.0.1:1", "1.2.3.4:443", "sub.test"), Target::Reject));
    assert!(matches!(decide("10.0.0.1:1", "1.2.3.4:443", "missing.test"), Target::Direct));
    // 位数越界仍算写法有误
    let cfg = Config::parse(b"rules: ['IP-SUFFIX,8.8.8.8/33,REJECT','MATCH,DIRECT']").unwrap();
    assert_eq!(cfg.rule_warnings.len(), 1);
    // 控制面把跳过的规则并入订阅告警
    let view = crate::control::compile_view(&raw).unwrap();
    let skipped: Vec<_> = view["profile-warnings"].as_array().unwrap().iter().filter(|w| w["code"] == "rule-skipped").collect();
    assert_eq!(skipped.len(), 4);
    assert_eq!(skipped[1]["node"], "规则 2");
    assert!(skipped[1]["message"].as_str().unwrap().contains("目标不存在"));
}

/// 换配置后按（类型, 服务器, 端口）认出只是改了名字的节点
#[test]
fn renamed_nodes_are_recognised_by_type_server_and_port() {
    let profile = |nodes: &[(&str, &str, u16)]| {
        let proxies: Vec<_> = nodes
            .iter()
            .map(|(name, server, port)| serde_json::json!({"name":name,"type":"socks5","server":server,"port":port}))
            .collect();
        Config::parse(&serde_json::to_vec(&serde_json::json!({"proxies":proxies,"rules":["MATCH,DIRECT"]})).unwrap()).unwrap()
    };
    let old = profile(&[("香港 398G", "hk.test", 443), ("东京", "jp.test", 443), ("甲", "dup.test", 1), ("乙", "dup.test", 1), ("下线", "gone.test", 9)]);
    let new = profile(&[("新节点", "new.test", 443), ("香港 397G", "hk.test", 443), ("东京", "jp.test", 443), ("丙", "dup.test", 1), ("丁", "dup.test", 1)]);
    assert_eq!(new.renamed_from(&old), std::collections::HashMap::from([("香港 397G".to_owned(), "香港 398G".to_owned())]));
    // 旧名在新配置里还在（换给了别的节点）：不认
    let swapped = profile(&[("东京", "hk.test", 443), ("香港 398G", "jp.test", 443)]);
    assert!(swapped.renamed_from(&old).is_empty());
    assert!(old.renamed_from(&old).is_empty());
}

/// 主控开「节点名称追加流量与有效期」后的改名：规则与 Flutter 侧 renamedNodes 同一套（selection_sync_test.dart 里同样几种情形）
#[test]
fn renamed_nodes_follow_the_flutter_rules() {
    use serde_json::json;
    use std::collections::HashMap;
    let cfg = |proxies: serde_json::Value| {
        Config::parse(&serde_json::to_vec(&json!({"proxies":proxies,"rules":["MATCH,DIRECT"]})).unwrap()).unwrap()
    };
    let map = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
        pairs.iter().map(|(new, old)| (new.to_string(), old.to_string())).collect()
    };
    let trojan = |name: &str, server: &str, sni: &str| {
        json!({"name":name,"type":"trojan","server":server,"port":443,"password":"p","sni":sni})
    };
    let ss = |name: &str, server: &str, password: &str| {
        json!({"name":name,"type":"ss","server":server,"port":1,"cipher":"aes-128-gcm","password":password})
    };

    // 去掉流量 / 有效期尾缀，重名的 (n) 留着
    for (name, base) in [
        ("香港 01 75.9GB📊 12天⏳", "香港 01"),
        ("香港 01 72.5%📊 20261028⏳", "香港 01"),
        ("美国 398.22GB📊 26Days⏳", "美国"),
        ("香港 01 75.9GB📊 12天⏳ (2)", "香港 01 (2)"),
        ("香港 01 512.0MB📊", "香港 01"),
        ("香港 01 12天⏳", "香港 01"),
        ("香港 01 75.9GB", "香港 01 75.9GB"),
    ] {
        assert_eq!(crate::config::base_node_name(name), base, "{name}");
    }

    // 同一个 443 按 SNI 分流、订阅多了节点：按内容认回每一个
    let old = cfg(json!([
        trojan("香港 01 75.9GB📊 12天⏳", "hk.test", "a.test"),
        trojan("香港 02 75.9GB📊 12天⏳", "hk.test", "b.test"),
        trojan("日本 72.5%📊 20261028⏳", "jp.test", "jp.test"),
        trojan("香港 01 75.9GB📊 12天⏳ (2)", "hk2.test", "hk2.test"),
    ]));
    let new = cfg(json!([
        ss("新节点", "new.test", "p"),
        trojan("香港 01 75.8GB📊 11天⏳", "hk.test", "a.test"),
        trojan("香港 02 75.8GB📊 11天⏳", "hk.test", "b.test"),
        trojan("日本 71.0%📊 20261028⏳", "jp.test", "jp.test"),
        trojan("香港 01 75.8GB📊 11天⏳ (2)", "hk2.test", "hk2.test"),
    ]));
    assert_eq!(
        new.renamed_from(&old),
        map(&[
            ("香港 01 75.8GB📊 11天⏳", "香港 01 75.9GB📊 12天⏳"),
            ("香港 02 75.8GB📊 11天⏳", "香港 02 75.9GB📊 12天⏳"),
            ("日本 71.0%📊 20261028⏳", "日本 72.5%📊 20261028⏳"),
            ("香港 01 75.8GB📊 11天⏳ (2)", "香港 01 75.9GB📊 12天⏳ (2)"),
        ])
    );

    // 同一个 443 的节点内容也变了：按去掉尾缀的名字认
    let mut changed = trojan("香港 01 75.8GB📊 11天⏳", "hk.test", "a.test");
    changed["udp"] = json!(true);
    let mut changed2 = trojan("香港 02 75.8GB📊 11天⏳", "hk.test", "b.test");
    changed2["udp"] = json!(true);
    let two = cfg(json!([trojan("香港 01 75.9GB📊 12天⏳", "hk.test", "a.test"), trojan("香港 02 75.9GB📊 12天⏳", "hk.test", "b.test")]));
    assert_eq!(
        cfg(json!([changed, changed2])).renamed_from(&two),
        map(&[("香港 01 75.8GB📊 11天⏳", "香港 01 75.9GB📊 12天⏳"), ("香港 02 75.8GB📊 11天⏳", "香港 02 75.9GB📊 12天⏳")])
    );

    // 内容完全一样的几个：整份只差名字时按位置认，名单一变就不认
    let same = cfg(json!([trojan("香港 75.9GB📊", "hk.test", "a.test"), trojan("香港 12.0GB📊", "hk.test", "a.test")]));
    let renamed_only = cfg(json!([trojan("香港 75.8GB📊", "hk.test", "a.test"), trojan("香港 11.9GB📊", "hk.test", "a.test")]));
    assert_eq!(renamed_only.renamed_from(&same), map(&[("香港 75.8GB📊", "香港 75.9GB📊"), ("香港 11.9GB📊", "香港 12.0GB📊")]));
    let grown = cfg(json!([
        ss("新节点", "new.test", "p"),
        trojan("香港 75.8GB📊", "hk.test", "a.test"),
        trojan("香港 11.9GB📊", "hk.test", "a.test"),
    ]));
    assert!(grown.renamed_from(&same).is_empty());

    // 增删节点错位：去掉了 01、末尾加了 03，不按位置把 01 迁到 02 上
    let shifted = cfg(json!([trojan("香港 02 75.8GB📊", "hk.test", "b.test"), trojan("香港 03 75.8GB📊", "hk.test", "c.test")]));
    let before_shift = cfg(json!([trojan("香港 01 75.9GB📊", "hk.test", "a.test"), trojan("香港 02 75.9GB📊", "hk.test", "b.test")]));
    assert_eq!(shifted.renamed_from(&before_shift), map(&[("香港 02 75.8GB📊", "香港 02 75.9GB📊")]));

    // dialer-proxy 指向改了名的节点：按位置比
    let mut via_old = trojan("落地 75.9GB📊 12天⏳", "land.test", "land.test");
    via_old["dialer-proxy"] = json!("入口 75.9GB📊");
    let mut via_new = trojan("落地 75.8GB📊 11天⏳", "land.test", "land.test");
    via_new["dialer-proxy"] = json!("入口 75.8GB📊");
    let old = cfg(json!([ss("入口 75.9GB📊", "entry.test", "p"), via_old, trojan("落地 12.0GB📊 3天⏳", "land.test", "land.test")]));
    let new = cfg(json!([
        ss("入口 75.8GB📊", "entry.test", "p"),
        via_new,
        trojan("落地 11.9GB📊 2天⏳", "land.test", "land.test"),
        ss("新节点", "new.test", "p"),
    ]));
    assert_eq!(
        new.renamed_from(&old),
        map(&[
            ("入口 75.8GB📊", "入口 75.9GB📊"),
            ("落地 75.8GB📊 11天⏳", "落地 75.9GB📊 12天⏳"),
            ("落地 11.9GB📊 2天⏳", "落地 12.0GB📊 3天⏳"),
        ])
    );

    // 单射：「日本」按内容像「香港 75.8」，「香港 75.9」按名字像它，分不清就都不认
    let old = cfg(json!([ss("日本 75.9GB📊", "jp.test", "a"), ss("香港 75.9GB📊", "jp.test", "b")]));
    let new = cfg(json!([ss("香港 75.8GB📊", "jp.test", "a"), ss("其它", "jp.test", "c")]));
    assert!(new.renamed_from(&old).is_empty());
}
