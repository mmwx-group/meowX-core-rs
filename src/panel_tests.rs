use super::*;
use crate::{
    control::RT,
    panel::{self, Channel},
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[test]
fn signed_panel_push_survives_restart_and_stale_ack() {
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    panel::running(false);
    panel::home(tmp.path()).unwrap();
    RT.block_on(async {
 let net=TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=net.local_addr().unwrap();
 let c=Channel{base:format!("http://{addr}"),rt:"test-readonly".into(),..Default::default()};
 let signer=Ed25519KeyPair::from_seed_unchecked(&[11;32]).unwrap();let license=signer.public_key().as_ref().to_vec();
 let master=StaticSecret::from([18;32]);let public=PublicKey::from(&master);
 let key=STANDARD.encode(public.as_bytes());let exp=now()/1000+300;let signed=format!("mmx-cert-v1\n{key}\n127.0.0.1\n{exp}");
 let cert=json!({"masterPub":key,"expireUnix":exp,"domain":"127.0.0.1","sig":STANDARD.encode(signer.sign(signed.as_bytes()).as_ref())});
 let parsed:Cert=serde_json::from_value(cert.clone()).unwrap();assert!(parsed.verify("other.test",&license).is_err());assert!(parsed.verify("127.0.0.1",&[0;32]).is_err());
 panel::action(&json!({"op":"configure","activeSource":c.base,"channels":[&c],"subs":[{"base":c.base,"key":"sub","rev":"a"}]}),None).unwrap();
 let peer=tokio::spawn(async move{
 let (raw,_)=net.accept().await.unwrap();let mut reader=BufReader::new(raw);let mut line=String::new();reader.read_line(&mut line).await.unwrap();assert!(line.starts_with("GET /api/secure/cert "));
 loop{line.clear();reader.read_line(&mut line).await.unwrap();if line=="\r\n"{break}}let body=cert.to_string();reader.into_inner().write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
 let (raw,_)=net.accept().await.unwrap();let mut ws=tokio_tungstenite::accept_hdr_async(raw,|r:&tokio_tungstenite::tungstenite::handshake::server::Request,response|{assert_eq!(r.uri(),"/api/secure/ws");Ok(response)}).await.unwrap();
 let hello=ws.next().await.unwrap().unwrap().into_data();let ephemeral=PublicKey::from(<[u8;32]>::try_from(hello.as_ref()).unwrap());
 let shared=master.diffie_hellman(&ephemeral);let salt=[hello.as_ref(),public.as_bytes()].concat();
 let from_client=derive(shared.as_bytes(),&salt,b"mmx-secure-ws-c2s-v1").unwrap();let to_client=derive(shared.as_bytes(),&salt,b"mmx-secure-ws-s2c-v1").unwrap();
 let auth=ws.next().await.unwrap().unwrap().into_data();assert_eq!(&auth[..8],&[0;8]);let data=open(&from_client,counter(0),&mut auth[8..].to_vec()).unwrap();assert_eq!(data["rt"],"test-readonly");assert!(data["token"].is_null());assert_eq!(data["caps"],json!(["entry_v2","sub_v2","ack","po0_v2"]));
 let frame=|n:u64,r:&str|[n.to_be_bytes().as_slice(),&seal(&to_client,counter(n),&json!({"type":"subscription_changed","subs":[{"key":"sub","rev":r}]})).unwrap()].concat();
 for b in [frame(0,"b"),frame(0,"forged-replay"),{let mut b=frame(1,"tampered");b[12]^=1;b},frame(1,"c")]{ws.send(Message::Binary(b.into())).await.unwrap()}
 ws.close(None).await.unwrap();
 });
 let mut received=Vec::new();
 timeout(Duration::from_secs(8),listen(&c,&license,||{},|v,t|{
 received.push(v["subs"][0]["rev"].clone());panel::test_apply(&c,v,t)
 })).await.unwrap().unwrap();peer.await.unwrap();assert_eq!(received,vec![json!("b"),json!("c")]);
 let events=crate::observe::events();assert!(events.as_array().unwrap().iter().any(|e|e["data"]["type"]=="meowSubChanged" && e["data"]["data"]["rev"]=="c"));
 let empty=tempfile::tempdir().unwrap();panel::home(empty.path()).unwrap();panel::home(tmp.path()).unwrap();
 let pending=panel::action(&json!({"op":"pending"}),None).unwrap();assert_eq!(pending["items"][0]["rev"],"c");
 for (rev,removed) in [("b",0),("c",1)]{assert_eq!(panel::action(&json!({"op":"ack","items":[{"base":c.base,"key":"sub","rev":rev}]}),None).unwrap()["removed"],removed)}
 let ack=panel::test_apply(&c,json!({"type":"entry_failover","rev":17,"chainId":4,"domain":"peer.test","ports":[8443],"healthyIPs":["192.0.2.9"]}),now()).unwrap();assert_eq!(ack[0]["rev"],17);
 assert!(panel::override_ips("peer.test",443,true).is_none());assert_eq!(panel::override_ips("PEER.test.",8443,true).unwrap()[0].to_string(),"192.0.2.9");
 });
    panel::action(&json!({"op":"configure","channels":[]}), None).unwrap();
}

/// 主控通知的素材（规格 miaomiaowuC Design/panel-notices.md）：推送来的、换上了的入口切换逐条交出去（带变没变、在不在配置里）；
/// 连上时的快照、rev 不比手上大的重发不交；不认识的 type 带标题才交。
#[test]
fn pushed_entry_changes_and_titled_messages_become_notices() {
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    panel::running(false);
    panel::home(tmp.path()).unwrap();
    let c = Channel {
        base: "https://panel.test".into(),
        token: "t".into(),
        ..Default::default()
    };
    let other = Channel {
        base: "https://other-panel.test".into(),
        token: "t".into(),
        ..Default::default()
    };
    panel::action(
        &json!({"op":"configure","activeSource":c.base,"channels":[&c,&other]}),
        None,
    )
    .unwrap();
    let _ = panel::test_notices(&[]);
    let nodes = [("HK.test.", 443)];
    let push = |ch: &Channel, v: Value| {
        panel::test_apply(ch, v, now()).unwrap();
        panel::test_notices(&nodes)
    };
    let entry = |ips: Value, names: Value, reason: &str, ips_changed: bool, ports_changed: bool, in_config: bool| {
        json!({"kind":"entry","base":c.base,"server":"hk.test","ips":ips,"names":names,"reason":reason,
            "ipsChanged":ips_changed,"portsChanged":ports_changed,"inConfig":in_config})
    };
    // 连上时的快照：不是刚发生的事
    assert!(push(&c, json!({"type":"entry_snapshot","ready":true,"entries":[{"server":"hk.test","chainId":1,"ips":["203.0.113.7"],"rev":100}]})).is_empty());
    // 推送：IP 真的变了；重复的 IP 只算一个，名称表里不在新集合里的那一项不带
    assert_eq!(
        push(&c, json!({"type":"entry_failover","domain":"HK.test.","healthyIPs":["203.0.113.8","203.0.113.8"],"chainId":1,"rev":200,
            "reason":" 入口故障 ","names":{"203.0.113.8":"香港 B","203.0.113.7":"香港 A"}})),
        vec![entry(json!(["203.0.113.8"]), json!({"203.0.113.8":"香港 B"}), "入口故障", true, false, true)]
    );
    // 同一组 IP 换了个 rev 的重发：交过去，但标着没变
    assert_eq!(
        push(&c, json!({"type":"entry_failover","domain":"hk.test","healthyIPs":["203.0.113.8"],"chainId":1,"rev":300})),
        vec![entry(json!(["203.0.113.8"]), json!({}), "", false, false, true)]
    );
    // rev 不比手上大（旧的、同一个 rev 的重发）：不交
    assert!(push(&c, json!({"type":"entry_failover","domain":"hk.test","healthyIPs":["203.0.113.9"],"chainId":1,"rev":250})).is_empty());
    assert!(push(&c, json!({"type":"entry_failover","domain":"hk.test","healthyIPs":["203.0.113.8"],"chainId":1,"rev":300})).is_empty());
    // 不在当前配置里的键；不是当前订阅的主控推来的
    let n = push(&c, json!({"type":"entry_failover","domain":"elsewhere.test","healthyIPs":["203.0.113.1"],"chainId":2,"rev":100}));
    assert_eq!((n.len(), &n[0]["ipsChanged"], &n[0]["inConfig"]), (1, &json!(true), &json!(false)));
    let n = push(&other, json!({"type":"entry_failover","domain":"hk.test","healthyIPs":["203.0.113.2"],"chainId":3,"rev":100}));
    assert_eq!((n.len(), &n[0]["base"], &n[0]["inConfig"]), (1, &json!(other.base), &json!(false)));
    // 撤销覆盖
    assert_eq!(
        push(&c, json!({"type":"entry_failover","domain":"hk.test","healthyIPs":[],"chainId":1,"rev":400})),
        vec![entry(json!([]), json!({}), "", true, false, true)]
    );
    // 入口端口变了、节点端口不在里面：标着端口变了、不在配置里
    assert_eq!(
        push(&c, json!({"type":"entry_failover","domain":"hk.test","healthyIPs":["203.0.113.8"],"ports":[8443],"chainId":1,"rev":500})),
        vec![entry(json!(["203.0.113.8"]), json!({}), "", true, true, false)]
    );
    // 不认识的 type：带标题的交，不带的、标题不是字符串的忽略
    assert!(push(&c, json!({"type":"dashboard_invalidate","x":1})).is_empty());
    assert!(push(&c, json!({"type":"maintenance","title":5,"body":"x"})).is_empty());
    // 主控改了 po0 配置：只带 kind 与主控地址
    assert_eq!(push(&c, json!({"type":"po0_changed"})), vec![json!({"kind":"po0_changed","base":c.base})]);
    assert_eq!(
        push(&c, json!({"type":"maintenance","title":" 维护通知 ","body":"今晚 2 点重启"})),
        vec![json!({"kind":"text","base":c.base,"type":"maintenance","title":"维护通知","body":"今晚 2 点重启"})]
    );
    panel::action(&json!({"op":"configure","channels":[]}), None).unwrap();
}

/// 管理员自选入口（规格 miaomiaowuC Design/entry-pick.md §2 / §6）：固定生效只用那个 IP、同链节点一起换；
/// 固定的 IP 变异常 / 移出入口组 / 链没了时回退且只回退一次；没有候选时拒绝；落盘读回；退出登录清掉；同 rev 的补字段不回执。
#[test]
fn entry_pin_resolve_fallback_and_persist() {
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    panel::running(false);
    panel::home(tmp.path()).unwrap();
    let _ = crate::observe::events();
    let c = Channel {
        base: "https://pin-panel.test".into(),
        token: "admin".into(),
        ..Default::default()
    };
    panel::action(&json!({"op":"configure","activeSource":c.base,"channels":[&c]}), None).unwrap();
    let cands = |d_healthy: bool, c_healthy: bool| {
        json!([
            {"ip":"203.0.113.11","name":"香港入口 A","healthy":true,"exitMs":38},
            {"ip":"203.0.113.12","name":"香港入口 B","healthy":true,"exitMs":52},
            {"ip":"198.51.100.7","name":"深圳入口 C","healthy":c_healthy,"exitMs":31},
            {"ip":"198.51.100.9","name":"广州入口 D","healthy":d_healthy}])
    };
    let snapshot = json!({"type":"entry_snapshot","ready":true,"entries":[
        {"server":"hk-entry.test","chainId":7,"ips":["203.0.113.11"],"rev":100,"ports":[50520],
         "names":{"203.0.113.11":"香港入口 A"},"group":"香港入口组","strategy":"lowest_latency","candidates":cands(false, true)},
        {"server":"hk-entry2.test","chainId":7,"ips":["203.0.113.11"],"rev":100,"ports":[50521],"candidates":cands(false, true)},
        {"server":"plain.test","chainId":9,"ips":["192.0.2.1","192.0.2.2"],"rev":100,"ports":[443]}]});
    panel::test_apply(&c, snapshot.clone(), now()).unwrap();
    let ip = |s: &str, p: u16| panel::override_ips(s, p, true).map(|v| v.iter().map(ToString::to_string).collect::<Vec<_>>());
    assert_eq!(ip("hk-entry.test", 50520).unwrap(), ["203.0.113.11"]);
    // 记录里带上了候选、组名、策略
    let entries = panel::action(&json!({"op":"entries"}), None).unwrap();
    let hk = entries["entries"].as_array().unwrap().iter().find(|e| e["server"] == "hk-entry.test").unwrap().clone();
    assert_eq!((hk["group"].as_str(), hk["strategy"].as_str(), hk["candidates"][2]["exitMs"].as_i64()), (Some("香港入口组"), Some("lowest_latency"), Some(31)));
    assert!(hk["pinned"].is_null());
    // 拒绝：没有候选的链、不健康的、不在候选里的、IPv6、没有 chainId
    for bad in [
        json!({"op":"pin","chainId":9,"ip":"192.0.2.1"}),
        json!({"op":"pin","chainId":7,"ip":"198.51.100.9"}),
        json!({"op":"pin","chainId":7,"ip":"192.0.2.77"}),
        json!({"op":"pin","ip":"198.51.100.7"}),
    ] {
        assert!(panel::action(&bad, None).is_err(), "{bad}");
    }
    // 固定：同一条链的两个节点都只用固定的 IP；别的链不受影响
    panel::action(&json!({"op":"pin","chainId":7,"ip":"198.51.100.7"}), None).unwrap();
    assert_eq!(ip("hk-entry.test", 50520).unwrap(), ["198.51.100.7"]);
    assert_eq!(ip("hk-entry2.test", 50521).unwrap(), ["198.51.100.7"]);
    assert_eq!(ip("plain.test", 443).unwrap(), ["192.0.2.1", "192.0.2.2"]);
    let entries = panel::action(&json!({"op":"entries"}), None).unwrap();
    assert!(entries["entries"].as_array().unwrap().iter().filter(|e| e["chainId"] == 7).all(|e| e["pinned"] == "198.51.100.7"));
    // 落盘读回
    let empty = tempfile::tempdir().unwrap();
    panel::home(empty.path()).unwrap();
    assert!(panel::override_ips("hk-entry.test", 50520, true).is_none());
    panel::home(tmp.path()).unwrap();
    assert_eq!(ip("hk-entry.test", 50520).unwrap(), ["198.51.100.7"]);
    // 主控换入口（新 rev）：固定照旧，主控的覆盖照样换上
    let ack = panel::test_apply(&c, json!({"type":"entry_failover","domain":"hk-entry.test","healthyIPs":["203.0.113.12"],"chainId":7,"rev":200,
        "ports":[50520],"reason":"failover","candidates":cands(false, true)}), now()).unwrap();
    assert_eq!(ack.len(), 1);
    assert_eq!(ip("hk-entry.test", 50520).unwrap(), ["198.51.100.7"]);
    // 同 rev 的补字段（reason:"probe"）：固定的 C 变异常 → 回退、不回执
    let _ = crate::observe::events();
    let ack = panel::test_apply(&c, json!({"type":"entry_failover","domain":"hk-entry.test","healthyIPs":["203.0.113.12"],"chainId":7,"rev":200,
        "ports":[50520],"reason":"probe","names":{"203.0.113.12":"香港入口 B"},"candidates":cands(false, false)}), now()).unwrap();
    assert!(ack.is_empty());
    assert_eq!(ip("hk-entry.test", 50520).unwrap(), ["203.0.113.12"]);
    let released = |events: Value| -> Vec<Value> {
        events.as_array().unwrap().iter().filter(|e| e["data"]["type"] == "meowEntryPinReleased").map(|e| e["data"]["data"].clone()).collect()
    };
    let ev = released(crate::observe::events());
    assert_eq!(ev.len(), 1);
    assert_eq!((ev[0]["reason"].as_str(), ev[0]["name"].as_str(), ev[0]["chainId"].as_i64()), (Some("unhealthy"), Some("深圳入口 C"), Some(7)));
    assert_eq!(ev[0]["follow"], json!(["香港入口 B（203.0.113.12）"]));
    // 只回退一次：再来一条同样的不再提醒
    panel::test_apply(&c, json!({"type":"entry_failover","domain":"hk-entry.test","healthyIPs":["203.0.113.12"],"chainId":7,"rev":200,
        "ports":[50520],"reason":"probe","candidates":cands(false, false)}), now()).unwrap();
    assert!(released(crate::observe::events()).is_empty());
    // 恢复健康后不会自动再固定回去
    panel::test_apply(&c, json!({"type":"entry_failover","domain":"hk-entry.test","healthyIPs":["203.0.113.12"],"chainId":7,"rev":200,
        "ports":[50520],"reason":"probe","candidates":cands(false, true)}), now()).unwrap();
    assert_eq!(ip("hk-entry.test", 50520).unwrap(), ["203.0.113.12"]);
    // 移出入口组
    panel::action(&json!({"op":"pin","chainId":7,"ip":"203.0.113.11"}), None).unwrap();
    panel::test_apply(&c, json!({"type":"entry_failover","domain":"hk-entry.test","healthyIPs":["203.0.113.12"],"chainId":7,"rev":300,
        "ports":[50520],"candidates":[{"ip":"203.0.113.12","healthy":true},{"ip":"198.51.100.7","healthy":true}]}), now()).unwrap();
    let ev = released(crate::observe::events());
    assert_eq!((ev.len(), ev[0]["reason"].as_str()), (1, Some("removed")));
    // 链没了（ready:true 快照里没有它）
    panel::action(&json!({"op":"pin","chainId":7,"ip":"198.51.100.7"}), None).unwrap();
    panel::test_apply(&c, json!({"type":"entry_snapshot","ready":true,"entries":[
        {"server":"plain.test","chainId":9,"ips":["192.0.2.1"],"rev":400,"ports":[443]}]}), now() + 1).unwrap();
    let ev = released(crate::observe::events());
    assert_eq!((ev.len(), ev[0]["reason"].as_str(), ev[0]["name"].as_str()), (1, Some("deleted"), Some("深圳入口 C")));
    // 恢复跟随主控
    panel::test_apply(&c, snapshot, now() + 2).unwrap();
    panel::action(&json!({"op":"pin","chainId":7,"ip":"198.51.100.7"}), None).unwrap();
    assert_eq!(panel::action(&json!({"op":"unpin","chainId":7}), None).unwrap()["removed"], 1);
    assert_eq!(ip("hk-entry.test", 50520).unwrap(), ["203.0.113.11"]);
    assert_eq!(panel::action(&json!({"op":"unpin","chainId":7}), None).unwrap()["removed"], 0);
    // 退出登录：连同覆盖表清掉，不提醒
    panel::action(&json!({"op":"pin","chainId":7,"ip":"198.51.100.7"}), None).unwrap();
    panel::action(&json!({"op":"clear","source":c.base}), None).unwrap();
    assert!(released(crate::observe::events()).is_empty());
    panel::home(empty.path()).unwrap();
    panel::home(tmp.path()).unwrap();
    let disk: Value = serde_json::from_slice(&std::fs::read(tmp.path().join("meowx-panel-state.json")).unwrap()).unwrap();
    assert_eq!(disk["pins"], json!([]));
    panel::action(&json!({"op":"configure","channels":[]}), None).unwrap();
}

/// 本机到入口的延迟：只测健康的候选、并发、连不上的不带 ms
#[test]
fn entry_probe_measures_healthy_candidates() {
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    panel::running(false);
    panel::home(tmp.path()).unwrap();
    let c = Channel {
        base: "https://probe-panel.test".into(),
        token: "admin".into(),
        ..Default::default()
    };
    panel::action(&json!({"op":"configure","activeSource":c.base,"channels":[&c]}), None).unwrap();
    RT.block_on(async {
        let net = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = net.local_addr().unwrap().port();
        // 另一个本地地址上同一端口没人听：连不上
        panel::test_apply(&c, json!({"type":"entry_snapshot","ready":true,"entries":[
            {"server":"probe.test","chainId":5,"ips":["127.0.0.1"],"rev":1,"ports":[port],"candidates":[
                {"ip":"127.0.0.1","healthy":true},{"ip":"127.0.0.2","healthy":true},{"ip":"192.0.2.55","healthy":false}]}]}), now()).unwrap();
        let r = panel::test_probe(&json!({"op":"probe","chainId":5}), Duration::from_millis(500)).await.unwrap();
        let rows = r["results"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{r}");
        assert_eq!(rows[0]["ip"], "127.0.0.1");
        assert!(rows[0]["ms"].as_u64().is_some_and(|ms| ms >= 1));
        assert_eq!(rows[1]["ip"], "127.0.0.2");
        assert!(rows[1]["ms"].is_null(), "{r}");
        assert!(panel::test_probe(&json!({"op":"probe","chainId":6}), Duration::from_millis(500)).await.is_err());
        drop(net);
    });
    panel::action(&json!({"op":"configure","channels":[]}), None).unwrap();
}

/// 入口覆盖的 IPv6：主控推来的 IPv6 入口不丢、可以固定 IPv6 候选；IPv6 关着时去掉 IPv6 入口，
/// 全是 IPv6 就当没有覆盖（退回 DNS / 原地址），固定的是 IPv6 时照旧用主控的集合、固定不清
#[test]
fn entry_ipv6_override_and_pin() {
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    panel::running(false);
    panel::home(tmp.path()).unwrap();
    let c = Channel {
        base: "https://v6-panel.test".into(),
        token: "admin".into(),
        ..Default::default()
    };
    panel::action(&json!({"op":"configure","activeSource":c.base,"channels":[&c]}), None).unwrap();
    let cands = json!([
        {"ip":"[2001:DB8::11]","name":"香港入口 A6","healthy":true},
        {"ip":"203.0.113.11","name":"香港入口 A","healthy":true},
        {"ip":"2001:db8::12","name":"香港入口 B6","healthy":true}]);
    panel::test_apply(&c, json!({"type":"entry_snapshot","ready":true,"entries":[
        {"server":"dual.test","chainId":3,"ips":["2001:db8::11","203.0.113.11"],"rev":1,"ports":[443],"candidates":cands},
        {"server":"only6.test","chainId":4,"ips":["2001:db8::21"],"rev":1,"ports":[443]}]}), now()).unwrap();
    let ip = |s: &str, v6: bool| panel::override_ips(s, 443, v6).map(|v| v.iter().map(ToString::to_string).collect::<Vec<_>>());
    assert_eq!(ip("dual.test", true).unwrap(), ["2001:db8::11", "203.0.113.11"]);
    assert_eq!(ip("dual.test", false).unwrap(), ["203.0.113.11"]);
    assert_eq!(ip("only6.test", true).unwrap(), ["2001:db8::21"]);
    assert!(ip("only6.test", false).is_none(), "全是 IPv6、IPv6 关着：当没有覆盖");
    // 候选的 IPv6 写法规范化了（去方括号、小写）
    let entries = panel::action(&json!({"op":"entries"}), None).unwrap();
    let dual = entries["entries"].as_array().unwrap().iter().find(|e| e["server"] == "dual.test").unwrap().clone();
    assert_eq!(dual["candidates"][0]["ip"], "2001:db8::11");
    // 固定 IPv6：IPv6 关着时拒绝，开着时可以
    let off = crate::config::Config::parse(br#"{"ipv6":false,"proxies":[],"rules":["MATCH,DIRECT"]}"#).unwrap();
    let on = crate::config::Config::parse(br#"{"ipv6":true,"proxies":[],"rules":["MATCH,DIRECT"]}"#).unwrap();
    let pin6 = json!({"op":"pin","chainId":3,"ip":"2001:db8::12"});
    let err = panel::action(&pin6, Some(&off)).unwrap_err().to_string();
    assert!(err.contains("IPv6 已关闭"), "{err}");
    panel::action(&pin6, Some(&on)).unwrap();
    assert_eq!(ip("dual.test", true).unwrap(), ["2001:db8::12"]);
    // IPv6 关掉：照旧用主控集合里的 IPv4，固定留着
    assert_eq!(ip("dual.test", false).unwrap(), ["203.0.113.11"]);
    let entries = panel::action(&json!({"op":"entries"}), None).unwrap();
    assert!(entries["entries"].as_array().unwrap().iter().any(|e| e["pinned"] == "2001:db8::12"));
    panel::action(&json!({"op":"configure","channels":[]}), None).unwrap();
}

/// 自己拨号的路径（UDP 的 node_address / node_socket、链式第一跳、XHTTP 用的 node_ips）都取得到 IPv6 入口；
/// 在 ::1 上真实做一次 TCP（relay::dial_host）与 UDP（udp::node_socket）往返；IPv6 关着时退回原地址的解析
#[test]
fn entry_ipv6_reaches_every_dial_path() {
    use crate::relay::Network;
    use tokio::io::AsyncReadExt;
    #[derive(Clone)]
    struct Local;
    impl Network for Local {
        fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
            Ok(())
        }
        async fn resolve(&self, _: &str) -> io::Result<Vec<std::net::Ipv4Addr>> {
            Ok(vec![std::net::Ipv4Addr::LOCALHOST])
        }
        async fn resolve6(&self, _: &str) -> io::Result<Vec<std::net::Ipv6Addr>> {
            Ok(vec![])
        }
    }
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    panel::running(false);
    panel::home(tmp.path()).unwrap();
    let c = Channel {
        base: "https://v6-path.test".into(),
        token: "admin".into(),
        ..Default::default()
    };
    panel::action(&json!({"op":"configure","activeSource":c.base,"channels":[&c]}), None).unwrap();
    RT.block_on(async {
        let Ok(tcp) = TcpListener::bind("[::1]:0").await else {
            eprintln!("本机没有 IPv6 回环，跳过");
            return;
        };
        let port = tcp.local_addr().unwrap().port();
        let udp = tokio::net::UdpSocket::bind(("::1", port)).await.unwrap();
        panel::test_apply(&c, json!({"type":"entry_snapshot","ready":true,"entries":[
            {"server":"v6-entry.test","chainId":8,"ips":["::1"],"rev":1,"ports":[port],
             "candidates":[{"ip":"::1","healthy":true},{"ip":"127.0.0.1","healthy":true}]}]}), now()).unwrap();
        let raw = |v6: bool| json!({"ipv6":v6,"rules":["MATCH,DIRECT"],"proxies":[
            {"name":"entry","type":"socks5","server":"v6-entry.test","port":port,"udp":true},
            {"name":"exit6","type":"socks5","server":"::1","port":port,"udp":true}]});
        let cfg = std::sync::Arc::new(crate::config::Config::parse(&serde_json::to_vec(&raw(true)).unwrap()).unwrap());
        let off = std::sync::Arc::new(crate::config::Config::parse(&serde_json::to_vec(&raw(false)).unwrap()).unwrap());
        let v6: std::net::IpAddr = "::1".parse().unwrap();
        // 各条路径取到的地址
        assert_eq!(crate::relay::node_ips(&cfg, "v6-entry.test", port, &Local).await.unwrap(), [v6]);
        assert_eq!(crate::udp::node_address(&cfg, &cfg.proxies[0], &Local).await.unwrap(), (v6, port).into());
        assert_eq!(crate::udp::node_address(&cfg, &cfg.proxies[1], &Local).await.unwrap(), (v6, port).into());
        // 链式第一跳（前置节点带不了域名时本地取地址；带得了域名但有入口覆盖时也用覆盖）：IPv6 以字面量交给前置节点
        let expected = (std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, port), Some("::1".to_owned()));
        assert_eq!(crate::relay::chain_exit(&cfg, &cfg.proxies[0], false, &Local).await.unwrap(), expected);
        assert_eq!(crate::relay::chain_exit(&cfg, &cfg.proxies[0], true, &Local).await.unwrap(), expected);
        assert_eq!(crate::relay::hop_target("203.0.113.1".parse().unwrap(), 80).1, None);
        // IPv6 关着：覆盖全是 IPv6 → 退回原地址（这里的「系统解析」给 127.0.0.1）；IPv6 字面量的节点拨不了
        assert_eq!(crate::relay::node_ips(&off, "v6-entry.test", port, &Local).await.unwrap(), [std::net::IpAddr::from([127, 0, 0, 1])]);
        assert!(crate::udp::node_address(&off, &off.proxies[1], &Local).await.is_err());
        // 固定 IPv6 候选：同样只用它
        panel::action(&json!({"op":"pin","chainId":8,"ip":"::1"}), Some(&cfg)).unwrap();
        assert_eq!(crate::relay::node_ips(&cfg, "v6-entry.test", port, &Local).await.unwrap(), [v6]);

        // 探测 IPv6 候选（127.0.0.1 上同一端口没人听：连不上）
        let r = panel::test_probe(&json!({"chainId":8}), Duration::from_millis(500)).await.unwrap();
        let rows = r["results"].as_array().unwrap();
        assert_eq!(rows[0]["ip"], "::1");
        assert!(rows[0]["ms"].as_u64().is_some(), "{r}");
        // 真实 TCP：按入口覆盖连到 [::1]
        let accept = tokio::spawn(async move {
            // 先前探测连过一次，取最后一个连接
            let (mut s, peer) = loop {
                let (s, peer) = tcp.accept().await.unwrap();
                let mut probe = [0; 1];
                match tokio::time::timeout(Duration::from_millis(200), s.peek(&mut probe)).await {
                    Ok(Ok(0)) => continue,
                    _ => break (s, peer),
                }
            };
            assert!(peer.is_ipv6());
            tokio::io::AsyncWriteExt::write_all(&mut s, b"hello6").await.unwrap();
        });
        let mut stream = crate::relay::dial_host(&cfg, &Local, "v6-entry.test", port).await.unwrap();
        assert!(stream.peer_addr().unwrap().is_ipv6());
        let mut buf = [0; 6];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello6");
        accept.await.unwrap();
        // 真实 UDP：node_socket 开 v6 socket 连到 [::1]，往返一次
        let echo = tokio::spawn(async move {
            let mut b = [0; 64];
            let (n, from) = udp.recv_from(&mut b).await.unwrap();
            udp.send_to(&b[..n], from).await.unwrap();
        });
        let sock = crate::udp::node_socket(&cfg, &cfg.proxies[0], &Local).await.unwrap();
        sock.send(b"ping6").await.unwrap();
        let mut b = [0; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut b)).await.unwrap().unwrap();
        assert_eq!(&b[..n], b"ping6");
        echo.await.unwrap();
    });
    panel::action(&json!({"op":"configure","channels":[]}), None).unwrap();
}

/// 主控 RPC：证书只拉一次；主控换了密钥（回 400 bad envelope）就重拉证书重发一次；非 2xx 的业务应答照样解出来
#[test]
fn rpc_reuses_the_certificate_and_recovers_from_a_new_master_key() {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[12; 32]).unwrap();
    let license = signer.public_key().as_ref().to_vec();
    RT.block_on(async {
        let net = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/panel", net.local_addr().unwrap());
        let paths = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen = paths.clone();
        tokio::spawn(async move {
            let (mut master, mut calls) = (StaticSecret::from([21; 32]), 0);
            loop {
                let (raw, _) = net.accept().await.unwrap();
                let mut reader = BufReader::new(raw);
                let (mut line, mut length) = (String::new(), 0);
                reader.read_line(&mut line).await.unwrap();
                let path = line.split(' ').nth(1).unwrap().to_owned();
                loop {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0; length];
                tokio::io::AsyncReadExt::read_exact(&mut reader, &mut body).await.unwrap();
                seen.lock().unwrap().push(path.clone());
                let public = PublicKey::from(&master);
                let (status, reply) = if path == "/panel/api/secure/cert" {
                    let (key, exp) = (STANDARD.encode(public.as_bytes()), now() / 1000 + 300);
                    let sig = signer.sign(format!("mmx-cert-v1\n{key}\n127.0.0.1\n{exp}").as_bytes());
                    (200, json!({"masterPub":key,"expireUnix":exp,"domain":"127.0.0.1","sig":STANDARD.encode(sig)}).to_string().into_bytes())
                } else {
                    calls += 1;
                    if calls == 2 {
                        master = StaticSecret::from([22; 32]);
                        (400, br#"{"error":"bad envelope"}"#.to_vec())
                    } else {
                        let hello: [u8; 32] = body[..32].try_into().unwrap();
                        let shared = master.diffie_hellman(&PublicKey::from(hello));
                        let salt = [hello, *public.as_bytes()].concat();
                        let recv = derive(shared.as_bytes(), &salt, b"mmx-secure-rpc-c2s-v1").unwrap();
                        let send = derive(shared.as_bytes(), &salt, b"mmx-secure-rpc-s2c-v1").unwrap();
                        let inner = open(&recv, body[32..44].try_into().unwrap(), &mut body[44..].to_vec()).unwrap();
                        let nonce = random().unwrap();
                        (401, [&nonce[..], &seal(&send, nonce, &json!({"echo": inner})).unwrap()].concat())
                    }
                };
                let head = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
                reader.into_inner().write_all(&[head.as_bytes(), &reply].concat()).await.unwrap();
            }
        });
        let arg = json!({"base": base, "path": "/login", "payload": {"username": "a"}, "token": "t"});
        for _ in 0..2 {
            let v = rpc_with(&arg, &license).await.unwrap();
            assert_eq!(v["status"], 401);
            let echo = &v["body"]["echo"];
            assert_eq!((&echo["path"], &echo["method"], &echo["username"], &echo["token"]), (&json!("/login"), &json!("POST"), &json!("a"), &json!("t")));
        }
        let (cert, rpc) = ("/panel/api/secure/cert", "/panel/api/secure/rpc");
        assert_eq!(*paths.lock().unwrap(), [cert, rpc, rpc, cert, rpc]);
        assert!(rpc_with(&json!({"base": base.replace("127.0.0.1", "localhost"), "path": "/x"}), &license).await.is_err());
    });
}
