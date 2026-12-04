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
 let auth=ws.next().await.unwrap().unwrap().into_data();assert_eq!(&auth[..8],&[0;8]);let data=open(&from_client,counter(0),&mut auth[8..].to_vec()).unwrap();assert_eq!(data["rt"],"test-readonly");assert!(data["token"].is_null());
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
 assert!(panel::override_ips("peer.test",443).is_none());assert_eq!(panel::override_ips("PEER.test.",8443).unwrap()[0].to_string(),"192.0.2.9");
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
    let ip = |s: &str, p: u16| panel::override_ips(s, p).map(|v| v.iter().map(ToString::to_string).collect::<Vec<_>>());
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
        json!({"op":"pin","chainId":7,"ip":"2001:db8::1"}),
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
    assert!(panel::override_ips("hk-entry.test", 50520).is_none());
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
