//! 与 Go 参照实现的向量（tests/resources/xwan-vectors.json）对照，以及对着它的测试服务端跑的端到端测试：
//! 环境变量 MEOW_TEST_XWAN 指向 xwsrv，它按目标主机名决定一条连接做什么，也能丢包、加延迟。
use super::{
    fec::coefficient,
    gf,
    obfs::{Disguise, Obfs},
    race,
    rx::Receiver,
    wire::{put_varint, request, varint, Packet, Record, Report, SYMBOL},
};
use crate::{
    config::{Config, Target},
    hysteria2::{session_tests::server_with, Head},
    nat::Flow,
    relay::{forward, Command, Network},
};
use bytes::Bytes;
use serde_json::{json, Value};
use std::{
    io::{self, BufRead},
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

fn hex(text: &Value) -> Vec<u8> {
    let text = text.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn number(v: &Value) -> i64 {
    v.as_i64().unwrap()
}
fn list(v: &Value) -> &[Value] {
    v.as_array().unwrap()
}
fn holes(v: &Value) -> Vec<(i64, u64)> {
    let mask = |v: &Value| u64::from_str_radix(v.as_str().unwrap(), 16).unwrap();
    list(v)
        .iter()
        .map(|h| (number(&h["block"]), mask(&h["mask"])))
        .collect()
}

#[test]
fn vectors_are_reproduced() {
    let v: Value =
        serde_json::from_slice(include_bytes!("../../tests/resources/xwan-vectors.json")).unwrap();
    for x in list(&v["varints"]) {
        let (value, mut bytes) = (x["value"].as_u64().unwrap(), Vec::new());
        put_varint(&mut bytes, value);
        assert_eq!(bytes, hex(&x["bytes"]));
        let mut bytes = Bytes::from(bytes);
        for short in 0..bytes.len() {
            assert_eq!(varint(&mut bytes.slice(..short)), None);
        }
        assert_eq!((varint(&mut bytes), bytes.len()), (Some(value), 0));
    }
    for x in list(&v["coefficients"]) {
        let c = coefficient(
            number(&x["serial"]) as u32,
            number(&x["distance"]) as u32,
            x["sparse"] == true,
        );
        assert_eq!(i64::from(c), number(&x["coefficient"]), "{x}");
    }
    for x in list(&v["symbols"]) {
        let mut symbol = Bytes::from(hex(&x["bytes"]));
        for r in list(&x["records"]) {
            let (stream, offset) = (number(&r["stream"]) as u64, number(&r["offset"]) as u64);
            let want = match number(&r["kind"]) {
                2 => Record::Reset {
                    stream,
                    code: offset,
                },
                kind => Record::Data {
                    stream,
                    offset,
                    data: hex(&r["data"]).into(),
                    last: kind == 1,
                },
            };
            assert_eq!(Record::next(&mut symbol).unwrap(), Some(want));
        }
        assert_eq!(Record::next(&mut symbol).unwrap(), None);
    }
    for x in list(&v["headers"]) {
        let (serial, id, span) = (
            number(&x["serial"]) as u32,
            number(&x["id"]),
            number(&x["span"]),
        );
        let want = match x["kind"].as_str().unwrap() {
            "original" => Packet::Original { serial, id },
            "check" => Packet::Check {
                serial,
                end: id,
                span,
                sparse: x["sparse"] == true,
            },
            _ => Packet::Probe { serial, next: id },
        };
        let mut bytes = Bytes::from(hex(&x["bytes"]));
        assert_eq!(
            Packet::read(&mut bytes, number(&x["base"]), number(&x["latest"]) as u32).unwrap(),
            want
        );
        assert!(bytes.is_empty());
    }
    for x in list(&v["reports"]) {
        let report = Report {
            quiet: Duration::from_millis(number(&x["quiet_ms"]) as u64),
            base: number(&x["base"]),
            high: number(&x["high"]),
            echo: number(&x["echo"]) as u32,
            arrival: number(&x["arrival"]) as u32,
            total: number(&x["total"]) as u32,
            loss: number(&x["loss"]) as i32,
            run: number(&x["run"]) as u32,
            reorder: number(&x["reorder"]) as u32,
            holes: holes(&x["holes"]),
        };
        let mut want = hex(&x["bytes"]);
        let mut storage = bytes::BytesMut::new();
        let first = report.encode(0, &mut storage);
        assert_eq!(first, want);
        want.extend([0; 20]);
        assert_eq!(report.encode(20, &mut storage), want);
        assert_eq!(&first[..], &want[..first.len()]);
    }
    for x in list(&v["udp"]) {
        let (bytes, address) = (hex(&x["bytes"]), x["address"].as_str().unwrap());
        let id = (number(&x["session"]) as u32).to_be_bytes();
        let [seq, part, parts] = ["packet", "part", "parts"].map(|k| number(&x[k]));
        let head = Head {
            id,
            seq: seq as u16,
            part: part as u8,
            parts: parts as u8,
        };
        assert_eq!(
            head.write(&[super::wire::UDP], address, &hex(&x["data"])),
            bytes
        );
        let (read, text, at) = Head::read(&bytes[1..]).unwrap();
        assert_eq!(
            (read.id, read.seq, read.part, read.parts),
            (id, head.seq, head.part, head.parts)
        );
        assert_eq!((text, bytes[1 + at..].to_vec()), (address, hex(&x["data"])));
    }
    for x in list(&v["requests"]) {
        assert_eq!(
            request(number(&x["stream"]) as u64, x["address"].as_str().unwrap()),
            hex(&x["bytes"])
        );
    }
    for x in list(&v["obfuscation"]) {
        let [kind, password] = ["kind", "password"].map(|k| x[k].as_str().unwrap());
        let own = disguise(kind, password)
            .open(&mut hex(&x["bytes"]))
            .unwrap()
            .to_vec();
        assert_eq!(own, hex(&x["packet"]), "{kind}");
    }
    for x in list(&v["decoder"]) {
        let fresh = Arc::new(Mutex::new(Vec::new()));
        let mut rx = Receiver::new(Instant::now(), {
            let fresh = fresh.clone();
            Box::new(move |symbol| {
                let id = i64::from(u32::from_be_bytes(*symbol.first_chunk().unwrap()));
                let mut want = (id as u32).to_be_bytes().to_vec();
                want.extend(((id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1).to_be_bytes());
                want.resize(SYMBOL, 0);
                assert_eq!(symbol, want, "symbol {id}");
                fresh.lock().unwrap().push(id);
                Ok(())
            })
        });
        for (i, step) in list(&x["steps"]).iter().enumerate() {
            rx.take(hex(&step["bytes"]).into(), Instant::now()).unwrap();
            let mut new = std::mem::take(&mut *fresh.lock().unwrap());
            new.sort_unstable();
            let want: Vec<i64> = list(&step["new"]).iter().map(number).collect();
            assert_eq!(new, want, "{} step {i}", x["name"]);
            assert_eq!(
                (rx.base, rx.high),
                (number(&step["base"]), number(&step["high"])),
                "{} step {i}",
                x["name"]
            );
            assert_eq!(
                rx.holes().collect::<Vec<_>>(),
                holes(&step["holes"]),
                "{} step {i}",
                x["name"]
            );
        }
    }
}

const OBFS: [&str; 6] = ["salamander", "aes", "quic", "stun", "dtls", "ascii"];

fn disguise(kind: &str, password: &str) -> Disguise {
    Disguise::new(Obfs::new(kind, password, true).unwrap()).unwrap()
}

#[test]
fn obfuscated_packets_look_right_and_open_only_with_the_password() {
    for (kind, header) in OBFS.into_iter().zip([8, 0, 9, 20, 13, 6]) {
        let salamander = kind == "salamander";
        let (one, two) = (disguise(kind, "p"), disguise(kind, "p"));
        let (mut wire, mut ids, mut last) = (Vec::new(), Vec::new(), None);
        for n in 1..=1452 {
            let packet = pattern(n);
            one.seal(&packet, &mut wire).unwrap();
            let extra = wire.len() - n - header;
            let most = match (n < 1100, kind == "stun") {
                (true, stun) => 26 + 96 + if stun { 3 } else { 0 },
                (false, true) => 26 + 3,
                (false, false) => 26,
            };
            assert!(
                if salamander {
                    extra == 0
                } else {
                    (26..=most).contains(&extra)
                },
                "{kind}: {n} became {}",
                wire.len()
            );
            let body = ((wire.len() - header) as u16).to_be_bytes();
            match kind {
                "quic" => {
                    assert_eq!(wire[0] & 0xc0, 0x40);
                    ids.push(wire[1..9].to_vec());
                }
                "stun" => {
                    assert_eq!(wire[..8], [0, 1, body[0], body[1], 0x21, 0x12, 0xa4, 0x42]);
                    assert_eq!(body[1] % 4, 0);
                }
                "dtls" => {
                    assert_eq!(wire[..5], [0x17, 0xfe, 0xfd, 0, 1]);
                    assert_eq!(wire[11..13], body);
                    let number = wire[5..11].iter().fold(0, |n, b| n << 8 | u64::from(*b));
                    assert!(last.is_none_or(|last| number == last + 1));
                    last = Some(number);
                }
                "ascii" => assert!(wire[..6].iter().all(u8::is_ascii_graphic)),
                _ => {}
            }
            if !salamander {
                for at in [0, header, wire.len() / 2, wire.len() - 1] {
                    let mut bad = wire.clone();
                    bad[at] ^= 1 << (n % 8);
                    assert!(two.open(&mut bad).is_none(), "{kind}: byte {at} of {n}");
                }
                assert!(disguise(kind, "q").open(&mut wire.clone()).is_none());
                assert!(two.open(&mut wire.clone()[..wire.len() / 3]).is_none());
            }
            assert!(two.open(&mut wire).unwrap() == packet, "{kind}: {n}");
        }
        // 一个 socket 里不变，换一个就不同
        ids.dedup();
        assert_eq!(ids.len(), usize::from(kind == "quic"));
        one.seal(b"1", &mut wire).unwrap();
        let first = wire.clone();
        two.seal(b"1", &mut wire).unwrap();
        assert!(kind != "quic" || first[1..9] != wire[1..9]);
        for n in 0..=header + 26 {
            assert!(salamander || two.open(&mut vec![0x40; n]).is_none());
        }
    }
}

#[test]
fn garbage_is_refused_or_ignored() {
    let mut state = 1u64;
    let mut random = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    for round in 0..3000 {
        let inbox = super::Inbox::new(1 << 20, 1 << 20);
        let _open: Vec<_> = (2..5).map(|id| inbox.open(id)).collect();
        let mut rx = Receiver::new(Instant::now(), Box::new(move |symbol| inbox.symbol(symbol)));
        for _ in 0..30 {
            let mut b: Vec<u8> = (0..random(1210)).map(|_| random(256) as u8).collect();
            if round % 2 == 0 {
                // 离现在的编号近一些
                for (i, b) in b.iter_mut().take(12).enumerate() {
                    if i == 0 {
                        *b &= 0xc0;
                    } else if random(3) > 0 {
                        *b = 0;
                    }
                }
            }
            if rx.arrive(b.into(), Instant::now()).is_err() {
                break;
            }
        }
        rx.report(Instant::now());
    }
}

/// 晚到的包补上最后一个缺口：最大序号没变也要报告一次，重复的包不再触发
#[test]
fn a_late_packet_that_fills_the_last_hole_is_reported() {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let original = |serial: u32, id: u32| {
        Bytes::from([&serial.to_be_bytes()[..], &id.to_be_bytes()[1..], &[1]].concat())
    };
    let least = || Duration::from_millis(50);
    let mut rx = Receiver::new(start, Box::new(|_| Ok(())));
    rx.take(original(2, 1), start).unwrap();
    rx.report(start);
    rx.take(original(1, 0), at(1)).unwrap();
    assert_eq!(rx.base, 2);
    assert!(rx.due(at(24), least).0.is_some());
    rx.take(original(1, 0), at(25)).unwrap();
    assert_eq!(rx.due(at(60), least), (None, false));
}

/// 解码赶不上时不留方程，缺的全都要求重发；赶上了再用校验包补回来
#[test]
fn checks_are_left_out_when_decoding_falls_behind() {
    const COUNT: i64 = 256;
    let content = |id: i64| -> Vec<u8> {
        (0..SYMBOL as i64)
            .map(|i| (i * 7 + id * 31 + ((i * id) >> 5)) as u8)
            .collect()
    };
    let mut serial = 0;
    let mut original = |id: i64| {
        serial += 2; // 单数的给校验包
        let mut b = (serial as u32).to_be_bytes().to_vec();
        b.extend_from_slice(&(id as u32).to_be_bytes()[1..]);
        b.extend(content(id));
        Bytes::from(b)
    };
    let mut odd = 1001u32;
    let mut check = || {
        odd += 2;
        let head = 0x40 << 48 | u64::from(odd) << 28 | (COUNT as u64) << 10 | (COUNT as u64 - 1);
        let mut sum = vec![0; SYMBOL];
        for id in 0..COUNT {
            let c = coefficient(odd, (COUNT - 1 - id) as u32, false);
            gf::add(&mut sum, &content(id), c);
        }
        Bytes::from([&head.to_be_bytes()[1..], &sum].concat())
    };
    let got = Arc::new(Mutex::new(Vec::new()));
    let now = Instant::now();
    let mut rx = Receiver::new(now, {
        let got = got.clone();
        Box::new(move |symbol| {
            got.lock().unwrap().push(symbol);
            Ok(())
        })
    });
    let asked = |rx: &Receiver| rx.holes().map(|(_, mask)| mask.count_ones()).sum::<u32>();
    let missing = (0..COUNT).filter(|id| id % 3 == 1).count() as u32;

    for id in (0..COUNT).filter(|id| id % 3 != 1) {
        rx.take(original(id), now).unwrap();
    }
    for _ in 0..30 {
        rx.take(check(), now).unwrap();
    }
    assert_eq!(asked(&rx), missing - 30);
    rx.hurry(true);
    for _ in 0..2 {
        rx.take(check(), now).unwrap();
    }
    assert_eq!(asked(&rx), missing);
    rx.take(original(1), now).unwrap();
    assert_eq!(asked(&rx), missing - 1);
    rx.hurry(false);
    for _ in 0..missing + 5 {
        rx.take(check(), now).unwrap();
    }
    assert_eq!(rx.base, COUNT);
    let mut got = std::mem::take(&mut *got.lock().unwrap());
    let mut want: Vec<_> = (0..COUNT).map(|id| Bytes::from(content(id))).collect();
    got.sort();
    want.sort();
    assert!(got == want);
}

#[test]
fn share_links_and_options() {
    let pin = "ab".repeat(32);
    let link = format!(
        "xwan://p%40ss@[::1]:8443,20000-20010/?sni=a.test&insecure=1&obfs=salamander&obfs-password=c%26t\
         &pinSHA256={pin}&up=20&down=1%20Gbps#Far%20away"
    );
    let nodes = crate::provider_nodes::decode(&Value::Null, Some(link.as_bytes())).unwrap();
    assert_eq!(nodes.usable, ["Far away"]);
    let node = &nodes.declared[0];
    let want = json!({"type":"xwan","server":"::1","port":8443,"ports":"8443,20000-20010","name":"Far away",
        "password":"p@ss","servername":"a.test","skip-cert-verify":true,"obfs":"salamander","obfs-password":"c&t",
        "fingerprint":pin,"up":"20","down":"1 Gbps"});
    for (key, value) in want.as_object().unwrap() {
        assert_eq!(&node[key], value, "{key}");
    }
    let parse = |node: &Value| {
        Config::parse(
            json!({"proxies":[node],"rules":["MATCH,DIRECT"]})
                .to_string()
                .as_bytes(),
        )
    };
    let cfg = parse(node).unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(
        (p.kind.name(), p.hy_options.up, p.hy_options.down),
        ("xwan", 2_500_000, 125_000_000)
    );
    assert_eq!(p.hy_options.first_port(), Some(8443));
    assert!(p.kind.owns_transport() && crate::udp::supported(&cfg, p));

    // 没写端口；用户名里的冒号和横线不是端口列表；hysteria2 的链接一样处理
    for (link, port, ports) in [
        ("xwan://p@a.test#n", 443, Value::Null),
        ("xwan://u:12-34@a.test#n", 443, Value::Null),
        (
            "hy2://p@a.test:90-95?obfs=salamander&obfs-password=x#n",
            90,
            json!("90-95"),
        ),
    ] {
        let nodes = crate::provider_nodes::decode(&Value::Null, Some(link.as_bytes())).unwrap();
        assert_eq!(nodes.usable, ["n"], "{link}");
        assert_eq!(
            (&nodes.declared[0]["port"], &nodes.declared[0]["ports"]),
            (&json!(port), &ports)
        );
    }
    let bad = |key: &str, value: Value| {
        let mut node = node.clone();
        node[key] = value;
        parse(&node).is_ok_and(|cfg| !cfg.proxies.is_empty())
    };
    assert!(
        !bad("obfs", json!("other")) && !bad("password", json!("")) && !bad("alpn", json!(["h2"]))
    );

    // 混淆的种类：不分大小写，都要密码；hysteria2 只认 salamander
    for kind in OBFS {
        let link = format!("xwan://p@a.test?obfs={kind}&obfs-password=x#n");
        let nodes = crate::provider_nodes::decode(&Value::Null, Some(link.as_bytes())).unwrap();
        let mut node = nodes.declared[0].clone();
        assert_eq!(
            (&node["obfs"], &node["obfs-password"]),
            (&json!(kind), &json!("x"))
        );
        let ok = |node: &Value| parse(node).is_ok_and(|cfg| !cfg.proxies.is_empty());
        assert!(ok(&node), "{kind}");
        node["obfs"] = json!(kind.to_uppercase());
        assert!(ok(&node), "{kind}");
        node["type"] = json!("hysteria2");
        assert_eq!(ok(&node), kind == "salamander", "{kind}");
        node["type"] = json!("xwan");
        node["obfs-password"] = json!("");
        assert!(!ok(&node), "{kind}");
        node.as_object_mut().unwrap().remove("obfs-password");
        assert!(!ok(&node), "{kind}");
    }
}

/// 500 毫秒一条，最多 4 条；丢下的都停掉
#[tokio::test(start_paused = true)]
async fn attempts_start_one_after_another() {
    struct Running<'a>(&'a AtomicUsize);
    impl Drop for Running<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Relaxed);
        }
    }
    let begin = tokio::time::Instant::now();
    let (started, running) = (Mutex::new(Vec::new()), AtomicUsize::new(0));
    // 第几条，过多少毫秒有结果；没有的一直等
    let attempt = |results: &'static [(u64, Result<u32, &'static str>)]| {
        let mut all = started.lock().unwrap();
        let result = results.get(all.len());
        all.push(begin.elapsed().as_millis() as u64);
        running.fetch_add(1, Relaxed);
        let guard = Running(&running);
        async move {
            let _guard = guard;
            let Some((wait, result)) = result else {
                return std::future::pending().await;
            };
            tokio::time::sleep(Duration::from_millis(*wait)).await;
            result.map_err(io::Error::other)
        }
    };
    let check = |starts: &[u64], took: u64| {
        let all = std::mem::take(&mut *started.lock().unwrap());
        let first = all[0];
        let all: Vec<u64> = all.iter().map(|at| at - first).collect();
        assert_eq!((&all[..], running.load(Relaxed)), (starts, 0));
        assert_eq!(begin.elapsed().as_millis() as u64 - first, took);
    };
    let waited = tokio::time::timeout(Duration::from_secs(10), race(|| attempt(&[]))).await;
    assert!(waited.is_err());
    check(&[0, 500, 1000, 1500], 10_000);
    // 先成的那条，不管是第几条
    let won = race(|| attempt(&[(5000, Ok(1)), (900, Ok(2)), (100, Ok(3))])).await;
    assert_eq!(won.unwrap(), 3);
    check(&[0, 500, 1000], 1100);
    // 只有一条在试，出错就是结果；还有别的在试就等它们，不再开新的
    let lost = race(|| attempt(&[(100, Err("unreachable"))])).await;
    assert_eq!(lost.unwrap_err().to_string(), "unreachable");
    check(&[0], 100);
    let won = race(|| attempt(&[(3000, Ok(1)), (100, Err("lost"))])).await;
    assert_eq!(won.unwrap(), 1);
    check(&[0, 500], 3000);
}

/// 本进程里的服务端，只管认证
fn node_config(port: u16, extra: Value) -> Arc<Config> {
    let mut node = json!({"name":"x","type":"xwan","server":"127.0.0.1","port":port,"password":"p",
        "sni":"hy2.test","skip-cert-verify":true});
    node.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let doc = json!({"proxies":[node],"rules":["MATCH,x"]});
    Arc::new(Config::parse(doc.to_string().as_bytes()).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_change_redials_before_the_old_session_times_out() {
    let (server, _) = server_with(Duration::from_secs(30), |_| (Duration::ZERO, 233));
    let cfg = node_config(server.local_addr().unwrap().port(), json!({}));
    let node = &cfg.proxies[0];
    let first = node.xwan.session(&cfg, node, &Loopback).await.unwrap();
    let before = first.link.quic.stable_id();
    let same = node.xwan.session(&cfg, node, &Loopback).await.unwrap();
    assert_eq!(same.link.quic.stable_id(), before);
    {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::dns::network_changed(&cfg);
    }
    let next = node.xwan.session(&cfg, node, &Loopback).await.unwrap();
    assert_ne!(next.link.quic.stable_id(), before);
    assert!(first.link.quic.close_reason().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_attempt_overtakes_a_stuck_one() {
    let open = async |answer: fn(usize) -> (Duration, u16)| {
        let (server, sessions) = server_with(Duration::from_secs(30), answer);
        let cfg = node_config(server.local_addr().unwrap().port(), json!({}));
        let (node, begin) = (&cfg.proxies[0], Instant::now());
        let session = node.xwan.session(&cfg, node, &Loopback).await;
        let took = begin.elapsed();
        println!("{took:?}: {:?}", session.as_ref().err());
        assert!((500..2000).contains(&took.as_millis()));
        // 没用上的那条，客户端马上关掉
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(sessions.all.load(Relaxed) > 1);
        assert_eq!(sessions.open.load(Relaxed), usize::from(session.is_ok()));
        session.map(|_| ())
    };
    const STUCK: Duration = Duration::from_secs(20);
    let late = |i| {
        if i == 0 {
            (STUCK, 233)
        } else {
            (Duration::ZERO, 233)
        }
    };
    open(late).await.unwrap();
    // 服务端拒绝了就不再等
    let refuses = |i| {
        if i == 0 {
            (STUCK, 233)
        } else {
            (Duration::ZERO, 404)
        }
    };
    let refused = open(refuses).await.unwrap_err().to_string();
    assert!(refused.contains("rejected"), "{refused}");
}

/// 每种混淆都能连上；stun 和 dtls 先打两个招呼，换一个端口再打
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_disguise_connects() {
    for kind in OBFS {
        let (server, _sessions) = server_with(Duration::from_secs(30), |_| (Duration::ZERO, 233));
        let strangers = Strangers::default();
        let obfs = Some((disguise(kind, "p"), strangers.clone()));
        let port = middlebox(
            server.local_addr().unwrap().port(),
            Default::default(),
            obfs,
            Default::default(),
        )
        .await;
        let cfg = node_config(
            port,
            json!({"obfs":kind,"obfs-password":"p","ports":port.to_string(),"hop-interval":5}),
        );
        let node = &cfg.proxies[0];
        let session = node.xwan.session(&cfg, node, &Loopback).await.unwrap();
        let check = |sockets: usize| {
            let strangers = strangers.lock().unwrap();
            let want = match kind {
                "stun" | "dtls" => 2 * sockets,
                _ => 0,
            };
            // 机器太忙时可能多开一条
            let got = strangers.len();
            assert!(
                got >= want && got % 2 == 0 && (want > 0 || got == 0),
                "{kind}: {got}"
            );
            for b in &*strangers {
                match kind {
                    "stun" => {
                        let n = b.len() - 20;
                        assert_eq!(b[..8], [0, 1, 0, n as u8, 0x21, 0x12, 0xa4, 0x42]);
                        assert_eq!(b[20..24], [0x80, 0x22, 0, n as u8 - 4]);
                    }
                    _ => {
                        let n = b.len() - 13;
                        assert_eq!((&b[..3], b[12]), (&[0x16, 0xfe, 0xfd][..], n as u8));
                        assert_eq!((b[13], b[16], b[24]), (1, n as u8 - 12, n as u8 - 12));
                    }
                }
            }
        };
        check(1);
        if kind == "dtls" {
            tokio::time::sleep(Duration::from_secs(6)).await;
            check(2);
            assert!(session.link.quic.close_reason().is_none());
        }
    }
}

#[derive(Clone, Copy)]
struct Loopback;
impl Network for Loopback {
    fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
        Ok(())
    }
    async fn resolve(&self, _: &str) -> io::Result<Vec<Ipv4Addr>> {
        Err(io::Error::other("only literal addresses"))
    }
}

struct Server {
    process: std::process::Child,
    port: u16,
    pin: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}
impl Server {
    fn start(args: &[&str]) -> Self {
        let mut process = std::process::Command::new(
            std::env::var_os("MEOW_TEST_XWAN").expect("set MEOW_TEST_XWAN"),
        )
        .args(["-listen", "127.0.0.1:0"])
        .args(args)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
        // listening on 127.0.0.1:54321 certificate sha256 0123…
        let mut line = String::new();
        io::BufReader::new(process.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let words: Vec<&str> = line.split_whitespace().collect();
        let port = words[2].rsplit_once(':').unwrap().1.parse().unwrap();
        Self {
            process,
            port,
            pin: words[5].to_owned(),
        }
    }

    fn config(&self, extra: Value) -> Arc<Config> {
        let mut node = json!({"name":"x","type":"xwan","server":"127.0.0.1","port":self.port,"password":"secret",
            "sni":"localhost","fingerprint":self.pin,"udp":true});
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let cfg = json!({"proxies":[node],"rules":["MATCH,x"]});
        Arc::new(Config::parse(cfg.to_string().as_bytes()).unwrap())
    }
}

/// App 的一头，和转发它的任务
async fn connect(cfg: &Arc<Config>, host: &str) -> (TcpStream, JoinHandle<io::Result<()>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let app = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let inner = listener.accept().await.unwrap().0;
    let flow = Flow {
        src: "198.51.100.1:51234".parse().unwrap(),
        dst: "192.0.2.17:443".parse().unwrap(),
    };
    let (cfg, host) = (cfg.clone(), host.to_owned());
    let relay = tokio::spawn(async move {
        let (client, _stop) =
            crate::observe::Metered::new(inner, flow, &cfg, Target::Proxy(0), "Tun", &host, vec![]);
        forward(
            client,
            flow,
            &cfg,
            &Loopback,
            Target::Proxy(0),
            Command::Tcp(Some(&host)),
            vec![],
        )
        .await
    });
    (app, relay)
}

async fn exchange(cfg: &Arc<Config>, host: &str, upload: &[u8]) -> io::Result<Vec<u8>> {
    let (app, relay) = connect(cfg, host).await;
    let (mut ra, mut wa) = app.into_split();
    let send = async {
        wa.write_all(upload).await?;
        wa.shutdown().await
    };
    let mut got = Vec::new();
    let (sent, read) = tokio::join!(send, ra.read_to_end(&mut got));
    relay.await.unwrap()?;
    sent?;
    read?;
    Ok(got)
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i.wrapping_mul(7) + (i >> 8)) as u8)
        .collect()
}

async fn download(cfg: &Arc<Config>, n: usize) {
    let got = exchange(cfg, &format!("file-{n}"), b"").await.unwrap();
    assert_eq!(got.len(), n);
    assert!(got == pattern(n), "file-{n} is wrong");
}

async fn upload(cfg: &Arc<Config>, n: usize) {
    let answer = exchange(cfg, "sink", &pattern(n)).await.unwrap();
    assert_eq!(answer, (n as u64).to_be_bytes());
}

/// 一次把 `sizes` 都发出去，返回原样回来了几个
async fn datagrams(cfg: &Arc<Config>, sizes: &[usize]) -> usize {
    let dst: SocketAddrV4 = "192.0.2.17:19081".parse().unwrap();
    let flow = Flow {
        src: "198.51.100.1:50281".parse().unwrap(),
        dst,
    };
    let (mut hub, mut replies) = crate::udp::Hub::new(9000);
    let mut waiting: Vec<_> = sizes
        .iter()
        .enumerate()
        .map(|(i, n)| vec![i as u8; *n])
        .collect();
    for data in &waiting {
        hub.send(flow, data, cfg, Arc::new(Loopback));
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while !waiting.is_empty() {
            let packet = replies.recv().await.unwrap();
            let (back, data) = crate::udp::parse(&packet, *dst.ip()).unwrap();
            assert_eq!(
                back,
                Flow {
                    src: dst,
                    dst: flow.src
                }
            );
            let at = waiting
                .iter()
                .position(|w| w == data)
                .expect("an echo of what was sent");
            waiting.swap_remove(at);
        }
    })
    .await;
    sizes.len() - waiting.len()
}

/// 各种目标都走一遍
async fn everything(cfg: &Arc<Config>, size: usize) {
    download(cfg, 0).await;
    download(cfg, 1).await;
    download(cfg, size).await;
    upload(cfg, size / 4).await;
    let text = pattern(size / 8);
    assert!(exchange(cfg, "echo", &text).await.unwrap() == text);
    let refused = exchange(cfg, "refuse", b"hello")
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("no such place"), "{refused}");
    // 收到过数据之后的重置也要报错，不能当成正常结束
    let reset = exchange(cfg, "reset-100000", b"")
        .await
        .unwrap_err()
        .to_string();
    assert!(reset.contains("reset"), "{reset}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_plain() {
    let server = Server::start(&[]);
    let cfg = server.config(json!({}));
    everything(&cfg, 20_000_000).await;
    assert_eq!(datagrams(&cfg, &[1, 16, 1101, 1400, 3231]).await, 5);
    // 都在一条连接上
    let session = cfg.proxies[0]
        .xwan
        .session(&cfg, &cfg.proxies[0], &Loopback)
        .await
        .unwrap();
    assert!(session.udp.open().len() <= 1);
    // 连接断了：下一次用的时候重拨
    session.link.quic.close(0u32.into(), b"");
    download(&cfg, 100_000).await;
    let wrong = server.config(json!({"password":"wrong"}));
    assert!(exchange(&wrong, "file-1", b"")
        .await
        .unwrap_err()
        .to_string()
        .contains("rejected"));
    let wrong = server.config(json!({"fingerprint":"00".repeat(32)}));
    assert!(exchange(&wrong, "file-1", b"").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_salamander_and_brutal() {
    let server = Server::start(&["-obfs", "cat", "-accept", "200000000"]);
    let cfg = server.config(json!({"obfs":"salamander","obfs-password":"cat","up":"80 Mbps"}));
    everything(&cfg, 8_000_000).await;
    assert_eq!(datagrams(&cfg, &[1, 1400, 3231]).await, 3);
    let begin = Instant::now();
    upload(&cfg, 10_000_000).await;
    let rate = 80.0 / begin.elapsed().as_secs_f64();
    println!("upload at {rate:.0} of 80 Mbps");
    assert!((40.0..88.0).contains(&rate));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_hops_ports_while_it_downloads() {
    let server = Server::start(&["-delay", "20ms"]);
    let cfg =
        server.config(json!({"ports":server.port.to_string(),"hop-interval":5,"down":"40 Mbps"}));
    let session = cfg.proxies[0]
        .xwan
        .session(&cfg, &cfg.proxies[0], &Loopback)
        .await
        .unwrap();
    let first = session.link.local_addr();
    let begin = Instant::now();
    download(&cfg, 60_000_000).await;
    println!(
        "60 MB in {:.1} s, from {first} and then {}",
        begin.elapsed().as_secs_f64(),
        session.link.local_addr()
    );
    assert!(begin.elapsed() > Duration::from_secs(6));
    assert_ne!(first, session.link.local_addr());
    assert!(session.link.quic.close_reason().is_none());
    upload(&cfg, 1_000_000).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_long_and_lossy() {
    let server = Server::start(&["-loss", "0.2", "-delay", "100ms"]);
    let cfg = server.config(json!({}));
    // 第一次拨号可能因为丢包超时
    for _ in 0..5 {
        if exchange(&cfg, "file-1", b"").await.is_ok() {
            break;
        }
    }
    let begin = Instant::now();
    download(&cfg, 20_000_000).await;
    println!("20 MB down in {:.1} s", begin.elapsed().as_secs_f64());
    let begin = Instant::now();
    upload(&cfg, 1_000_000).await;
    println!("1 MB up in {:.1} s", begin.elapsed().as_secs_f64());
    let mut waits = Vec::new();
    for _ in 0..30 {
        let begin = Instant::now();
        download(&cfg, 1000).await;
        waits.push(begin.elapsed().as_millis());
    }
    waits.sort_unstable();
    println!("1 kB down: median {} ms, most {} ms", waits[15], waits[29]);
    everything(&cfg, 1_000_000).await;
    let back = datagrams(&cfg, &[500; 40]).await;
    println!("{back} of 40 UDP packets came back");
    assert!((10..40).contains(&back));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_eight_lossy_streams() {
    let server = Server::start(&["-loss", "0.02", "-delay", "10ms"]);
    let cfg = server.config(json!({}));
    let mut all = tokio::task::JoinSet::new();
    for i in 0..8 {
        let cfg = cfg.clone();
        all.spawn(async move { download(&cfg, 1_000_000 + 7919 * i).await });
    }
    while let Some(done) = all.join_next().await {
        done.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_many_at_once_and_closed_early() {
    let server = Server::start(&["-delay", "10ms"]);
    let cfg = server.config(json!({}));
    let mut all = tokio::task::JoinSet::new();
    for i in 0..200 {
        let cfg = cfg.clone();
        all.spawn(async move { download(&cfg, 100_000 + 7919 * i).await });
    }
    while let Some(done) = all.join_next().await {
        done.unwrap();
    }
    // 比服务端允许同时开的流（1024）多：用完的流要还回去
    for _ in 0..30 {
        for _ in 0..50 {
            let cfg = cfg.clone();
            all.spawn(async move { download(&cfg, 1).await });
        }
        while let Some(done) = all.join_next().await {
            done.unwrap();
        }
    }
    // App 提前关掉的连接，服务端要停下来，占的额度要还回去：合起来远超整条连接的窗口
    for _ in 0..12 {
        let (mut app, relay) = connect(&cfg, "file-1000000000").await;
        app.read_exact(&mut vec![0; 3_000_000]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await; // 让它积压
        drop(app);
        assert!(relay.await.unwrap().is_err());
    }
    let session = cfg.proxies[0]
        .xwan
        .session(&cfg, &cfg.proxies[0], &Loopback)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let bytes = || session.link.quic.stats().udp_rx.bytes;
    // 已经发出的要补齐了才停，机器忙的时候得一两秒
    let mut last = u64::MAX;
    for _ in 0..5 {
        let before = bytes();
        tokio::time::sleep(Duration::from_secs(1)).await;
        last = bytes() - before;
        println!("{last} bytes in a second after the last was closed");
        if last < 200_000 {
            break;
        }
    }
    assert!(last < 200_000);
    // 一条没人读的连接停在自己的窗口上，不挡住别的
    let (stuck, _relay) = connect(&cfg, "file-1000000000").await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    download(&cfg, 30_000_000).await;
    drop(stuck);
    download(&cfg, 60_000_000).await;
}

/// 不是混淆过的包
type Strangers = Arc<Mutex<Vec<Vec<u8>>>>;

/// 夹在中间转发 UDP，`down` 时全部丢掉。有 `obfs` 就替服务端混淆，不是混淆过的包收在一边。两边的包都记进
/// `packets`。返回给客户端连的端口
async fn middlebox(
    server: u16,
    down: Arc<AtomicBool>,
    obfs: Option<(Disguise, Strangers)>,
    packets: Arc<AtomicUsize>,
) -> u16 {
    let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(("127.0.0.1", server)).await.unwrap();
    let port = front.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut client = None;
        let (mut a, mut b, mut sealed) = (vec![0; 2048], vec![0; 2048], Vec::new());
        loop {
            tokio::select! {
                Ok((n, from)) = front.recv_from(&mut a) => {
                    packets.fetch_add(1, Relaxed);
                    client = Some(from);
                    let mut packet = &mut a[..n];
                    if let Some((obfs, strangers)) = &obfs {
                        let stranger = packet.to_vec();
                        let Some(own) = obfs.open(packet) else {
                            strangers.lock().unwrap().push(stranger);
                            continue;
                        };
                        packet = own;
                    }
                    if !down.load(Relaxed) {
                        let _ = back.send(packet).await;
                    }
                }
                Ok(n) = back.recv(&mut b) => {
                    packets.fetch_add(1, Relaxed);
                    let mut packet = &b[..n];
                    if let Some((obfs, _)) = &obfs {
                        obfs.seal(packet, &mut sealed).unwrap();
                        packet = &sealed;
                    }
                    if let Some(client) = client.filter(|_| !down.load(Relaxed)) {
                        let _ = front.send_to(packet, client).await;
                    }
                }
            }
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_transfers_in_every_disguise() {
    for kind in OBFS {
        let server = Server::start(&[]);
        let obfs = Some((disguise(kind, "p"), Default::default()));
        let port = middlebox(server.port, Default::default(), obfs, Default::default()).await;
        let cfg = server.config(json!({"port":port,"obfs":kind,"obfs-password":"p"}));
        let begin = Instant::now();
        everything(&cfg, 3_000_000).await;
        assert_eq!(datagrams(&cfg, &[1, 16, 1101, 1400, 3231]).await, 5);
        println!("{kind}: {:.1} s", begin.elapsed().as_secs_f64());
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_survives_an_outage_and_idling() {
    let server = Server::start(&["-delay", "30ms"]);
    let down = Arc::new(AtomicBool::new(false));
    let port = middlebox(server.port, down.clone(), None, Default::default()).await;
    let cfg = server.config(json!({"port":port,"down":"40 Mbps"}));
    let session = cfg.proxies[0]
        .xwan
        .session(&cfg, &cfg.proxies[0], &Loopback)
        .await
        .unwrap();
    let begin = Instant::now();
    let cut = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        down.store(true, Relaxed);
        tokio::time::sleep(Duration::from_secs(5)).await;
        down.store(false, Relaxed);
    };
    // 不断的话要 4 秒
    tokio::join!(download(&cfg, 20_000_000), cut);
    println!(
        "20 MB at 40 Mbps with 5 s of outage: {:.1} s",
        begin.elapsed().as_secs_f64()
    );
    assert!(begin.elapsed() < Duration::from_secs(12));
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert!(session.link.quic.close_reason().is_none());
    let begin = Instant::now();
    download(&cfg, 1000).await;
    println!(
        "1 kB after 40 s without traffic: {} ms",
        begin.elapsed().as_millis()
    );
}

/// 小消息和闲置时少发包，手机的射频才能休息
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_sends_little_when_there_is_little() {
    let server = Server::start(&["-delay", "80ms"]);
    let packets = Arc::<AtomicUsize>::default();
    let port = middlebox(server.port, Arc::default(), None, packets.clone()).await;
    let cfg = server.config(json!({"port":port}));
    let (mut app, _relay) = connect(&cfg, "echo").await;
    let mut before = 0;
    for round in 0..21 {
        app.write_all(b"hello").await.unwrap();
        app.read_exact(&mut [0; 5]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        if round == 0 {
            before = packets.load(Relaxed);
        }
    }
    let message = (packets.load(Relaxed) - before) / 20;
    let before = packets.load(Relaxed);
    tokio::time::sleep(Duration::from_secs(70)).await;
    let silence = packets.load(Relaxed) - before;
    println!("{message} packets for a message and its answer, {silence} in 70 s of silence");
    app.write_all(b"hello").await.unwrap();
    app.read_exact(&mut [0; 5]).await.unwrap();
    assert!(message <= 18);
    assert!(silence <= 9);
}

/// 没人用了，过 30 秒关掉：一直保活的话手机不能休眠
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN"]
async fn xwan_closes_an_unused_session() {
    let server = Server::start(&[]);
    let cfg = server.config(json!({}));
    let node = &cfg.proxies[0];
    let quic = |s: &super::Session| s.link.quic.clone();
    let first = quic(&*node.xwan.session(&cfg, node, &Loopback).await.unwrap());
    let (open, relay) = connect(&cfg, "echo").await;
    tokio::time::sleep(Duration::from_secs(33)).await;
    assert!(first.close_reason().is_none(), "还有连接开着");
    drop(open);
    let _ = relay.await.unwrap();
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert!(first.close_reason().is_none());
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(first.close_reason().is_some(), "没人用的会话还开着");
    // 之后要用，重拨就是
    download(&cfg, 1000).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires MEOW_TEST_XWAN; run it in a release build"]
async fn xwan_speed_on_loopback() {
    let server = Server::start(&[]);
    let free = server.config(json!({}));
    let fixed = server.config(json!({"down":"1 Gbps"}));
    for (cfg, name, host) in [
        (&free, "automatic", "file-1000000000"),
        (&fixed, "1 Gbps", "file-1000000000"),
        (&free, "upload", "sink"),
    ] {
        let (mut app, relay) = connect(cfg, host).await;
        let begin = Instant::now();
        let (mut buffer, mut total) = (vec![0; 1 << 20], 0);
        if host == "sink" {
            for _ in 0..300 {
                app.write_all(&buffer).await.unwrap();
                total += buffer.len();
            }
        }
        app.shutdown().await.unwrap();
        loop {
            match app.read(&mut buffer).await.unwrap() {
                0 => break,
                n => total += n,
            }
        }
        relay.await.unwrap().unwrap();
        println!(
            "{name}: {:.0} Mbps",
            total as f64 * 8e-6 / begin.elapsed().as_secs_f64()
        );
    }
}
