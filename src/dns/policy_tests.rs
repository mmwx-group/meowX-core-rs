use super::{
    parity_tests::{query, NoNet},
    *,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::net::TcpListener;

type Reply = (u16, Vec<u8>);

async fn dns_server(
    answer: impl Fn(u16) -> Option<Reply> + Send + 'static,
) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    tokio::spawn(async move {
        let mut buf = [0; 512];
        while let Ok((n, from)) = udp.recv_from(&mut buf).await {
            calls.fetch_add(1, Ordering::Relaxed);
            let (_, end, kind) = crate::mesh_dns::question(&buf[..n]).unwrap();
            let mut r = header_reply(&buf, end, 0);
            if let Some((kind, data)) = answer(kind) {
                r[7] = 1;
                r.extend([0xc0, 12]);
                r.extend(kind.to_be_bytes());
                r.extend([0, 1, 0, 0, 0, 30]);
                r.extend((data.len() as u16).to_be_bytes());
                r.extend(data);
            }
            udp.send_to(&r, from).await.unwrap();
        }
    });
    (addr, count)
}

fn config(dns: serde_json::Value) -> Config {
    Config::parse(
        &serde_json::to_vec(&serde_json::json!({"dns":dns,"rules":["MATCH,DIRECT"]})).unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn empty_primary_wildcard_specificity_and_non_address_fallback() {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    let (primary, _) = dns_server(|kind| (kind == 16).then(|| (kind, vec![1, b'p']))).await;
    let (backup, count) = dns_server(|kind| Some((kind, vec![192, 0, 2, 10]))).await;
    let cfg = config(
        serde_json::json!({"nameserver":[primary],"fallback":[backup],
        "fallback-filter":{"geoip":false,"domain":["only-backup.test"]},
        "nameserver-policy":{"+.qa.test":primary,"*.qa.test":backup}}),
    );
    for (host, kind, expected) in [
        ("empty.test", 1, backup),
        ("one.qa.test", 1, backup),
        ("only-backup.test", 16, primary),
    ] {
        let reply = lookup_answer(&cfg, None, &query(host, kind), &NoNet)
            .await
            .unwrap();
        assert_eq!(reply.wire[7], 1);
        assert!(
            reply.source.contains(&expected.to_string()),
            "{}",
            reply.source
        );
    }
    assert_eq!(count.load(Ordering::Relaxed), 2);
}

/// cache-algorithm: arc 时应答照样进缓存：同一个问题第二次不再问上游
#[tokio::test]
async fn arc_cache_answers_a_repeated_question_without_asking_upstream() {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    let (primary, count) = dns_server(|kind| Some((kind, vec![192, 0, 2, 10]))).await;
    let cfg = config(serde_json::json!({"nameserver":[primary],"cache-algorithm":"arc"}));
    assert!(matches!(*cfg.dns_cache.entries.lock().unwrap(), Store::Arc(_)));
    for cached in [false, true] {
        let reply = lookup_answer(&cfg, None, &query("arc.test", 1), &NoNet)
            .await
            .unwrap();
        assert_eq!(reply.wire[reply.wire.len() - 4..], [192, 0, 2, 10]);
        assert_eq!(reply.source.starts_with("缓存"), cached, "{}", reply.source);
    }
    assert_eq!(count.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn eager_fallback_starts_early_but_a_healthy_primary_wins() {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    let (backup, count) = dns_server(|kind| Some((kind, vec![192, 0, 2, 10]))).await;
    let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = primary.local_addr().unwrap();
    let work = tokio::spawn(async move {
        for lazy in [false, true] {
            let mut buf = [0; 512];
            let (n, from) = primary.recv_from(&mut buf).await.unwrap();
            if !lazy {
                tokio::time::timeout(Duration::from_secs(1), async {
                    while count.load(Ordering::Relaxed) == 0 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            }
            let mut r = header_reply(&buf, n, 0);
            r[7] = 1;
            r.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]);
            primary.send_to(&r, from).await.unwrap();
            assert_eq!(count.load(Ordering::Relaxed), 1);
        }
    });
    for lazy in [false, true] {
        let cfg = config(
            serde_json::json!({"nameserver":[addr],"fallback":[backup],"fallback-lazy-query":lazy,"fallback-filter":{"geoip":false}}),
        );
        let a = lookup_answer(&cfg, None, &query("good.test", 1), &NoNet)
            .await
            .unwrap();
        assert_eq!(a.wire.last(), Some(&1));
    }
    work.await.unwrap();
}

#[tokio::test]
async fn ipv6_only_upstream_name_is_resolved_over_configured_bootstrap() {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    let (bootstrap, _) = dns_server(|kind| {
        (kind == 28).then(|| (28, std::net::Ipv6Addr::LOCALHOST.octets().to_vec()))
    })
    .await;
    let udp = UdpSocket::bind("[::1]:0").await.unwrap();
    let port = udp.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0; 512];
        let (n, from) = udp.recv_from(&mut buf).await.unwrap();
        let answer = header_reply(&buf, n, 0);
        udp.send_to(&answer, from).await.unwrap();
    });
    let cfg = config(
        serde_json::json!({"default-nameserver":[bootstrap],"nameserver":[format!("udp://v6-resolver.test:{port}")]}),
    );
    let a = lookup_answer(&cfg, None, &query("v6-query.test", 1), &NoNet)
        .await
        .unwrap();
    assert_eq!(a.wire[3] & 15, 0);
    assert!(a.source.contains("v6-resolver.test"));
}

#[tokio::test]
async fn framed_pool_reuses_reconnects_and_clears_on_network_change() {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = socket.accept().await {
            let number = accepted.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut served = 0;
                while let Ok(n) = stream.read_u16().await {
                    let mut q = vec![0; n.into()];
                    stream.read_exact(&mut q).await.unwrap();
                    let wire = header_reply(&q, q.len(), 0);
                    stream.write_u16(wire.len() as u16).await.unwrap();
                    stream.write_all(&wire).await.unwrap();
                    served += 1;
                    if number == 0 && served == 2 {
                        break;
                    }
                }
            });
        }
    });
    let cfg = config(serde_json::json!({"nameserver":[format!("tcp://{addr}")]}));
    for (i, expected) in [1, 1, 2, 3].into_iter().enumerate() {
        if i == 3 {
            network_changed(&cfg);
        }
        let a = lookup_answer(&cfg, None, &query(&format!("q{i}.pool.test"), 1), &NoNet)
            .await
            .unwrap();
        assert_eq!(a.wire[3] & 15, 0);
        assert_eq!(count.load(Ordering::Relaxed), expected);
    }
}

#[tokio::test]
async fn slow_live_stream_can_still_answer_after_a_failed_fresh_dial() {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = socket.accept().await.unwrap();
        for request in 0..2 {
            let n = stream.read_u16().await.unwrap();
            let mut q = vec![0; n.into()];
            stream.read_exact(&mut q).await.unwrap();
            if request == 1 {
                // The new socket fails while the original query is still pending.
                let (spare, _) = socket.accept().await.unwrap();
                drop(spare);
            }
            let answer = header_reply(&q, q.len(), 0);
            stream.write_u16(answer.len() as u16).await.unwrap();
            stream.write_all(&answer).await.unwrap();
        }
    });
    let cfg = config(serde_json::json!({"nameserver":[format!("tcp://{addr}")]}));
    for name in ["first.test", "slow.test"] {
        let a = lookup_answer(&cfg, None, &query(name, 1), &NoNet).await.unwrap();
        assert_eq!(a.wire[3] & 15, 0);
    }
    peer.await.unwrap();
}
