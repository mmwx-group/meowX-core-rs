use super::*;
use crate::ingress::SystemNet;
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::sync::Arc;
use tokio_rustls::rustls;

fn fixture(alpn: &[u8]) -> (String, rustls::ServerConfig) {
    let pair =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert = pair.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    (pair.cert.pem(), cfg)
}

#[tokio::test]
async fn doh_multiplexes_cold_concurrent_questions_over_one_negotiated_h2_connection() {
    // Other transport tests simulate network changes, which intentionally retire pooled sessions.
    let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let (pem, server) = fixture(b"h2");
    let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/q", sock.local_addr().unwrap());
    let job = tokio::spawn(async move {
        let (tcp, _) = sock.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(tcp)
            .await
            .unwrap();
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let ready = Arc::new(tokio::sync::Barrier::new(4));
        while let Some(req) = conn.accept().await {
            let (req, mut responder) = req.unwrap();
            assert_eq!(req.uri().path(), "/q");
            let ready = ready.clone();
            tokio::spawn(async move {
                let mut body = req.into_body();
                let mut wire = body.data().await.unwrap().unwrap().to_vec();
                ready.wait().await;
                // The server never sees the caller's ID and always answers with ID 0 (as xns.one does).
                assert_eq!(wire[..2], [0, 0]);
                wire[2] |= 128;
                responder
                    .send_response(http::Response::new(()), false)
                    .unwrap()
                    .send_data(wire.into(), true)
                    .unwrap();
            });
        }
    });
    let mut cfg = Config::parse(b"rules: ['MATCH,DIRECT']").unwrap();
    cfg.dns_roots = vec![pem];
    let requests: Vec<_> = (0..4u8)
        .map(|i| {
            let mut q = build_query(&format!("{i}.test"), 1).unwrap();
            q[..2].copy_from_slice(&[0xbe, 0xe0 + i]);
            q
        })
        .collect();
    let results = tokio::time::timeout(
        Duration::from_secs(3),
        futures_util::future::join_all(
            requests
                .iter()
                .map(|q| exchange(&url, q, &SystemNet, &cfg, None)),
        ),
    )
    .await
    .unwrap();
    for (q, result) in requests.iter().zip(results) {
        assert!(matches_question(&result.unwrap(), q));
    }
    job.abort();
}

#[tokio::test]
async fn previous_network_waiter_cannot_remove_a_new_stream() {
    let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let pool=stream::Pool::default();
    let generation=*NETWORK_EPOCH.borrow();
    let (socket,_peer)=tokio::io::duplex(64);
    pool.put("upstream",generation,stream::Connection::Framed(Box::new(socket)));
    assert!(pool.take("upstream",generation.wrapping_sub(1)).is_none());
    assert!(pool.take("upstream",generation).is_some());
}

#[tokio::test]
async fn doq_and_doh3_deliver_queries_over_real_quic() {
    use bytes::Buf;
    for (is_h3, bridged) in [(false, false), (false, true), (true, false), (true, true)] {
        let (pem, tls) = fixture(if is_h3 { b"h3" } else { b"doq" });
        let server = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let job = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            if is_h3 {
                let mut driver =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn.clone()))
                        .await
                        .unwrap();
                let (req, mut stream) = driver
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                assert_eq!(req.uri().path(), "/dns-query");
                let mut chunk = stream.recv_data().await.unwrap().unwrap();
                let mut wire = chunk.copy_to_bytes(chunk.remaining()).to_vec();
                assert_eq!(wire[..2], [0, 0]);
                wire[2] |= 128;
                stream.send_response(http::Response::new(())).await.unwrap();
                stream.send_data(bytes::Bytes::from(wire)).await.unwrap();
                stream.finish().await.unwrap();
                conn.closed().await;
                return;
            } else {
                let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
                let mut frame = rx.read_to_end(65537).await.unwrap();
                assert_eq!(frame[2..4], [0, 0]);
                frame[4] |= 128;
                tx.write_all(&frame).await.unwrap();
                tx.finish().unwrap();
            }
            conn.closed().await;
        });
        let mut cfg = Config::parse(b"rules: ['MATCH,DIRECT']").unwrap();
        cfg.dns_roots = vec![pem];
        let mut q = build_query("quic-dns.example", 1).unwrap();
        q[..2].copy_from_slice(&[0xbe, 0xef]);
        let uri = format!("{}://{addr}", if is_h3 { "h3" } else { "quic" });
        let wire = tokio::time::timeout(Duration::from_secs(3), async {
            if bridged {
                let cfg = Arc::new(cfg);
                let route = (cfg.clone(), crate::config::Target::Direct);
                let session = quic::Session::open(
                    &cfg,
                    Some(&route),
                    "127.0.0.1",
                    addr.port(),
                    is_h3,
                    &SystemNet,
                )
                .await?;
                session.query(&uri.parse().unwrap(), &q).await
            } else {
                exchange(&uri, &q, &SystemNet, &cfg, None).await
            }
        })
        .await
        .unwrap()
        .unwrap();
        assert!(matches_question(&wire, &q));
        job.abort();
    }
}

#[test]
fn negative_cache_uses_soa_minimum_and_excludes_errors_and_referrals() {
    let q = build_query("negative.example", 1).unwrap();
    for rcode in [0, 2, 3] {
        for minimum in [0u32, 15] {
            let mut wire = header_reply(&q, q.len(), rcode);
            wire[9] = 1;
            wire.extend_from_slice(&[192, 12, 0, 6, 0, 1, 0, 0, 0, 60, 0, 24, 192, 12, 192, 12]);
            wire.extend([0u8; 16]);
            wire.extend(minimum.to_be_bytes());
            let cache = Cache::default();
            cache.put(&[], &q, &wire, q.len(), "qa");
            let result = cache.get(&[], &q);
            assert_eq!(result.is_some(), minimum != 0 && rcode != 2);
            if let Some(Hit::Fresh(b, _)) = result {
                assert_eq!(b[q.len() + 6..q.len() + 10], minimum.to_be_bytes())
            }
            let cache = Cache::default();
            wire.truncate(q.len());
            wire[9] = 0;
            cache.put(&[], &q, &wire, q.len(), "qa");
            assert!(cache.get(&[], &q).is_none());
        }
    }
}

/// dns.cache-algorithm：只有 arc 换成 ARC，没写、lru 或别的写法都是原来那张表
#[test]
fn cache_algorithm_arc_selects_the_arc_store() {
    let algorithm = |dns: serde_json::Value| {
        let cache = Cache::new(&dns);
        let arc = matches!(*cache.entries.lock().unwrap(), Store::Arc(_));
        arc
    };
    assert!(algorithm(serde_json::json!({"cache-algorithm":"arc"})));
    for dns in [
        serde_json::json!({}),
        serde_json::Value::Null,
        serde_json::json!({"cache-algorithm":"lru"}),
        serde_json::json!({"cache-algorithm":"ARC"}),
        serde_json::json!({"cache-algorithm":true}),
    ] {
        assert!(!algorithm(dns));
    }
    let parsed = |dns: &str| {
        let cfg = Config::parse(format!("dns: {{{dns}}}\nrules: ['MATCH,DIRECT']\n").as_bytes()).unwrap();
        let arc = matches!(*cfg.dns_cache.entries.lock().unwrap(), Store::Arc(_));
        arc
    };
    assert!(parsed("cache-algorithm: arc"));
    assert!(!parsed("cache-algorithm: lru"));
    assert!(!parsed("enable: true"));
}

/// ARC 缓存：带值的条目不超过容量；被冲掉的应答查不到，再写回来又查得到
#[test]
fn arc_cache_stays_within_capacity_and_readmits_evicted_answers() {
    let cache = Cache::new(&serde_json::json!({"cache-algorithm":"arc"}));
    let entry = |i: usize| {
        let q = build_query(&format!("n{i}.arc.example"), 1).unwrap();
        let mut wire = header_reply(&q, q.len(), 0);
        wire[7] = 1;
        wire.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 7]);
        (q, wire)
    };
    let put = |i: usize| {
        let (q, wire) = entry(i);
        cache.put(&[], &q, &wire, q.len(), "qa");
    };
    let hit = |i: usize| matches!(cache.get(&[], &entry(i).0), Some(Hit::Fresh(..)));
    put(0);
    assert!(hit(0)); // 用过两次，进 T2
    for i in 1..=CACHE_CAPACITY + 100 {
        put(i);
        assert!(cache.entries.lock().unwrap().values().count() <= CACHE_CAPACITY);
    }
    assert_eq!(cache.entries.lock().unwrap().values().count(), CACHE_CAPACITY);
    // 反复用过的那条还在，只来过一次的最早那条被冲掉了
    assert!(hit(0) && !hit(1) && hit(CACHE_CAPACITY + 100));
    put(1);
    assert!(hit(1));
    assert_eq!(cache.entries.lock().unwrap().values().count(), CACHE_CAPACITY);
    cache.clear();
    assert!(!hit(0) && cache.entries.lock().unwrap().values().next().is_none());
}

/// 过期的应答在一小时内仍可当旧值用（TTL 写成 1）并提示刷新；同一条 10 秒内只提示一次；超过一小时才丢。
/// 缺省的表与 ARC 都照 TTL 过期
#[test]
fn expired_answers_are_served_stale_with_ttl_one_until_the_limit() {
    for algorithm in ["lru", "arc"] {
        expired_answers_follow_ttl(Cache::new(&serde_json::json!({"cache-algorithm":algorithm})));
    }
}
fn expired_answers_follow_ttl(cache: Cache) {
    let q = build_query("stale.example", 1).unwrap();
    // 一条 A 记录，TTL 30
    let mut wire = header_reply(&q, q.len(), 0);
    wire[7] = 1;
    wire.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 7]);
    cache.put(&[], &q, &wire, q.len(), "qa");
    let ttl = |b: &[u8]| u32::from_be_bytes(b[q.len() + 6..q.len() + 10].try_into().unwrap());
    let age = |by: Duration| {
        let mut entries = cache.entries.lock().unwrap();
        let entry = entries.values_mut().next().unwrap();
        entry.stored = Instant::now() - by;
        entry.refreshing = None;
    };
    assert!(matches!(cache.get(&[], &q), Some(Hit::Fresh(b, _)) if ttl(&b) == 30));
    // 过期 10 秒：旧值，TTL 1，地址不变，第一次要求刷新、紧接着的查询不重复要求
    age(Duration::from_secs(40));
    let Some(Hit::Stale(b, source, due)) = cache.get(&[], &q) else { panic!("expected a stale answer") };
    assert!(due && source == "qa" && ttl(&b) == 1);
    assert_eq!(b[b.len() - 4..], [192, 0, 2, 7]);
    assert!(matches!(cache.get(&[], &q), Some(Hit::Stale(_, _, false))));
    // 新的应答写回后恢复正常
    cache.put(&[], &q, &wire, q.len(), "qa");
    assert!(matches!(cache.get(&[], &q), Some(Hit::Fresh(..))));
    // 超过旧值期限：当作没有，条目也拿掉
    age(Duration::from_secs(30) + STALE_MAX);
    assert!(cache.get(&[], &q).is_none());
    assert!(cache.entries.lock().unwrap().values().next().is_none());
}
