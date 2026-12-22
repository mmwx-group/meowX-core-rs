// Rust translation of naiveproxy-go internal/net/ssl/ssl_client_session_cache_test.go (e610e492).
//
// The QUIC halves, TestQUICCryptoDefaultsArePerPartition among them, are in
// quic_client_hello_test.rs and quic_crypto_config_test.rs.
// TestConfigureCertificateCompressionPreservesOtherAlgorithms is in
// cert_compression_test.rs.

use std::cell::RefCell;
use std::rc::Rc;

use super::client_hello_test::HelloSocket;
use super::reference_test::*;
use super::ssl_client_socket_impl_native_test::*;
use super::*;
use crate::internal::base::LRUCache;
use crate::internal::boringssl::ssl::{self as bssl, Error, Session};
use crate::internal::net::base::*;
use crate::internal::testutil::on_sequence;

#[tokio::test]
async fn test_sni_and_verify_policy() {
    on_sequence(|runner| async move {
        let c = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        let long_label = "a".repeat(64) + ".example";
        let keys = generate_certificate(false);
        for (host, sni) in [
            ("proxy.example", true),
            ("localhost", true),
            ("Proxy.example.", true),
            ("-label.example", true),
            ("a._bad", true),
            ("a..example", true),
            (&long_label, true),
            ("127.0.0.1", false),
            ("0x7f.0.0.1", false),
            ("::1", false),
        ] {
            let tcp = tls_config(&c, None, host, 443, false);
            assert!(client_ssl_context().unwrap().reverify_on_resume, "wrong resumption policy");
            let verify_peer = tcp.with_tls(|tls| {
                assert_eq!(!tls.server_name().is_empty(), sni, "host {host:?} SNI {:?}", tls.server_name());
                assert!(!tls.enable_early_data && tls.enable_false_start, "wrong resumption policy");
                tls.config_mut().unwrap().verify_peer.clone().unwrap()
            });
            for (cert, want) in [(vec![1], ERR_SSL_SERVER_CERT_BAD_FORMAT), (keys.cert.clone(), ERR_UNEXPECTED)] {
                // A missing verifier should fail closed.
                assert_eq!(verify_peer(&[cert], &[], &[], None), Err(Error::Net(want)));
            }
        }
        for id in [0x002f, 0x0035, 0x009c, 0x009d, 0xc013, 0xc014, 0xdead] {
            assert!(!is_tls_cipher_suite_allowed_by_http2(id), "HTTP/2 accepted {id:#06x}");
        }
    })
    .await;
}

/// The host supplies a parsed address, or none.
#[tokio::test]
async fn test_session_peer_ip() {
    on_sequence(|runner| async move {
        for (addr, ip) in [
            ("", ""),
            ("123.4.5.6:443", "123.4.5.6"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("[::ffff:192.0.2.1]:443", "192.0.2.1"),
        ] {
            let conn = HostConn { remote_addr: addr.parse().ok(), ..HostConn::new(tokio::io::duplex(1).0) };
            let c = new_socket(&runner, Some(HostStream::new(conn, &runner)));
            assert_eq!(c.peer_ip(), ip, "addr {addr:?}");
        }
        assert_eq!(new_socket(&runner, None).peer_ip(), "");
    })
    .await;
}

fn test_cache_key(i: i32) -> SessionKey {
    SessionKey { server: HostPortPair { host: format!("proxy{i}.example"), port: 443 }, ..Default::default() }
}

#[test]
fn test_session_cache_lru_and_generation() {
    let mut c = ClientSessionCache::new();
    // A zero Session has expired and is sufficient to exercise eviction,
    // generations, and sweeps without exporting a synthetic ticket constructor.
    let s = Rc::new(Session::default());
    for i in 0..MAX_ENTRIES {
        c.insert(0, test_cache_key(i as i32), s.clone());
    }
    c.insert(0, test_cache_key(0), s.clone());
    c.insert(0, test_cache_key(MAX_ENTRIES as i32), s.clone());
    assert_eq!(c.cache.size(), MAX_ENTRIES);
    assert!(c.cache.peek(&test_cache_key(0)).is_some() && c.cache.peek(&test_cache_key(1)).is_none(), "LRU order");
    assert!(c.lookup(&test_cache_key(0)).is_none() && c.cache.size() == MAX_ENTRIES - 1, "expired session retained");
    for _ in 1..EXPIRATION_CHECK_COUNT {
        c.lookup(&test_cache_key(-1));
    }
    assert!(c.cache.empty(), "missed expiry sweep");
    c.insert(0, test_cache_key(1), s.clone());
    let generation = c.generation_number;
    c.flush();
    c.insert(generation, test_cache_key(2), s.clone());
    assert!(c.cache.empty(), "accepted stale session after flush");
    c.insert(c.generation_number, test_cache_key(3), s);
    assert_eq!(c.cache.size(), 1, "rejected current generation");
}

#[test]
fn test_session_cache_disabled() {
    let mut c = ClientSessionCache { cache: LRUCache::new(0), ..ClientSessionCache::new() };
    c.insert(0, test_cache_key(1), Rc::new(Session::default()));
    assert!(c.cache.empty(), "put into a zero-capacity cache");
}

#[tokio::test]
async fn test_session_cache_ticket_order_reference() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        let server = launch_server(&keys, &ServerSetup::tls13("h2", ""));
        let client = test_client_context(&runner, &keys.cert);
        let cache = client.cache.as_ref().unwrap();
        let expired = Rc::new(Session::default());
        cache.borrow_mut().insert(0, test_cache_key(0), expired.clone());
        let conn = tls_config(&client, Some(server.dial()), HOST, 443, false);
        let tickets = Rc::new(RefCell::new(Vec::new()));
        let (c, received) = (conn.clone(), tickets.clone());
        conn.with_tls(|tls| {
            tls.new_session = Some(Box::new(move |ticket| {
                received.borrow_mut().push(ticket.clone());
                c.new_session_callback(ticket);
            }))
        });
        assert_eq!(connect_and_wait(&conn).await, OK);
        read_and_close_server_state(&conn).await;
        let tickets = tickets.take();
        assert!(tickets.len() == 2 && !Rc::ptr_eq(&tickets[0], &tickets[1]), "expected two different tickets");

        // Sweep expired entries on both sides of the live pair, then
        // consume the two tickets in reverse order of receipt.
        let key = conn.get_session_cache_key(String::new());
        let mut c = cache.borrow_mut();
        let front = |c: &ClientSessionCache| c.cache.key(c.cache.begin().unwrap()).clone();
        c.insert(0, test_cache_key(1), expired.clone());
        c.flush_expired_sessions();
        assert!(c.cache.size() == 1 && front(&c) == key, "expiry sweep did not preserve the live pair");
        c.insert(0, test_cache_key(2), expired);
        assert!(Rc::ptr_eq(&c.lookup(&key).unwrap(), &tickets[1]), "lookup did not pop its newest ticket");
        assert!(front(&c) == key, "lookup did not promote the key");
        assert!(Rc::ptr_eq(&c.lookup(&key).unwrap(), &tickets[0]));
        assert!(c.cache.peek(&key).is_none(), "final ticket did not erase the key");
    })
    .await;
}

#[tokio::test]
async fn test_session_cache_across_partitions() {
    on_sequence(|runner| async move {
        let root = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        let bind = |key: NetworkAnonymizationKey| {
            let mut cfg = test_socket_config(&root, false);
            cfg.network_anonymization_key = key;
            SslClientSocketImpl::new(&root, None, server_name("proxy.example"), cfg)
        };
        let key_of = |c: &SslClientSocketImpl| c.get_session_cache_key(String::new());
        let (a, b) = (bind(create_transient()), bind(create_transient()));
        let (first, second) = (key_of(&a), key_of(&b));
        assert!(Rc::ptr_eq(&a.context, &b.context));
        assert!(first != second && first != a.get_session_cache_key("192.0.2.1".to_string()));
        assert!(first == key_of(&bind(first.network_anonymization_key.clone())));
        assert!(first != key_of(&bind(NetworkAnonymizationKey::default())), "wrong session cache key");

        // A second insertion refreshes the first partition. The next partition
        // must evict the least recently used key from the same 1024-entry LRU.
        let cache = root.cache.as_ref().unwrap();
        let expired = Rc::new(Session::default());
        let insert = |conn: &SslClientSocketImpl| {
            let generation = conn.initial_session_cache_generation_number.get();
            cache.borrow_mut().insert(generation, key_of(conn), expired.clone());
        };
        insert(&a);
        insert(&b);
        for _ in 2..MAX_ENTRIES {
            insert(&bind(create_transient()));
        }
        insert(&a);
        insert(&bind(create_transient()));
        {
            let cache = &cache.borrow().cache;
            assert!(
                cache.size() == MAX_ENTRIES && cache.peek(&first).is_some() && cache.peek(&second).is_none(),
                "TCP session limit or recency was partitioned"
            );
        }

        // Cache misses in different partitions contribute to one sweep counter.
        let init = |c: &SslClientSocketImpl| c.init(client_ssl_context().unwrap()).unwrap();
        for _ in 0..EXPIRATION_CHECK_COUNT - 1 {
            init(&bind(create_transient()));
        }
        let state = || (cache.borrow().cache.size(), cache.borrow().lookups_since_flush);
        assert_eq!(state(), (MAX_ENTRIES, EXPIRATION_CHECK_COUNT - 1), "did not count misses across partitions");
        init(&b);
        assert_eq!(state(), (0, 0), "partition lookup did not sweep expired sessions");
        cache.borrow_mut().flush();
        insert(&a);
        assert_eq!(state().0, 0, "flush accepted a stale callback from another partition");
        let fresh = bind(first.network_anonymization_key.clone());
        init(&fresh);
        insert(&fresh);
        assert!(cache.borrow().cache.peek(&first).is_some(), "new socket did not capture the current generation");
    })
    .await;
}

/// Each network sequence has a thread of its own, and an SSL_CTX there.
#[test]
fn test_concurrent_ssl_context_flights() {
    let flight = |name: String| async move {
        on_sequence(|runner| async move {
            let client = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
            let original_anchors = client.select_all_trust_anchor_ids();
            let tcp = tls_config(&client, None, &name, 443, false);
            let wire = HelloSocket::default();
            let output = wire.output.clone();
            tcp.with_tls(|tls| {
                tls.set_bio(Box::new(wire));
                tls.set_connect_state();
                assert_eq!(tls.handshake(), Err(Error::UnexpectedEof));
                assert_eq!(tls.server_name(), name);
            });
            let sent = output.take();
            assert!(sent.windows(name.len()).any(|w| w == name.as_bytes()), "sent another connection's SNI");
            // The failed handshake keeps its private options.
            let next = tls_config(&client, None, &name, 443, false);
            next.with_tls(|tls| {
                let options = tls.config_mut().unwrap();
                assert_eq!(options.groups[0], bssl::GROUP_X25519_MLKEM768);
                assert_eq!(options.requested_trust_anchors.as_ref(), Some(&original_anchors));
            });
            assert!(client_ssl_context().unwrap().verify_peer.is_none(), "private callback leaked");
            assert_eq!(client.select_all_trust_anchor_ids(), original_anchors);
        })
        .await;
    };
    std::thread::scope(|scope| {
        for i in 0..8 {
            scope.spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                runtime.block_on(flight(format!("host-{i}.example")));
            });
        }
    });
}
