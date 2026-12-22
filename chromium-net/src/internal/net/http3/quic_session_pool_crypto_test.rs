// Rust translation of internal/net/http3/quic_session_pool_crypto_test.go (naiveproxy-go e610e492).

use std::collections::HashSet;
use std::rc::Rc;

use super::quic_session_pool_test::*;
use super::*;
use crate::internal::net::base::{create_transient, direct_proxy_chain, HostPortPair};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::quic::SessionKey;
use crate::internal::net::ssl;
use crate::internal::quiche::quic::core as quic_core;
use crate::internal::testutil::on_sequence;
use crate::internal::url::checked_https_origin;

#[tokio::test]
async fn test_crypto_config_handles() {
    with_pool(|pool| async move {
        let recent = |key: &QuicCryptoClientConfigKey| pool.recent_crypto_config_map.borrow().peek(key).is_some();
        let key = test_session_alias_key(443).session_key;
        let first_key = QuicCryptoClientConfigKey::new(&key);
        let first = pool.create_crypto_config_handle(first_key.clone());
        let alternate = SessionKey::new(
            &HostPortPair { host: "other.test".into(), port: 8443 },
            key.proxy_chain.clone(),
            key.network_anonymization_key.clone(),
        );
        let second = pool.create_crypto_config_handle(QuicCryptoClientConfigKey::new(&alternate));
        assert!(
            Rc::ptr_eq(&first.owner, &second.owner) && first.owner.num_refs.get() == 2,
            "server ID must not partition the crypto configuration"
        );
        let other = SessionKey::new(
            &HostPortPair { host: "proxy.example".into(), port: 443 },
            direct_proxy_chain(),
            key.network_anonymization_key.clone(),
        );
        let another_chain = pool.create_crypto_config_handle(QuicCryptoClientConfigKey::new(&other));
        assert!(!Rc::ptr_eq(&another_chain.owner, &first.owner), "configuration reused across proxy chains");
        let a = first.get_config().for_server("proxy.test", 443).unwrap();
        let b = second.get_config().for_server("other.test", 8443).unwrap();
        let tls = |c: &quic_core::crypto::ClientConfig| Rc::as_ptr(c.tls.as_ref().unwrap());
        let cache = |c: &quic_core::crypto::ClientConfig| Rc::as_ptr(c.session_cache.as_ref().unwrap());
        assert!(
            a.server_id != b.server_id && tls(&a) == tls(&b) && cache(&a) == cache(&b),
            "servers in one partition should share SSL_CTX and the ticket cache"
        );
        // Each configuration has its own copy of the group preferences.
        assert!(!a.preferred_groups.is_empty() && !b.preferred_groups.is_empty());
        let c = another_chain.get_config().for_server("proxy.test", 443).unwrap();
        assert!(
            tls(&c) != tls(&a) && cache(&c) != cache(&a),
            "another proxy chain reused SSL_CTX or the ticket cache"
        );
        let original = first.get_config().clone();
        drop(first);
        assert!(!recent(&first_key) && second.owner.num_refs.get() == 1, "moved a referenced configuration");
        drop(second);
        assert!(
            !pool.active_crypto_config_map.borrow().contains_key(&first_key) && recent(&first_key),
            "did not retain unused configuration"
        );
        let again = pool.create_crypto_config_handle(first_key.clone());
        assert!(
            Rc::ptr_eq(again.get_config(), &original) && !recent(&first_key),
            "promotion did not preserve the crypto configuration"
        );
        drop(again);
        for _ in 0..100 {
            let k = QuicCryptoClientConfigKey { network_anonymization_key: create_transient(), ..first_key.clone() };
            let h = pool.create_crypto_config_handle(k);
            assert!(!Rc::ptr_eq(h.get_config(), &original), "ticket cache reused under another network key");
        }
        assert!(
            pool.recent_crypto_config_map.borrow().size() == 100
                && !recent(&first_key)
                && pool.active_crypto_config_map.borrow().len() == 1,
            "wrong inactive capacity or evicted active configuration"
        );
        let again = pool.create_crypto_config_handle(first_key);
        assert!(!Rc::ptr_eq(again.get_config(), &original), "evicted configuration still reachable");
    })
    .await;
}

#[tokio::test]
async fn test_crypto_config_origin_snapshot() {
    on_sequence(|runner| async move {
        let proxy = checked_https_origin("proxy.example", 443);
        let alias = checked_https_origin("other.test", 8443);
        let earlier = checked_https_origin("first.example", 443);
        let mut origins = HashSet::from([proxy.clone(), earlier.clone()]);
        let client = ssl::NativeClientContext::new(&runner, Some(ssl::new_naive_config_service()), None);
        let network = TestNetwork::new().network();
        let p = SessionPool::new(&runner, network, &client, &ServerProperties::new(), &origins);
        origins.remove(&proxy);
        origins.insert(alias);
        assert_eq!(p.origins_to_force_quic_on, [earlier, proxy], "pool did not copy the QUIC parameters");
        p.close().await;
    })
    .await;
}

#[test]
fn test_hosts_from_scheme_host_ports() {
    let origins = [
        checked_https_origin("proxy.example", 443),
        checked_https_origin("proxy.example", 8443),
        checked_https_origin("other.test", 443),
    ];
    let hosts = hosts_from_scheme_host_ports(&origins);
    assert_eq!(hosts, HashSet::from(["proxy.example".to_string(), "other.test".to_string()]), "hosts by name");
    assert_eq!(hosts_from_scheme_host_ports(&origins[..2]).len(), 1);
    assert!(hosts_from_scheme_host_ports(&[]).is_empty(), "empty origin set allowed all hosts");
}
