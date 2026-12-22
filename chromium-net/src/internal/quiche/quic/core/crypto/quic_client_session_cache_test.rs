// Rust translation of internal/quiche/quic/core/crypto/quic_client_session_cache_test.go (naiveproxy-go e610e492).

use std::any::Any;
use std::rc::Rc;

use super::*;
use crate::internal::boringssl::ssl;

fn test_cache_key(i: usize) -> ServerID {
    ServerID::new(format!("proxy{i}.example"), 443)
}

#[test]
fn test_server_id_cache_key() {
    for host in ["proxy.example", "2001:db8::1", "[2001:db8::1]", ""] {
        let id = ServerID::new(host, 65535);
        assert!(
            id.host == host && id.port == 65535 && id.cache_key == format!("{host}:65535"),
            "server ID {id:?}"
        );
    }
}

struct TestTransportParameters(Vec<u8>);

impl TransportParameters for TestTransportParameters {
    fn clone_parameters(&self) -> Rc<dyn TransportParameters> {
        Rc::new(TestTransportParameters(self.0.clone()))
    }

    fn equal(&self, other: &dyn TransportParameters) -> bool {
        let other = other.as_any().downcast_ref::<TestTransportParameters>().unwrap();
        self.0 == other.0 || self.0 == [4, 2, 0x40, 1] && other.0 == [4, 1, 1]
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn test_params(data: &[u8]) -> TestTransportParameters {
    TestTransportParameters(data.to_vec())
}

fn same(a: &Option<Rc<ssl::Session>>, b: &Rc<ssl::Session>) -> bool {
    a.as_ref().is_some_and(|a| Rc::ptr_eq(a, b))
}

#[test]
fn test_quic_session_cache() {
    let mut c = ClientSessionCache::default();
    let k = test_cache_key(1);
    let [first, second, third] = [(); 3].map(|_| Rc::new(ssl::Session::default()));
    let (mut tp, mut state, mut token) = (test_params(&[4, 1, 1]), vec![3], vec![5]);
    c.on_new_token_received(&k, &token);
    assert!(c.cache.order.is_empty(), "created entry for token without session");
    c.insert(&k, first.clone(), &tp, Some(&state));
    c.on_new_token_received(&k, &token);
    c.on_new_token_received(&k, &[]);
    (tp.0[0], state[0], token[0]) = (99, 99, 99);
    {
        let entry = &c.cache.entries[&k.cache_key].1;
        let params = entry.params.as_ref().unwrap().as_any().downcast_ref::<TestTransportParameters>().unwrap();
        assert!(
            params.0[0] == 4 && entry.application_state.as_ref().unwrap()[0] == 3 && entry.token[0] == 5,
            "cached mutable caller memory"
        );
    }
    c.insert(&k, second.clone(), &test_params(&[4, 2, 0x40, 1]), Some(&[3]));
    {
        let entry = &c.cache.entries[&k.cache_key].1;
        assert!(
            same(&entry.sessions[0], &second) && same(&entry.sessions[1], &first),
            "failed to merge equivalent transport parameters"
        );
    }
    c.clear_early_data(&k);
    c.insert(&k, third.clone(), &test_params(&[4, 1, 1]), Some(&[3]));
    {
        let entry = &mut c.cache.entries.get_mut(&k.cache_key).unwrap().1;
        assert!(
            same(&entry.pop_session(), &third) && same(&entry.pop_session(), &second) && entry.pop_session().is_none(),
            "wrong QUIC ticket order"
        );
    }
    c.insert(&k, first.clone(), &test_params(&[4, 1, 1]), None);
    c.insert(&k, second.clone(), &test_params(&[4, 1, 1]), Some(&[]));
    {
        let entry = &c.cache.entries[&k.cache_key].1;
        assert!(
            entry.sessions[1].is_none() && entry.token.is_empty(),
            "reused absent application state as empty"
        );
    }
    c.insert(&k, third, &test_params(&[4, 1, 2]), Some(&[]));
    assert!(
        c.cache.entries[&k.cache_key].1.sessions[1].is_none(),
        "retained ticket for different peer parameters"
    );
    c.lookup(&k, 1);
    assert!(c.cache.order.is_empty(), "retained expired session");
    for i in 0..=DEFAULT_MAX_ENTRIES {
        c.insert(&test_cache_key(i), first.clone(), &tp, None);
    }
    assert!(
        c.cache.order.len() == DEFAULT_MAX_ENTRIES && !c.cache.entries.contains_key(&test_cache_key(0).cache_key),
        "QUIC LRU eviction"
    );
}

#[test]
fn test_quic_lru_cache_order() {
    let mut c = QuicLRUCache::default();
    for i in 0..DEFAULT_MAX_ENTRIES {
        c.insert(&test_cache_key(i).cache_key, CacheEntry::default());
    }
    let (first, second) = (test_cache_key(0).cache_key, test_cache_key(1).cache_key);
    assert!(
        c.order.first_key_value().unwrap().1 == &first
            && c.lookup(&first).is_some()
            && c.order.last_key_value().unwrap().1 == &first,
        "lookup did not move the first server to the back"
    );
    c.insert(&test_cache_key(DEFAULT_MAX_ENTRIES).cache_key, CacheEntry::default());
    assert!(c.lookup(&second).is_none() && c.lookup(&first).is_some(), "evicted a recently used server");
    c.insert(&first, CacheEntry { token: vec![1], ..Default::default() });
    let last = c.order.last_key_value().unwrap();
    assert!(
        c.order.len() == DEFAULT_MAX_ENTRIES
            && last.1 == &first
            && c.entries[&first].0 == *last.0
            && c.entries[&first].1.token == [1],
        "overwriting an existing server created a duplicate or evicted an unrelated entry"
    );
}
