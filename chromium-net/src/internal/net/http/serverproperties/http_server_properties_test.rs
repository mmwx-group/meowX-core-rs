// Rust translation of naiveproxy-go e610e492 internal/net/http/serverproperties/http_server_properties_test.go.

use super::*;
use crate::internal::base::TimeDelta;
use crate::internal::net::base::{create_transient, HostPortPair, NetworkAnonymizationKey};
use crate::internal::url::{checked_https_origin, ConstructPolicy, SchemeHostPort};

#[test]
fn test_http11_required_capacity() {
    let props = ServerProperties::new();
    let origin = checked_https_origin("proxy.test", 443);
    let mut keys = vec![NetworkAnonymizationKey::default(); MAX_SERVERS_REQUIRING_HTTP11_ENTRIES];
    for key in keys.iter_mut() {
        *key = create_transient();
        props.set_http11_required(&origin, key);
    }
    assert!(
        props.requires_http11(&origin, &keys[0]),
        "first key evicted before capacity"
    );
    props.set_http11_required(&origin, &keys[2]);
    props.set_http11_required(&origin, &create_transient());
    assert!(
        props.requires_http11(&origin, &keys[0])
            && !props.requires_http11(&origin, &keys[1])
            && props.requires_http11(&origin, &keys[2]),
        "lookups and updates must both refresh recency"
    );
    assert!(
        !props.requires_http11(&checked_https_origin("proxy.test", 444), &keys[0]),
        "mixed different origins"
    );
}

#[test]
fn test_normalize_scheme_host_port() {
    let p = ServerProperties::new();
    let key = create_transient();
    for pair in [["ws", "http"], ["wss", "https"]] {
        let ws = SchemeHostPort::new(
            pair[0],
            "proxy.test",
            8443,
            ConstructPolicy::CheckCanonicalization,
        );
        let http = SchemeHostPort::new(
            pair[1],
            "proxy.test",
            8443,
            ConstructPolicy::CheckCanonicalization,
        );
        assert!(
            !p.requires_http11(&ws, &key),
            "unexpected fallback for {}",
            ws.scheme
        );
        p.set_http11_required(&ws, &key);
        assert!(
            p.requires_http11(&http, &key) && p.requires_http11(&ws, &key),
            "HTTP/1.1 fallback did not normalize {}",
            ws.scheme
        );
        let stats = ServerNetworkStats {
            srtt: TimeDelta::from_milliseconds(23),
            ..Default::default()
        };
        p.set_server_network_stats(&ws, &key, stats);
        assert_eq!(
            p.get_server_network_stats(&http, &key),
            Some(stats),
            "network stats did not normalize {}",
            ws.scheme
        );
        p.clear_server_network_stats(&ws, &key);
        assert!(
            p.get_server_network_stats(&http, &key).is_none(),
            "network stats not cleared for {}",
            ws.scheme
        );
    }
}

#[test]
fn test_http11_required_invalid_origin() {
    let p = ServerProperties::new();
    let key = create_transient();
    let invalid = checked_https_origin("2001:db8::1", 443);
    p.set_http11_required(&invalid, &key);
    assert!(
        p.servers_requiring_http11.borrow().empty() && !p.requires_http11(&invalid, &key),
        "noncanonical origin was recorded"
    );
}

#[test]
fn test_network_stats_recency_and_clear() {
    let p = ServerProperties::new();
    let server = checked_https_origin("proxy.test", 443);
    let other = checked_https_origin("proxy.test", 8443);
    let mut keys = vec![NetworkAnonymizationKey::default(); 500];
    let stats = ServerNetworkStats {
        srtt: TimeDelta::from_milliseconds(39),
        bandwidth_estimate: 100000,
    };
    for key in keys.iter_mut() {
        *key = create_transient();
        p.set_server_network_stats(&server, key, stats);
    }
    assert!(
        p.get_server_network_stats(&server, &keys[0]) == Some(stats)
            && p.get_server_network_stats(&other, &keys[0]).is_none(),
        "measurement not scoped by origin and network key"
    );
    p.set_server_network_stats(&server, &keys[1], stats);
    p.set_server_network_stats(&other, &keys[0], ServerNetworkStats::default());
    assert!(
        p.get_server_network_stats(&server, &keys[2]).is_none()
            && p.get_server_network_stats(&server, &keys[1]).is_some()
            && p.get_server_network_stats(&server, &keys[0]).is_some(),
        "read or unchanged update did not promote the entry"
    );
    p.clear_server_network_stats(&server, &keys[0]);
    p.clear_server_network_stats(&server, &keys[0]);
    assert!(
        p.server_info_map.borrow().size() == 499
            && p.get_server_network_stats(&server, &keys[0]).is_none()
            && p.get_server_network_stats(&other, &keys[0]).is_some(),
        "Clear did not erase exactly one entry"
    );
}

#[test]
fn test_recently_broken_recency_and_confirmation() {
    let p = ServerProperties::new();
    let service = HostPortPair {
        host: "proxy.test".to_string(),
        port: 443,
    };
    let other = HostPortPair {
        host: "proxy.test".to_string(),
        port: 8443,
    };
    let mut keys = vec![NetworkAnonymizationKey::default(); 200];
    for key in keys.iter_mut() {
        *key = create_transient();
        p.mark_alternative_service_recently_broken(&service, key);
    }
    assert!(
        p.was_alternative_service_recently_broken(&service, &keys[0])
            && !p.was_alternative_service_recently_broken(&other, &keys[0]),
        "service not scoped by endpoint"
    );
    p.mark_alternative_service_recently_broken(&service, &keys[1]);
    p.mark_alternative_service_recently_broken(&other, &keys[0]);
    assert!(
        !p.was_alternative_service_recently_broken(&service, &keys[2])
            && p.was_alternative_service_recently_broken(&service, &keys[1])
            && p.was_alternative_service_recently_broken(&service, &keys[0]),
        "recently broken list did not evict the least recently used service"
    );
    p.confirm_alternative_service(&service, &keys[0]);
    assert!(
        !p.was_alternative_service_recently_broken(&service, &keys[0])
            && p.was_alternative_service_recently_broken(&other, &keys[0]),
        "confirmation cleared the wrong service"
    );
}
