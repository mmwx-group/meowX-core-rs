// Rust translation of naiveproxy-go e610e492 internal/net/base/proxy_chain_test.go.

use super::*;

#[test]
fn test_proxy_chain_value_semantics() {
    let server = ProxyServer::new(
        ProxyScheme::SchemeHTTPS,
        HostPortPair {
            host: "proxy.test".to_string(),
            port: 443,
        },
    );
    let mut servers = vec![server.clone()];
    let chain = ProxyChain::new(Some(&servers));
    servers[0] = ProxyServer::default();
    assert!(
        chain.is_valid()
            && *chain.last() == server
            && chain == ProxyChain::new(Some(&[server.clone()])),
        "chain retained its caller's storage"
    );
    assert!(
        chain.prefix(0) == direct_proxy_chain() && chain.prefix(1) == chain,
        "prefix includes a trailing server"
    );
    let protected = proxy_chain_for_ip_protection(Some(&[server.clone()]));
    assert!(
        protected.prefix(0).is_direct() && protected.prefix(0) != chain.prefix(0),
        "prefix lost the chain ID"
    );
    let bad_chains: [Option<Vec<ProxyServer>>; 3] = [
        None,
        Some(vec![ProxyServer::default()]),
        Some(vec![server.clone(), server.clone()]),
    ];
    for bad in &bad_chains {
        assert!(
            !ProxyChain::new(bad.as_deref()).is_valid()
                && !proxy_chain_for_ip_protection(bad.as_deref()).is_valid(),
            "accepted invalid chain"
        );
    }
}

#[test]
fn test_single_quic_proxy() {
    let server = proxy_scheme_host_and_port_to_proxy_server(ProxyScheme::SchemeQUIC, b"proxy.test");
    assert!(
        server.is_quic() && server.get_port() == 443,
        "unexpected proxy {server:?}"
    );
    let plain = ProxyChain::new(Some(&[server.clone()]));
    let protected = proxy_chain_for_ip_protection(Some(&[server.clone()]));
    assert!(
        plain.is_valid() && protected.is_valid() && plain != protected,
        "plain={plain:?} protected={protected:?}"
    );
    // The default URI parser still requires an explicit opt-in. Naive
    // recognizes quic:// before calling proxy_uri_to_proxy_server.
    assert!(
        !proxy_uri_to_proxy_server(b"quic://proxy.test", ProxyScheme::SchemeInvalid).is_valid(),
        "accepted QUIC without opt-in"
    );
}
