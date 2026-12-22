// Rust translation of naiveproxy-go e610e492 internal/net/http/connect_job_params_factory_test.go.

use std::rc::Rc;

use super::http_proxy_connect_job_test::{test_chain, test_context, UnexpectedFactory};
use super::proxy_client_socket_test::{endpoint, inline_runner};
use super::*;
use crate::internal::net::{base, socket};
use crate::internal::url;

#[test]
fn test_proxy_alpn_per_job_and_network_key() {
    let proxy = test_chain(base::ProxyScheme::SchemeHTTPS, 8443);
    let context = test_context(&inline_runner(), proxy.clone(), Rc::new(UnexpectedFactory));
    let session = NetworkSession::new(socket::PoolLimits::default(), context);
    let key = base::create_transient();
    let first = session.create_proxy_params(endpoint(), 0, &key);
    let origin = url::checked_https_origin("proxy.test", 8443);
    session
        .http_server_properties
        .set_http11_required(&origin, &key);
    let fallback = session.create_proxy_params(endpoint(), 0, &key);
    let other = base::create_transient();
    let separate = session.create_proxy_params(endpoint(), 0, &other);
    for (params, key, alpn) in [
        (first, &key, &["h2", "http/1.1"][..]),
        (fallback, &key, &["http/1.1"]),
        (separate, &other, &["h2", "http/1.1"]),
    ] {
        let ssl_params = params.ssl_params.expect("no TLS parameters");
        let cfg = ssl_params.ssl_config;
        assert!(
            params.network_anonymization_key == *key
                && ssl_params.network_anonymization_key == *key,
            "lost network key in proxy or nested TLS parameters"
        );
        assert_eq!(ssl_params.host_and_port, *proxy.last().host_port_pair());
        assert_eq!(params.endpoint, endpoint());
        assert_eq!(cfg.alpn_protos, alpn);
        assert_eq!(
            cfg.application_settings.get("h2"),
            Some(&Vec::new()),
            "missing HTTP/2 ALPS entry"
        );
    }
    session.close();
}
