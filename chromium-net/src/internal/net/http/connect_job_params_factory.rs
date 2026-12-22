// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/connect_job_params_factory.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::net::{base, socket, ssl};
use crate::internal::url;

pub(super) fn make_ssl_socket_params(
    host_and_port: base::HostPortPair,
    ssl_config: ssl::SocketConfig,
    network_anonymization_key: base::NetworkAnonymizationKey,
) -> socket::SSLSocketParams {
    socket::SSLSocketParams { host_and_port, ssl_config, network_anonymization_key }
}

impl NetworkSession {
    /// Secure proxies use kHttpAll with renegotiation disabled. A fallback
    /// replaces only this job's ALPN list.
    pub(super) fn configure_alpn(
        &self,
        endpoint: &url::SchemeHostPort,
        network_anonymization_key: &base::NetworkAnonymizationKey,
        ssl_config: &mut ssl::SocketConfig,
    ) {
        ssl_config.alpn_protos = self.next_protos.clone();
        ssl_config.application_settings = self.application_settings.clone();
        self.http_server_properties
            .maybe_force_http11(endpoint, network_anonymization_key, &mut ssl_config.alpn_protos);
    }

    /// The single proxy is the final hop. Its network anonymization key is
    /// always the endpoint key, and all requests are tunnels.
    pub(super) fn create_proxy_params(
        &self,
        host_port_pair: base::HostPortPair,
        proxy_chain_index: usize,
        network_anonymization_key: &base::NetworkAnonymizationKey,
    ) -> HttpProxySocketParams {
        let proxy_server = self.context.chain.get_proxy_server(proxy_chain_index);
        // The host supplies the transport to our only proxy. QUIC takes no
        // nested job.
        let mut ssl_params = None;
        if proxy_server.is_secure_http_like() && !proxy_server.is_quic() {
            let pair = proxy_server.host_port_pair();
            let mut proxy_server_ssl_config = ssl::SocketConfig::default();
            self.configure_alpn(
                &url::checked_https_origin(&pair.host, pair.port),
                network_anonymization_key,
                &mut proxy_server_ssl_config,
            );
            ssl_params = Some(make_ssl_socket_params(
                pair.clone(),
                proxy_server_ssl_config,
                network_anonymization_key.clone(),
            ));
        }
        HttpProxySocketParams {
            ssl_params,
            endpoint: host_port_pair,
            proxy_chain: self.context.chain.clone(),
            proxy_chain_index,
            network_anonymization_key: network_anonymization_key.clone(),
        }
    }
}
