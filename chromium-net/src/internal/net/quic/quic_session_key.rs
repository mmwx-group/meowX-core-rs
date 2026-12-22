// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_session_key.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::net::base::{HostPortPair, NetworkAnonymizationKey, ProxyChain};
use crate::internal::quiche::quic::core::crypto::ServerID;

/// The outbound uses SessionUsage::kProxy and a known QUIC version.
/// Privacy mode, secure DNS policy and network handle are fixed.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub server_id: ServerID,
    pub proxy_chain: ProxyChain,
    pub network_anonymization_key: NetworkAnonymizationKey,
}

impl SessionKey {
    pub fn new(host_port_pair: &HostPortPair, proxy_chain: ProxyChain, key: NetworkAnonymizationKey) -> SessionKey {
        SessionKey {
            server_id: ServerID::new(host_port_pair.host.clone(), host_port_pair.port),
            proxy_chain,
            network_anonymization_key: key,
        }
    }
}
