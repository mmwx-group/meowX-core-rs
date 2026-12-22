// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_session_key.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::net::base;

/// SessionKey holds the fields that vary for a single-hop proxy. The
/// remaining SpdySessionKey fields are fixed for the entire network session.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub host_port_pair: base::HostPortPair,
    pub proxy_chain: base::ProxyChain,
    pub network_anonymization_key: base::NetworkAnonymizationKey,
}
