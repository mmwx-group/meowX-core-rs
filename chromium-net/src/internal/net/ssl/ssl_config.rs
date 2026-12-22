// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/ssl/ssl_config.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::BTreeMap;

use crate::internal::net::base::NetworkAnonymizationKey;

/// SocketConfig contains the SSLConfig values selected by the proxy's
/// connect job. ALPS settings are looked up only for offered ALPN protocols.
#[derive(Clone, Default)]
pub struct SocketConfig {
    pub alpn_protos: Vec<String>,
    pub application_settings: BTreeMap<String, Vec<u8>>,
    pub network_anonymization_key: NetworkAnonymizationKey,
    pub ech_config_list: Vec<u8>,
    pub trust_anchor_ids: Vec<u8>,
}
