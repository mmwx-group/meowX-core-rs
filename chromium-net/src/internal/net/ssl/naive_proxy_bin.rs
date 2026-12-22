// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of MySSLConfigService in net/tools/naive/naive_proxy_bin.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::net::base::EchMode;
use crate::internal::net::cert;

struct MySSLConfigService {
    config: SslContextConfig,
    ech_mode: EchMode,
}

/// NewNaiveConfigService uses the pinned feature defaults. The client
/// advertises non-MTC trust anchor IDs and leaves post-quantum groups enabled.
pub fn new_naive_config_service() -> Rc<dyn ConfigService> {
    new_naive_config_service_with_ech_mode(EchMode::EchOpportunistic)
}

/// The host can require ECH for its single configured proxy.
pub fn new_naive_config_service_with_ech_mode(mode: EchMode) -> Rc<dyn ConfigService> {
    let mut config = SslContextConfig::new();
    let ids = cert::get_trust_anchor_ids_from_compiled_in_root_store();
    config.trust_anchor_ids = cert::encode_tls_requested_trust_anchor_id_list(&ids);
    Rc::new(MySSLConfigService { config, ech_mode: mode })
}

impl ConfigService for MySSLConfigService {
    fn get_ssl_context_config(&self) -> SslContextConfig {
        self.config.clone()
    }

    fn get_ech_mode(&self, _hostname: &str) -> EchMode {
        self.ech_mode
    }
}
