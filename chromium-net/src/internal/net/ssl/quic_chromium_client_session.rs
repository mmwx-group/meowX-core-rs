// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::net::base::EchMode;
use crate::internal::quiche::quic::core::crypto as qcrypto;

impl NativeClientContext {
    pub(super) fn get_quic_ssl_config(&self, ech_mode: EchMode, ech_config_list: &[u8]) -> qcrypto::SSLConfig {
        let mut config = qcrypto::SSLConfig::default();
        let context_config = match &self.ssl_config_service {
            Some(service) => service.get_ssl_context_config(),
            None => self.ssl_context_config.clone(),
        };
        if ech_mode != EchMode::EchDisabled {
            if ech_mode == EchMode::EchStrict {
                config.reject_unusable_ech_config = true;
            }
            config.ech_grease_enabled = true;
            config.ech_config_list = ech_config_list.to_vec();
        }
        if context_config.should_advertise_trust_anchor_ids() {
            config.trust_anchor_ids = Some(context_config.select_all_trust_anchor_ids().to_vec());
        }
        config
    }
}
