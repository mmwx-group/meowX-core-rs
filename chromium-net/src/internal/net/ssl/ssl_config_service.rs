// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/ssl/ssl_config_service.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::boringssl::ssl as bssl;
use crate::internal::net::base::EchMode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SslNamedGroupInfo {
    pub(super) group_id: u16,
    pub(super) send_key_share: bool,
}

pub(super) const DEFAULT_SSL_SUPPORTED_GROUPS: [SslNamedGroupInfo; 4] = [
    SslNamedGroupInfo { group_id: bssl::GROUP_X25519_MLKEM768, send_key_share: true },
    SslNamedGroupInfo { group_id: bssl::GROUP_X25519, send_key_share: true },
    SslNamedGroupInfo { group_id: bssl::GROUP_P256, send_key_share: false },
    SslNamedGroupInfo { group_id: bssl::GROUP_P384, send_key_share: false },
];

#[derive(Clone, Debug)]
pub struct SslContextConfig {
    pub(super) version_min: u16,
    pub(super) version_max: u16,
    pub(super) supported_named_groups: Vec<SslNamedGroupInfo>,
    pub(super) trust_anchor_ids: Vec<u8>,
}

impl SslContextConfig {
    pub(super) fn new() -> SslContextConfig {
        SslContextConfig {
            version_min: bssl::TLS12,
            version_max: bssl::TLS13,
            supported_named_groups: DEFAULT_SSL_SUPPORTED_GROUPS.to_vec(),
            trust_anchor_ids: Vec::new(),
        }
    }

    pub(super) fn get_supported_groups(&self, key_shares_only: bool) -> Vec<u16> {
        let mut groups_out = Vec::with_capacity(self.supported_named_groups.len());
        for group in &self.supported_named_groups {
            if !key_shares_only || group.send_key_share {
                groups_out.push(group.group_id);
            }
        }
        groups_out
    }

    /// Naive's compiled kTLSTrustAnchorIDs feature is enabled.
    pub fn should_advertise_trust_anchor_ids(&self) -> bool {
        !self.trust_anchor_ids.is_empty()
    }

    /// SelectAllTrustAnchorIDs returns the configured vector by reference.
    /// The compiled root store has no time-bound override.
    pub(super) fn select_all_trust_anchor_ids(&self) -> &[u8] {
        &self.trust_anchor_ids
    }
}

/// ConfigService supplies the connection defaults used by both TCP and QUIC.
/// get_ssl_context_config returns a private snapshot, as in the by-value
/// C++ interface. A Naive client has no configuration change observers.
pub trait ConfigService {
    fn get_ssl_context_config(&self) -> SslContextConfig;
    fn get_ech_mode(&self, hostname: &str) -> EchMode;
}
