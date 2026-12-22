// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_session_pool.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{NetworkAnonymizationKey, ProxyChain};
use crate::internal::net::quic::SessionKey;
use crate::internal::net::ssl::QUICCryptoConfig;

pub(super) const MAX_RECENT_CRYPTO_CONFIGS: usize = 100;

/// SessionUsage is always kProxy. Unlike a session key this key does
/// not contain a server ID. The ticket cache is indexed by that ID.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct QuicCryptoClientConfigKey {
    pub(super) network_anonymization_key: NetworkAnonymizationKey,
    pub(super) proxy_chain: ProxyChain,
}

impl QuicCryptoClientConfigKey {
    pub(super) fn new(key: &SessionKey) -> QuicCryptoClientConfigKey {
        QuicCryptoClientConfigKey {
            network_anonymization_key: key.network_anonymization_key.clone(),
            proxy_chain: key.proxy_chain.clone(),
        }
    }
}

pub(super) struct QuicCryptoClientConfigOwner {
    pub(super) key: QuicCryptoClientConfigKey,
    pub(super) num_refs: Cell<usize>,
    pub(super) config: Rc<QUICCryptoConfig>,
    pub(super) pool: Weak<SessionPool>,
}

impl QuicCryptoClientConfigOwner {
    fn add_ref(&self) {
        self.num_refs.set(self.num_refs.get() + 1);
    }

    fn release_ref(&self) {
        let num_refs = self.num_refs.get().checked_sub(1);
        self.num_refs.set(num_refs.expect("QUIC crypto configuration has no outstanding references"));
    }
}

/// Both a pool job and the session it creates retain a handle. All
/// transitions between the active and recent maps run on the same sequence.
/// Dropping the handle releases it.
pub(super) struct CryptoClientConfigHandle {
    pub(super) owner: Rc<QuicCryptoClientConfigOwner>,
}

impl CryptoClientConfigHandle {
    fn new(owner: Rc<QuicCryptoClientConfigOwner>) -> CryptoClientConfigHandle {
        owner.add_ref();
        CryptoClientConfigHandle { owner }
    }

    pub(super) fn get_config(&self) -> &Rc<QUICCryptoConfig> {
        &self.owner.config
    }
}

impl Drop for CryptoClientConfigHandle {
    fn drop(&mut self) {
        self.owner.release_ref();
        if self.owner.num_refs.get() == 0 {
            if let Some(pool) = self.owner.pool.upgrade() {
                pool.on_all_crypto_client_ref_released(&self.owner);
            }
        }
    }
}

impl SessionPool {
    pub(super) fn create_crypto_config_handle(&self, key: QuicCryptoClientConfigKey) -> CryptoClientConfigHandle {
        // PartitionConnectionsByNetworkIsolationKey is enabled in NaiveProxy.
        let mut active = self.active_crypto_config_map.borrow_mut();
        if let Some(owner) = active.get(&key) {
            return CryptoClientConfigHandle::new(owner.clone());
        }

        let mut recent = self.recent_crypto_config_map.borrow_mut();
        if let Some(iter) = recent.peek(&key) {
            let owner = recent.value(iter).clone();
            active.insert(key, owner.clone());
            recent.erase(iter);
            return CryptoClientConfigHandle::new(owner);
        }

        let hostnames_to_allow_unknown_roots = hosts_from_scheme_host_ports(&self.origins_to_force_quic_on);
        let owner = Rc::new(QuicCryptoClientConfigOwner {
            key: key.clone(),
            num_refs: Cell::new(0),
            config: Rc::new(self.ssl_client_context.new_quic_crypto_config(hostnames_to_allow_unknown_roots)),
            pool: self.weak_self.clone(),
        });
        active.insert(key, owner.clone());
        CryptoClientConfigHandle::new(owner)
    }

    fn on_all_crypto_client_ref_released(&self, owner: &Rc<QuicCryptoClientConfigOwner>) {
        self.recent_crypto_config_map.borrow_mut().put(owner.key.clone(), owner.clone());
        self.active_crypto_config_map.borrow_mut().remove(&owner.key);
    }
}
