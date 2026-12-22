// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_server_properties.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};
use std::rc::Rc;

use super::*;
use crate::internal::base::{LRUCache, LRUEntry, TimeDelta};
use crate::internal::net::base::{HostPortPair, NetworkAnonymizationKey};
use crate::internal::url::{ConstructPolicy, SchemeHostPort};

pub(super) const MAX_SERVER_INFO_ENTRIES: usize = 500;
pub(super) const MAX_SERVERS_REQUIRING_HTTP11_ENTRIES: usize = 100;
pub(super) const MAX_RECENTLY_BROKEN_ALTERNATIVE_SERVICE_ENTRIES: usize = 200;

pub(super) fn normalize_scheme_host_port(server: &SchemeHostPort) -> SchemeHostPort {
    if server.scheme == "wss" {
        return SchemeHostPort::new(
            "https",
            &server.host,
            server.port,
            ConstructPolicy::CheckCanonicalization,
        );
    }
    if server.scheme == "ws" {
        return SchemeHostPort::new(
            "http",
            &server.host,
            server.port,
            ConstructPolicy::CheckCanonicalization,
        );
    }
    server.clone()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServerNetworkStats {
    pub srtt: TimeDelta,
    /// Bits per second.
    pub bandwidth_estimate: i64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct ServerInfoMapKey {
    pub(super) server: SchemeHostPort,
    pub(super) network_anonymization_key: NetworkAnonymizationKey,
}

// Only the network measurements are populated for an explicit QUIC
// proxy. There is no HTTP origin advertising Alt-Svc on this path.
#[derive(Clone, Default)]
pub(super) struct ServerInfo {
    pub(super) server_network_stats: Option<ServerNetworkStats>,
}

impl ServerInfo {
    pub(super) fn empty(&self) -> bool {
        self.server_network_stats.is_none()
    }
}

/// Deref stands in for the cache that Go embeds in this type.
pub(super) struct ServerInfoMap(LRUCache<ServerInfoMapKey, ServerInfo>);

impl Deref for ServerInfoMap {
    type Target = LRUCache<ServerInfoMapKey, ServerInfo>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ServerInfoMap {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl ServerInfoMap {
    /// None only for a cache of capacity 0.
    pub(super) fn get_or_put(&mut self, key: ServerInfoMapKey) -> Option<LRUEntry> {
        if let Some(it) = self.get(&key) {
            return Some(it);
        }
        self.put(key, ServerInfo::default())
    }

    pub(super) fn erase_if_empty(&mut self, it: LRUEntry) -> Option<LRUEntry> {
        if self.value(it).empty() {
            return self.erase(it);
        }
        self.next(it)
    }
}

/// ServerProperties is shared by the HTTP/2 and QUIC pools of one network
/// session. The outbound uses HTTPS origins and no persistent preferences.
///
/// No method calls out of this type, so the borrows never overlap.
pub struct ServerProperties {
    pub(super) server_info_map: RefCell<ServerInfoMap>,
    pub(super) servers_requiring_http11: RefCell<LRUCache<ServerInfoMapKey, ()>>,
    pub(super) broken_alternative_services: RefCell<BrokenAlternativeServices>,
}

impl ServerProperties {
    pub fn new() -> Rc<ServerProperties> {
        Rc::new(ServerProperties {
            server_info_map: RefCell::new(ServerInfoMap(LRUCache::new(MAX_SERVER_INFO_ENTRIES))),
            servers_requiring_http11: RefCell::new(LRUCache::new(
                MAX_SERVERS_REQUIRING_HTTP11_ENTRIES,
            )),
            broken_alternative_services: RefCell::new(BrokenAlternativeServices::new(
                MAX_RECENTLY_BROKEN_ALTERNATIVE_SERVICE_ENTRIES,
            )),
        })
    }

    pub fn requires_http11(&self, server: &SchemeHostPort, key: &NetworkAnonymizationKey) -> bool {
        if self.servers_requiring_http11.borrow().empty() {
            return false;
        }
        self.requires_http11_internal(normalize_scheme_host_port(server), key)
    }

    pub fn set_http11_required(&self, server: &SchemeHostPort, key: &NetworkAnonymizationKey) {
        self.set_http11_required_internal(normalize_scheme_host_port(server), key);
    }

    pub fn maybe_force_http11(
        &self,
        server: &SchemeHostPort,
        key: &NetworkAnonymizationKey,
        alpn_protos: &mut Vec<String>,
    ) {
        if self.requires_http11(server, key) {
            *alpn_protos = vec!["http/1.1".to_string()];
        }
    }

    pub fn mark_alternative_service_recently_broken(
        &self,
        service: &HostPortPair,
        key: &NetworkAnonymizationKey,
    ) {
        self.broken_alternative_services
            .borrow_mut()
            .mark_recently_broken(BrokenAlternativeService {
                alternative_service: service.clone(),
                network_anonymization_key: key.clone(),
            });
    }

    pub fn was_alternative_service_recently_broken(
        &self,
        service: &HostPortPair,
        key: &NetworkAnonymizationKey,
    ) -> bool {
        self.broken_alternative_services
            .borrow_mut()
            .was_recently_broken(&BrokenAlternativeService {
                alternative_service: service.clone(),
                network_anonymization_key: key.clone(),
            })
    }

    pub fn confirm_alternative_service(
        &self,
        service: &HostPortPair,
        key: &NetworkAnonymizationKey,
    ) {
        self.broken_alternative_services
            .borrow_mut()
            .confirm(&BrokenAlternativeService {
                alternative_service: service.clone(),
                network_anonymization_key: key.clone(),
            });
    }

    pub fn set_server_network_stats(
        &self,
        server: &SchemeHostPort,
        key: &NetworkAnonymizationKey,
        stats: ServerNetworkStats,
    ) {
        self.set_server_network_stats_internal(normalize_scheme_host_port(server), key, stats);
    }

    pub fn clear_server_network_stats(
        &self,
        server: &SchemeHostPort,
        key: &NetworkAnonymizationKey,
    ) {
        self.clear_server_network_stats_internal(normalize_scheme_host_port(server), key);
    }

    /// Returns a snapshot, as another caller can replace the entry.
    pub fn get_server_network_stats(
        &self,
        server: &SchemeHostPort,
        key: &NetworkAnonymizationKey,
    ) -> Option<ServerNetworkStats> {
        self.get_server_network_stats_internal(normalize_scheme_host_port(server), key)
    }

    fn requires_http11_internal(
        &self,
        server: SchemeHostPort,
        key: &NetworkAnonymizationKey,
    ) -> bool {
        if server.host.is_empty() {
            return false;
        }
        self.servers_requiring_http11
            .borrow_mut()
            .get(&self.create_server_info_key(server, key))
            .is_some()
    }

    fn set_http11_required_internal(&self, server: SchemeHostPort, key: &NetworkAnonymizationKey) {
        if server.host.is_empty() {
            return;
        }
        self.servers_requiring_http11
            .borrow_mut()
            .put(self.create_server_info_key(server, key), ());
    }

    fn set_server_network_stats_internal(
        &self,
        server: SchemeHostPort,
        key: &NetworkAnonymizationKey,
        stats: ServerNetworkStats,
    ) {
        let mut server_info_map = self.server_info_map.borrow_mut();
        let Some(it) = server_info_map.get_or_put(self.create_server_info_key(server, key)) else {
            return;
        };
        let info = server_info_map.value_mut(it);
        let changed = match &info.server_network_stats {
            None => true,
            Some(old) => *old != stats,
        };
        if changed {
            info.server_network_stats = Some(stats);
        }
    }

    fn clear_server_network_stats_internal(
        &self,
        server: SchemeHostPort,
        key: &NetworkAnonymizationKey,
    ) {
        let mut server_info_map = self.server_info_map.borrow_mut();
        let Some(it) = server_info_map.peek(&self.create_server_info_key(server, key)) else {
            return;
        };
        let info = server_info_map.value_mut(it);
        if info.server_network_stats.is_none() {
            return;
        }
        info.server_network_stats = None;
        if info.empty() {
            server_info_map.erase_if_empty(it);
        }
    }

    fn get_server_network_stats_internal(
        &self,
        server: SchemeHostPort,
        key: &NetworkAnonymizationKey,
    ) -> Option<ServerNetworkStats> {
        let mut server_info_map = self.server_info_map.borrow_mut();
        let it = server_info_map.get(&self.create_server_info_key(server, key))?;
        server_info_map.value(it).server_network_stats
    }

    fn create_server_info_key(
        &self,
        server: SchemeHostPort,
        key: &NetworkAnonymizationKey,
    ) -> ServerInfoMapKey {
        // Naive enables PartitionConnectionsByNetworkIsolationKey at startup.
        ServerInfoMapKey {
            server,
            network_anonymization_key: key.clone(),
        }
    }
}
