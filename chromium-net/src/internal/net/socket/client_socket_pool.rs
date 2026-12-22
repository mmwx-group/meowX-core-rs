// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/client_socket_pool.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::{TimeDelta, Token};
use crate::internal::net::base::{map_system_error, NetError, NetworkAnonymizationKey};
use crate::internal::url::SchemeHostPort;

pub(super) const USED_IDLE_SOCKET_TIMEOUT: TimeDelta = TimeDelta::from_seconds(300);
pub(super) const MAX_CONNECT_RETRY_INTERVAL: TimeDelta = TimeDelta::from_milliseconds(250);

/// These are the only LoadFlags passed to InitSocketHandleForHttpRequest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadFlags(pub i32);

impl LoadFlags {
    pub const LOAD_NORMAL: LoadFlags = LoadFlags(0);
    pub const LOAD_IGNORE_LIMITS: LoadFlags = LoadFlags(1 << 10);
}

/// All destinations have scheme http. Privacy mode, secure DNS policy and
/// network handle are fixed for every request through a single proxy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupID {
    pub(super) destination: SchemeHostPort,
    pub(super) network_anonymization_key: Token,
}

impl GroupID {
    /// NewGroupID captures the destination and transient partition before the
    /// pool is selected. Naive enables partitioning for every connection.
    pub fn new(
        destination: SchemeHostPort,
        key: &NetworkAnonymizationKey,
    ) -> Result<GroupID, NetError> {
        let token = key.token().map_err(map_system_error)?;
        Ok(GroupID {
            destination,
            network_anonymization_key: token,
        })
    }

    /// GroupId uses the field order in net/socket/client_socket_pool.h.
    /// For transient sites only the opaque origin's nonce varies in the key.
    pub(super) fn less(&self, other: &GroupID) -> bool {
        if self.destination != other.destination {
            return self.destination.less(&other.destination);
        }
        self.network_anonymization_key
            .less(other.network_anonymization_key)
    }
}

impl Pool {
    /// Naive requests a tunnel through one fixed proxy. The ConnectFunc binds
    /// its endpoint, network anonymization key, proxy parameters and delegate.
    pub(super) fn create_connect_job(
        &self,
        request: &Request,
        delegate: &Rc<Group>,
    ) -> Rc<PoolConnectJob> {
        PoolConnectJob::new(
            &self.runner,
            self.weak_self.clone(),
            request.priority,
            request.connect.clone(),
            Rc::downgrade(delegate),
        )
    }

    pub(super) fn expandability(&self) -> SocketPoolExpandability {
        self.pool_expandability.get()
    }

    // The fixed proxy cap has zero additional capacity. Both transitions
    // resolve in NextExpandabilityCommonImpl, but only at the corresponding
    // allocation and release sites. A slot in use does not change the stored
    // state until the next transition.
    pub(super) fn update_expandability_before_allocation(&self) {
        self.pool_expandability.set(next_expandability_common_impl(
            self.sockets_in_use(),
            self.socket_soft_cap.get(),
        ));
    }

    pub(super) fn update_expandability_after_release(&self) {
        self.pool_expandability.set(next_expandability_common_impl(
            self.sockets_in_use(),
            self.socket_soft_cap.get(),
        ));
    }

    pub(super) fn reset_expandability(&self) {
        self.pool_expandability
            .set(SocketPoolExpandability::Uncapped);
    }
}
