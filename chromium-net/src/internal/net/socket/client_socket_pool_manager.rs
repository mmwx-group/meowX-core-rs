// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/client_socket_pool_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::base::TimeDelta;

// Default limits for HttpNetworkSession::SocketPoolType::kNormal.
// Naive overrides all four before any requests are made. Keep the
// overrides local to this client instead of changing process globals.
pub(super) const SOCKET_SOFT_CAP_PER_POOL: i64 = 256;
pub(super) const MAX_SOCKETS_PER_GROUP: i64 = 6;
pub(super) const MAX_SOCKETS_PER_PROXY_CHAIN: i64 = 128;

/// PoolLimits keeps the normal pool's process-wide settings local to a client.
/// The default value, all zero, selects the default limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolLimits {
    pub socket_soft_cap_per_pool: i64,
    pub max_sockets_per_proxy_chain: i64,
    pub max_sockets_per_group: i64,
    pub used_idle_socket_timeout: TimeDelta,
}
