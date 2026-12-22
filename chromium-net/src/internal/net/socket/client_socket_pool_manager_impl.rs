// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/client_socket_pool_manager_impl.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::base::ProxyChain;

/// PoolManager serves the normal socket pool of one immutable proxy chain.
/// NetworkAnonymizationKey is part of a socket group, not a separate pool.
pub struct PoolManager {
    pub limits: PoolLimits,
    runner: Rc<SingleThreadTaskRunner>,

    pub(super) pool: RefCell<Option<Rc<Pool>>>,
    closed: Cell<bool>,
}

impl PoolManager {
    pub fn new(runner: &Rc<SingleThreadTaskRunner>, mut limits: PoolLimits) -> PoolManager {
        if limits == PoolLimits::default() {
            limits = PoolLimits {
                socket_soft_cap_per_pool: SOCKET_SOFT_CAP_PER_POOL,
                max_sockets_per_proxy_chain: MAX_SOCKETS_PER_PROXY_CHAIN,
                max_sockets_per_group: MAX_SOCKETS_PER_GROUP,
                used_idle_socket_timeout: USED_IDLE_SOCKET_TIMEOUT,
            };
        }
        PoolManager {
            limits,
            runner: runner.clone(),
            pool: RefCell::new(None),
            closed: Cell::new(false),
        }
    }

    /// Tear down the pool on its owning sequence. Go then waits for the
    /// workers of outstanding jobs; canceling a job here ends its host
    /// operation at once.
    pub fn close(&self) {
        self.closed.set(true);
        let pool = self.pool.borrow().clone();
        if let Some(pool) = pool {
            pool.shutdown();
        }
    }

    pub fn close_idle_sockets(&self) {
        let pool = self.pool.borrow().clone();
        if let Some(pool) = pool {
            pool.close_idle_sockets();
        }
    }

    pub fn get_socket_pool(&self, proxy_chain: &ProxyChain) -> Option<Rc<Pool>> {
        if self.closed.get() {
            return None;
        }
        if let Some(pool) = &*self.pool.borrow() {
            return Some(pool.clone());
        }

        let sockets_per_proxy_chain;
        let mut sockets_per_group;
        if proxy_chain.is_direct() {
            sockets_per_proxy_chain = self.limits.socket_soft_cap_per_pool;
            sockets_per_group = self.limits.max_sockets_per_group;
        } else {
            sockets_per_proxy_chain = self.limits.max_sockets_per_proxy_chain;
            sockets_per_group = self.limits.max_sockets_per_group;
            if sockets_per_proxy_chain < sockets_per_group {
                sockets_per_group = sockets_per_proxy_chain;
            }
        }
        let pool = Pool::new(
            &self.runner,
            sockets_per_proxy_chain,
            sockets_per_group,
            self.limits.used_idle_socket_timeout,
        );
        *self.pool.borrow_mut() = Some(pool.clone());
        Some(pool)
    }
}
