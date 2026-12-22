// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/client_socket_pool_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::net::base::{self, CompletionOnceCallback};
use crate::internal::net::{socket, spdy};
use crate::internal::url;

impl NetworkSession {
    /// The proxy chain and its single pool are fixed by the URLRequestContext.
    /// Both NaiveConnection and PreambleGetter enter through this path.
    pub fn init_socket_handle_for_http_request(
        self: &Rc<Self>,
        endpoint: &url::SchemeHostPort,
        request_load_flags: socket::LoadFlags,
        priority: spdy::Priority,
        key: &base::NetworkAnonymizationKey,
        handle: &ClientSocketHandle,
        callback: CompletionOnceCallback,
    ) -> i32 {
        let connection_group = match socket::GroupID::new(endpoint.clone(), key) {
            Ok(group) => group,
            Err(err) => return err,
        };
        let Some(pool) = self.get_socket_pool() else {
            return base::ERR_ABORTED;
        };
        let respect_limits = request_load_flags.0 & socket::LoadFlags::LOAD_IGNORE_LIMITS.0 == 0;
        // A pool job outlives neither the pool nor the session.
        let session = Rc::downgrade(self);
        let (endpoint, key) = (endpoint.clone(), key.clone());
        let connect: socket::ConnectFunc = Rc::new(move |state, done| match session.upgrade() {
            Some(session) => session.start_connect(&endpoint, &key, state, done),
            None => {
                done(None, base::ERR_ABORTED);
                None
            }
        });
        handle
            .handle
            .init(&pool, connection_group, priority, respect_limits, connect, callback)
    }
}
