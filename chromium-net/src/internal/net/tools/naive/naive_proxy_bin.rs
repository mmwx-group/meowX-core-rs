// Copyright 2023 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/naive_proxy_bin.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::TimeDelta;
use crate::internal::net::base;
use crate::internal::net::http;
use crate::internal::net::socket;
use crate::internal::net::ssl;

const DEFAULT_MAX_SOCKETS_PER_POOL: i64 = 256;
const DEFAULT_MAX_SOCKETS_PER_GROUP: i64 = 255;
const EXPECTED_MAX_USERS: i64 = 8;
const MAX_SOCKETS_PER_GROUP: i64 = DEFAULT_MAX_SOCKETS_PER_GROUP * EXPECTED_MAX_USERS;
const MAX_SOCKETS_PER_PROXY: i64 = DEFAULT_MAX_SOCKETS_PER_POOL * EXPECTED_MAX_USERS;

/// The standalone client sets these before building its request context.
pub(super) fn normal_socket_pool_limits() -> socket::PoolLimits {
    socket::PoolLimits {
        socket_soft_cap_per_pool: DEFAULT_MAX_SOCKETS_PER_POOL * EXPECTED_MAX_USERS,
        max_sockets_per_proxy_chain: MAX_SOCKETS_PER_PROXY,
        max_sockets_per_group: MAX_SOCKETS_PER_GROUP,
        used_idle_socket_timeout: TimeDelta::from_seconds(60),
    }
}

/// Each proxy has one URLRequestContext. The delegate, HTTP auth cache
/// and socket pool survive rotation of transient network keys.
#[derive(Clone)]
pub(super) struct UrlRequestContext {
    pub(super) delegate: Rc<NaiveProxyDelegate>,
    pub(super) session: Rc<http::NetworkSession>,
}

pub(super) fn build_url_request_context(
    config: &Config,
    limits: socket::PoolLimits,
    mut context: http::NetworkSessionContext,
) -> UrlRequestContext {
    let mut chain = config.proxy_chain.clone();
    if !chain.is_valid() {
        chain = base::direct_proxy_chain();
    }
    let delegate = NaiveProxyDelegate::new(&config.extra_headers, &[PaddingType::Variant1, PaddingType::None]);
    context.chain = chain;
    context.proxy_delegate = Some(delegate.clone());
    context.origins_to_force_quic_on = config.proxy_config.origins_to_force_quic_on.clone();
    if context.ssl_config_service.is_none() {
        context.ssl_config_service = Some(ssl::new_naive_config_service());
    }
    let session = http::NetworkSession::new(limits, context);

    for (k, v) in &config.proxy_config.auth_store {
        session.http_auth_cache.add(
            k,
            http::AuthTarget::AuthProxy,
            "",
            http::AuthScheme::AuthSchemeBasic,
            &base::NetworkAnonymizationKey::default(),
            b"Basic",
            v,
            "/",
        );
    }
    UrlRequestContext { delegate, session }
}

/// Builds the request context and network session for a single client. Go
/// starts the task executor here. The Rust caller owns the network thread and
/// runs the executor that `session_context.runner` belongs to.
pub fn new_proxy(config: &Config, session_context: http::NetworkSessionContext) -> Rc<Proxy> {
    let context = build_url_request_context(config, normal_socket_pool_limits(), session_context);
    Proxy::new(config, context)
}
