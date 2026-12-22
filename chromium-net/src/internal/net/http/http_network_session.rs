// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_network_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;

use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::{base, cert, http2, http3, socket, spdy, ssl};
use crate::internal::url;

/// NetworkSessionContext holds the services of one client. Its single
/// configured chain replaces the browser proxy resolution service.
#[derive(Clone)]
pub struct NetworkSessionContext {
    pub runner: Rc<SingleThreadTaskRunner>,
    pub client_socket_factory: Rc<dyn ClientSocketFactory>,
    pub proxy_delegate: Option<Rc<dyn ProxyDelegate>>,
    pub chain: base::ProxyChain,
    pub cert_verifier: Option<Rc<cert::Verifier>>,
    pub ssl_config_service: Option<Rc<dyn ssl::ConfigService>>,
    pub origins_to_force_quic_on: HashSet<url::SchemeHostPort>,
}

/// SpdySessionPool is the part of net::SpdySessionPool used by proxy jobs.
pub trait SpdySessionPool {
    fn find_available_session(&self, key: &http2::SessionKey) -> Option<Rc<dyn spdy::Session>>;
    fn create_available_session_from_socket(
        &self,
        key: &http2::SessionKey,
        conn: Rc<dyn ssl::ClientSocket>,
    ) -> Result<Rc<dyn spdy::Session>, i32>;
    fn close_current_idle_sessions(&self);
    fn close_all_sessions(&self);
}

/// NetworkSession owns one proxy's connection pools and the QUIC network
/// state. Only the transient NetworkAnonymizationKey varies in the session
/// keys for this single-hop client.
pub struct NetworkSession {
    pub(super) http_server_properties: Rc<serverproperties::ServerProperties>,
    pub(super) http_auth_handler_factory: Rc<dyn AuthHandlerFactory>,
    pub(super) next_protos: Vec<String>,
    pub(super) application_settings: BTreeMap<String, Vec<u8>>,
    pub http_auth_cache: Rc<AuthCache>,
    pub(super) ssl_client_context: Option<Rc<dyn ssl::ConnectContext>>,
    /// Set for a QUIC proxy whose host supplies a datagram network.
    pub(super) quic_session_pool: Option<Rc<http3::SessionPool>>,
    pub spdy_session_pool: Rc<dyn SpdySessionPool>,
    pub normal_socket_pool_manager: Rc<socket::PoolManager>,
    pub context: NetworkSessionContext,

    pub(super) closed: Cell<bool>,
}

impl NetworkSession {
    pub fn new(limits: socket::PoolLimits, context: NetworkSessionContext) -> Rc<NetworkSession> {
        let http_server_properties = serverproperties::ServerProperties::new();
        let spdy_session_pool = http2::SessionPool::new(&context.runner, &http_server_properties);
        NetworkSession::with_session_pool(limits, context, http_server_properties, spdy_session_pool)
    }

    /// Lets tests replace the HTTP/2 session pool.
    pub(super) fn with_session_pool(
        limits: socket::PoolLimits,
        context: NetworkSessionContext,
        http_server_properties: Rc<serverproperties::ServerProperties>,
        spdy_session_pool: Rc<dyn SpdySessionPool>,
    ) -> Rc<NetworkSession> {
        let mut ssl_client_context: Option<Rc<dyn ssl::ConnectContext>> = None;
        let mut quic_session_pool = None;
        if context.chain.length() > 0 && context.chain.last().is_secure_http_like() {
            let client = ssl::NativeClientContext::new(
                &context.runner,
                context.ssl_config_service.clone(),
                context.cert_verifier.clone(),
            );
            if context.chain.last().is_quic() {
                quic_session_pool = context.client_socket_factory.datagram_network().map(|network| {
                    http3::SessionPool::new(
                        &context.runner,
                        network,
                        &client,
                        &http_server_properties,
                        &context.origins_to_force_quic_on,
                    )
                });
            }
            ssl_client_context = Some(client);
        }
        Rc::new(NetworkSession {
            http_server_properties,
            http_auth_handler_factory: Rc::new(create_default_auth_handler_factory()),
            // Both HTTP/2 and kAlpsForHttp2 are enabled in the pinned build.
            next_protos: vec!["h2".to_string(), "http/1.1".to_string()],
            application_settings: BTreeMap::from([("h2".to_string(), Vec::new())]),
            http_auth_cache: Rc::new(AuthCache::new(false)),
            ssl_client_context,
            quic_session_pool,
            spdy_session_pool,
            normal_socket_pool_manager: Rc::new(socket::PoolManager::new(&context.runner, limits)),
            context,
            closed: Cell::new(false),
        })
    }

    pub fn close(&self) {
        self.closed.set(true);
        self.spdy_session_pool.close_all_sessions();
        if let Some(pool) = &self.quic_session_pool {
            pool.shut_down();
        }
        self.normal_socket_pool_manager.close();
        self.context.runner.stop();
    }

    pub fn get_socket_pool(&self) -> Option<Rc<socket::Pool>> {
        self.normal_socket_pool_manager.get_socket_pool(&self.context.chain)
    }

    pub fn close_idle_connections(&self) {
        self.normal_socket_pool_manager.close_idle_sockets();
        self.spdy_session_pool.close_current_idle_sessions();
    }
}

impl SpdySessionPool for http2::SessionPool {
    fn find_available_session(&self, key: &http2::SessionKey) -> Option<Rc<dyn spdy::Session>> {
        http2::SessionPool::find_available_session(self, key)
    }

    fn create_available_session_from_socket(
        &self,
        key: &http2::SessionKey,
        conn: Rc<dyn ssl::ClientSocket>,
    ) -> Result<Rc<dyn spdy::Session>, i32> {
        http2::SessionPool::create_available_session_from_socket(self, key, conn)
    }

    fn close_current_idle_sessions(&self) {
        http2::SessionPool::close_current_idle_sessions(self)
    }

    fn close_all_sessions(&self) {
        http2::SessionPool::close_all_sessions(self)
    }
}
