// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{time_now, HostTask, LRUCache, SingleThreadTaskRunner, TimeTicks};
use crate::internal::net::base::{
    host_port_pair_from_url, net_error_to_io_error, CompletionOnceCallback, NetError, NetworkAnonymizationKey,
    ProxyChain, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_IO_PENDING, ERR_QUIC_PROTOCOL_ERROR, ERR_UNEXPECTED, OK,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::quic::{SessionAliasKey, SessionKey};
use crate::internal::net::{socket, ssl};
use crate::internal::quiche::quic::core::{self as quic_core, HostDatagramConn};
use crate::internal::url::{SchemeHostPort, GURL};

pub(super) fn hosts_from_scheme_host_ports(scheme_host_ports: &[SchemeHostPort]) -> HashSet<String> {
    scheme_host_ports.iter().map(|scheme_host_port| scheme_host_port.host.clone()).collect()
}

/// A request owns a session handle from SetSession until ReleaseSessionHandle.
/// Dropping it cancels the request.
pub struct SessionRequest {
    weak_self: Weak<SessionRequest>,
    pub(super) pool: RefCell<Option<Rc<SessionPool>>>,
    pub(super) session_key: RefCell<Option<SessionKey>>,
    pub(super) callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) session: RefCell<Option<Rc<SessionHandle>>>,
    pub(super) was_added_to_job: Cell<bool>,
    pub(super) was_removed_from_job: Cell<bool>,
    /// Go returns this inside the error.
    pub(super) failure: RefCell<Option<socket::ConnectFailure>>,
}

impl SessionRequest {
    /// Why the request failed, if the connection attempt knows.
    pub fn connect_failure(&self) -> Option<socket::ConnectFailure> {
        self.failure.borrow().clone()
    }

    pub fn new(pool: &Rc<SessionPool>) -> Rc<SessionRequest> {
        Rc::new_cyclic(|weak_self| SessionRequest {
            weak_self: weak_self.clone(),
            pool: RefCell::new(Some(pool.clone())),
            session_key: RefCell::default(),
            callback: RefCell::default(),
            session: RefCell::default(),
            was_added_to_job: Cell::default(),
            was_removed_from_job: Cell::default(),
            failure: RefCell::default(),
        })
    }

    pub(super) fn added_to_job(&self) {
        if self.was_added_to_job.replace(true) {
            panic!("QUIC request already added to a job");
        }
    }

    pub(super) fn removed_from_job(&self) {
        if !self.was_added_to_job.get() {
            panic!("QUIC request was never added to a job");
        }
        if self.was_removed_from_job.replace(true) {
            panic!("QUIC request was already removed from a job");
        }
    }

    /// QuicSessionRequest::~QuicSessionRequest.
    pub(super) fn reset(&self) {
        let pool = self.pool.take();
        let callback = self.callback.take();
        if let (Some(pool), Some(_)) = (&pool, &callback) {
            pool.detach_request(self);
        }
        let session = self.session.take();
        drop((session, callback, pool));
    }

    pub fn request(
        &self,
        destination: SchemeHostPort,
        proxy_chain: ProxyChain,
        key: NetworkAnonymizationKey,
        request_url: &GURL,
        callback: CompletionOnceCallback,
    ) -> i32 {
        let session_key = SessionKey::new(&host_port_pair_from_url(request_url), proxy_chain, key);
        self.session_key.replace(Some(session_key.clone()));
        let pool = self.pool.borrow().clone().expect("QUIC session request without a pool");
        let request = self.weak_self.upgrade().expect("QUIC session request used after it was dropped");
        let rv = pool.request_session(session_key, destination, &request);
        if rv == ERR_IO_PENDING {
            self.callback.replace(Some(callback));
        } else {
            self.pool.take();
        }
        rv
    }

    fn on_request_complete(&self, rv: i32) {
        self.pool.take();
        let callback = self.callback.take();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    pub fn release_session_handle(&self) -> Option<Rc<SessionHandle>> {
        if !self.session.borrow().as_ref().is_some_and(|session| session.is_connected()) {
            return None;
        }
        self.session.take()
    }

    pub(super) fn set_session(&self, session: Rc<SessionHandle>) {
        let previous = self.session.replace(Some(session));
        drop(previous);
    }
}

impl Drop for SessionRequest {
    fn drop(&mut self) {
        self.reset();
    }
}

/// SessionPool owns every connection from CreateSessionHelper until the
/// session reports OnSessionClosed. Only activated sessions have an alias.
///
/// Close it before dropping it: an open session refers to itself.
pub struct SessionPool {
    pub(super) weak_self: Weak<SessionPool>,
    pub(super) quic_session_pool: Rc<quic_core::QuicSessionPool>,
    pub(super) runner: Rc<SingleThreadTaskRunner>,
    pub(super) network: Network,
    pub(super) ssl_client_context: Rc<ssl::NativeClientContext>,
    pub(super) origins_to_force_quic_on: Vec<SchemeHostPort>,

    pub(super) closed: Cell<bool>,
    pub(super) all_sessions: RefCell<Vec<Rc<Session>>>,
    pub(super) active_sessions: RefCell<HashMap<SessionKey, Rc<Session>>>,
    pub(super) active_crypto_config_map: RefCell<HashMap<QuicCryptoClientConfigKey, Rc<QuicCryptoClientConfigOwner>>>,
    pub(super) recent_crypto_config_map: RefCell<LRUCache<QuicCryptoClientConfigKey, Rc<QuicCryptoClientConfigOwner>>>,
    pub(super) active_jobs: RefCell<HashMap<SessionKey, Rc<DirectJob>>>,
    pub(super) clock_skew_detector: QuicClockSkewDetector,
}

impl Deref for SessionPool {
    type Target = quic_core::QuicSessionPool;
    fn deref(&self) -> &quic_core::QuicSessionPool {
        &self.quic_session_pool
    }
}

pub(super) type CreateSessionCallback = Box<dyn FnOnce(Result<Rc<Session>, i32>)>;

impl SessionPool {
    pub fn new(
        runner: &Rc<SingleThreadTaskRunner>,
        network: Network,
        client: &Rc<ssl::NativeClientContext>,
        properties: &Rc<ServerProperties>,
        origins_to_force_quic_on: &HashSet<SchemeHostPort>,
    ) -> Rc<SessionPool> {
        let quic_session_pool = quic_core::QuicSessionPool::new(properties.clone());
        quic_session_pool.runner.replace(Some(runner.clone()));
        // QuicSessionPool copies QuicParams before creating any crypto configs.
        let mut origins: Vec<_> = origins_to_force_quic_on.iter().cloned().collect();
        origins.sort();
        Rc::new_cyclic(|weak_self| SessionPool {
            weak_self: weak_self.clone(),
            quic_session_pool,
            runner: runner.clone(),
            network,
            ssl_client_context: client.clone(),
            origins_to_force_quic_on: origins,
            closed: Cell::default(),
            all_sessions: RefCell::default(),
            active_sessions: RefCell::default(),
            active_crypto_config_map: RefCell::default(),
            recent_crypto_config_map: RefCell::new(LRUCache::new(MAX_RECENT_CRYPTO_CONFIGS)),
            active_jobs: RefCell::default(),
            clock_skew_detector: QuicClockSkewDetector::new(TimeTicks::now(), time_now()),
        })
    }

    /// Each session has one alias. The outbound never pools by IP or DNS name.
    pub(super) fn find_existing_session(&self, key: &SessionKey) -> Option<Rc<Session>> {
        self.active_sessions.borrow().get(key).cloned()
    }

    pub(super) fn has_active_session(&self, key: &SessionKey) -> bool {
        self.active_sessions.borrow().contains_key(key)
    }

    pub(super) fn request_session(
        &self,
        session_key: SessionKey,
        destination: SchemeHostPort,
        request: &Rc<SessionRequest>,
    ) -> i32 {
        if self.closed.get() {
            return ERR_ABORTED;
        }
        if self.clock_skew_detector.clock_skew_detected(TimeTicks::now(), time_now()) {
            self.mark_all_active_sessions_going_away();
        }
        if let Some(existing_session) = self.find_existing_session(&session_key) {
            let handle = existing_session.create_handle();
            if handle.is_connected() {
                request.set_session(handle);
                return OK;
            }
            // The transport may be going away before OnSessionClosed runs.
            self.on_session_going_away(&existing_session);
        }
        let active_job = self.active_jobs.borrow().get(&session_key).cloned();
        if let Some(active_job) = active_job {
            active_job.add_request(request);
            return ERR_IO_PENDING;
        }

        if !session_key.proxy_chain.is_direct() {
            return ERR_UNEXPECTED;
        }
        let handle = self.create_crypto_config_handle(QuicCryptoClientConfigKey::new(&session_key));
        let key = SessionAliasKey { destination, session_key: session_key.clone() };
        let job = DirectJob::new(self.weak_self.clone(), key, handle);
        let rv = job.run(Box::new(|pool, job, rv| pool.on_job_complete(job, rv)));
        if rv == ERR_IO_PENDING {
            job.add_request(request);
            self.active_jobs.borrow_mut().insert(session_key, job);
            return rv;
        }
        if rv == OK {
            match self.find_existing_session(&session_key) {
                Some(session) => request.set_session(session.create_handle()),
                None => return ERR_QUIC_PROTOCOL_ERROR,
            }
        } else {
            request.failure.replace(job.failure());
        }
        rv
    }

    /// Removing the sole alias does not invalidate existing stream handles.
    pub(super) fn on_session_going_away(&self, session: &Session) {
        let key = &session.session_alias_key.session_key;
        if self.find_existing_session(key).is_some_and(|active| std::ptr::eq(&*active, session)) {
            let removed = self.active_sessions.borrow_mut().remove(key);
            session.conn.on_session_going_away();
            drop(removed);
        }
    }

    pub(super) fn on_session_closed(&self, session: &Session) {
        self.on_session_going_away(session);
        let position = self.all_sessions.borrow().iter().position(|s| std::ptr::eq(&**s, session));
        let position = position.expect("unknown QUIC session");
        let handle = session.crypto_config_handle.take();
        drop(handle);
        let removed = self.all_sessions.borrow_mut().swap_remove(position);
        drop(removed);
    }

    /// CancelRequest in Chromium. Removing the last request does not cancel
    /// the shared handshake.
    fn detach_request(&self, request: &SessionRequest) {
        let job = request.session_key.borrow().as_ref().and_then(|key| self.active_jobs.borrow().get(key).cloned());
        if let Some(job) = job {
            // A completion callback may already have started a new job for this key.
            if job.has_request(request) {
                job.remove_request(request);
            }
        }
    }

    /// shut_down starts closing the pool: it refuses new requests, fails the
    /// outstanding ones and closes every session. The sequence completes it.
    pub fn shut_down(&self) {
        self.cancel_jobs();
        self.close_all_sessions(ERR_ABORTED, quic_core::QUIC_CONNECTION_CANCELLED);
    }

    /// Close mirrors ~QuicSessionPool. Stop attempts before releasing sessions
    /// they may still be initializing. Only pool destruction clears cached configs.
    pub async fn close(&self) {
        for job in self.cancel_jobs() {
            job.done.wait().await;
        }
        let sessions = self.close_all_sessions(ERR_ABORTED, quic_core::QUIC_CONNECTION_CANCELLED);
        for session in sessions {
            session.done.wait().await;
            session.conn.done().await;
        }
        self.recent_crypto_config_map.borrow_mut().clear();
    }

    /// Initiate every close before waiting for a host socket. Sessions can
    /// synchronously remove their own aliases from CloseSessionOnError.
    pub(super) fn close_all_sessions(&self, net_error: NetError, quic_error: u32) -> Vec<Rc<Session>> {
        let mut current: Vec<_> = self.active_sessions.borrow().values().cloned().collect();
        for session in &*self.all_sessions.borrow() {
            if !current.iter().any(|active| Rc::ptr_eq(active, session)) {
                current.push(session.clone());
            }
        }
        for session in &current {
            session.close_session_on_error(net_error, quic_error);
        }
        current
    }

    pub(super) fn on_job_complete(&self, job: &Rc<DirectJob>, mut rv: i32) {
        let key = &job.key.session_key;
        let active_job = self.active_jobs.borrow_mut().remove(key);
        if !active_job.is_some_and(|active_job| Rc::ptr_eq(&active_job, job)) {
            panic!("unknown QUIC session job");
        }
        let session = self.find_existing_session(key);
        // GOAWAY or transport shutdown can arrive between DoConfirmConnection
        // and the completion callback on the owning network sequence.
        if self.closed.get() {
            rv = ERR_ABORTED;
        } else if rv == OK && session.is_none() {
            rv = ERR_CONNECTION_CLOSED;
        }
        let requests: Vec<_> = job.requests.borrow().iter().filter_map(Weak::upgrade).collect();
        if let (OK, Some(session)) = (rv, &session) {
            self.set_has_quic_ever_worked_on_current_network(true);
            // Set every handle before a callback can start a new request.
            for request in &requests {
                request.set_session(session.create_handle());
            }
        } else {
            for request in &requests {
                request.failure.replace(job.failure());
            }
        }
        // Callbacks may request another session or cancel a sibling inline.
        // All handles are visible and the completed job is no longer reusable.
        let handle = job.crypto_config_handle.take();
        drop(handle);
        for request in requests {
            request.on_request_complete(rv);
        }
    }

    /// The host connects and configures the UDP socket. The caller owns the
    /// returned task until FinishCreateSession runs on this sequence.
    pub(super) fn create_session_async(
        &self,
        key: SessionAliasKey,
        require_confirmation: bool,
        endpoint: socket::ServiceEndpoint,
        callback: CreateSessionCallback,
    ) -> HostTask {
        let (s, network) = (self.weak_self.clone(), self.network.clone());
        self.runner.spawn_host(async move {
            let addr = endpoint.addr.expect("QUIC session without an address");
            let udp = network.configure_socket(addr).await;
            if let Some(s) = s.upgrade() {
                s.finish_create_session(&key, require_confirmation, &endpoint, udp, callback);
            }
        })
    }

    fn finish_create_session(
        &self,
        key: &SessionAliasKey,
        require_confirmation: bool,
        endpoint: &socket::ServiceEndpoint,
        udp: Result<HostDatagramConn, i32>,
        callback: CreateSessionCallback,
    ) {
        let session = udp
            .and_then(|udp| self.create_session_helper(key, require_confirmation, udp, &endpoint.ech_config_list));
        if let (Ok(session), Some(addr)) = (&session, endpoint.addr) {
            // A port probe may change the local port, never the resolved peer.
            let network = self.network.clone();
            session.conn.set_port_migration_dialer(
                addr,
                Rc::new(move || {
                    let network = network.clone();
                    Box::pin(async move { network.configure_socket(addr).await.map_err(net_error_to_io_error) })
                }),
            );
        }
        callback(session);
    }

    /// CreateSessionHelper takes ownership of a connected datagram socket.
    /// The direct job and the connection each own a crypto configuration handle.
    pub(super) fn create_session_helper(
        &self,
        key: &SessionAliasKey,
        require_confirmation: bool,
        udp: HostDatagramConn,
        ech_config_list: &[u8],
    ) -> Result<Rc<Session>, i32> {
        if self.closed.get() {
            return Err(ERR_ABORTED);
        }
        let handle = self.create_crypto_config_handle(QuicCryptoClientConfigKey::new(&key.session_key));
        let server_id = &key.session_key.server_id;
        let crypto_config = handle.get_config().for_endpoint(&server_id.host, server_id.port, ech_config_list);
        let conn = quic_core::QuicSessionPool::new_client_session(
            Some(&self.quic_session_pool),
            udp,
            key.session_key.clone(),
            require_confirmation,
            crypto_config.as_ref(),
        )
        .map_err(|err| net_error(&err))?;
        let session = Session::new(conn, self.weak_self.clone(), key.clone(), Some(handle), self.runner.clone());
        self.all_sessions.borrow_mut().push(session.clone());
        if session.initialize().is_err() || session.conn.error().is_some() {
            session.conn.request_close(quic_core::QUIC_CONNECTION_CANCELLED, "initialization failed");
            session.h3.close();
            self.on_session_closed(&session);
            return Err(ERR_CONNECTION_CLOSED);
        }
        let s = Rc::downgrade(&session);
        session.conn.set_on_closed(Rc::new(move || {
            if let Some(s) = s.upgrade() {
                s.on_connection_closed();
            }
        }));
        Ok(session)
    }

    pub(super) fn activate_session(&self, key: &SessionAliasKey, session: &Rc<Session>) -> Result<(), i32> {
        if self.closed.get() {
            return Err(ERR_ABORTED);
        }
        if session.err.get() != OK || session.h3.go_away_received.get() {
            return Err(ERR_CONNECTION_CLOSED);
        }
        if self.has_active_session(&key.session_key) {
            panic!("duplicate QUIC session");
        }
        session.conn.activate().map_err(|err| net_error(&err))?;
        self.activate_and_map_session_to_alias_key(session, key);
        Ok(())
    }

    /// A clock change affects every key in this pool.
    pub(super) fn mark_all_active_sessions_going_away(&self) {
        let sessions: Vec<_> = self.active_sessions.borrow().values().cloned().collect();
        for session in sessions {
            self.on_session_going_away(&session);
        }
    }

    pub(super) fn activate_and_map_session_to_alias_key(&self, session: &Rc<Session>, key: &SessionAliasKey) {
        self.active_sessions.borrow_mut().insert(key.session_key.clone(), session.clone());
    }
}
