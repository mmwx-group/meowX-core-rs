// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/tcp_connect_job.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::Pin;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{SingleThreadTaskRunner, TimeDelta};
use crate::internal::net::base::{
    HostConn, LoadState, NetError, ERR_IO_PENDING, ERR_NAME_NOT_RESOLVED, ERR_NETWORK_IO_SUSPENDED,
    ERR_UNEXPECTED, OK,
};

/// ServiceEndpoint retains one address and the HTTPS record metadata used
/// by this client. They belong to a single resolution, including on ECH retry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceEndpoint {
    /// None is Go's zero netip.AddrPort.
    pub addr: Option<SocketAddr>,
    pub ech_config_list: Vec<u8>,
}

impl ServiceEndpoint {
    pub fn is_valid(&self) -> bool {
        self.addr.is_some()
    }
}

/// The error of either future is a negative NetError.
pub type ResolveFuture = Pin<Box<dyn Future<Output = Result<ServiceEndpoint, i32>>>>;
pub type DialFuture = Pin<Box<dyn Future<Output = Result<HostConn, i32>>>>;

/// Network binds the host resolver and socket factory to one configured proxy.
/// A future is dropped when its job is canceled or times out.
#[derive(Clone)]
pub struct Network {
    pub resolve: Rc<dyn Fn() -> ResolveFuture>,
    /// Go: DialEndpoint. The first argument is the network, always "tcp".
    pub dial: Rc<dyn Fn(&str, SocketAddr) -> DialFuture>,
}

/// TcpConnectJob::ConnectionTimeout includes both resolution and connect.
pub(super) const TCP_CONNECTION_TIMEOUT: TimeDelta = TimeDelta::from_minutes(4);

/// The state machine would take these values from the host for a pending
/// operation or a success.
pub(super) fn host_error(err: i32) -> NetError {
    if err >= 0 || err == ERR_IO_PENDING {
        return ERR_UNEXPECTED;
    }
    err
}

// The resolver supplies one final service endpoint with at most one IP.
// There is no stale result or second address family to race.
struct TcpConnectionState {
    primary_connector: RefCell<Option<Rc<TcpConnector>>>,
    current_endpoint_index: Cell<i32>,
}

impl TcpConnectionState {
    fn primary_connector(&self) -> Option<Rc<TcpConnector>> {
        self.primary_connector.borrow().clone()
    }
}

pub(super) struct TcpConnectJob {
    connect_job: Rc<ConnectJob<HostConn>>,
    weak_self: Weak<TcpConnectJob>,
    pub(super) network: Network,
    pub(super) endpoint: RefCell<ServiceEndpoint>,
    dns_request_complete: Cell<bool>,
    fresh_state: TcpConnectionState,
    attempted_address: Cell<Option<SocketAddr>>,
    /// OK while no attempt has failed.
    pub(super) last_attempt: Cell<i32>,
    pub(super) has_established_connection: Cell<bool>,

    pub(super) state: Rc<ConnectState>,
}

impl Deref for TcpConnectJob {
    type Target = ConnectJob<HostConn>;

    fn deref(&self) -> &ConnectJob<HostConn> {
        &self.connect_job
    }
}

impl TcpConnectJob {
    /// HappyEyeballsV2 uses the same TCP job for a plain proxy and for the
    /// nested transport of an SSLConnectJob. Only the fresh connector is needed.
    pub(super) fn new(
        runner: &Rc<SingleThreadTaskRunner>,
        network: Network,
        state: &Rc<ConnectState>,
    ) -> Rc<TcpConnectJob> {
        Rc::new_cyclic(|weak: &Weak<TcpConnectJob>| TcpConnectJob {
            connect_job: ConnectJob::new(runner, TCP_CONNECTION_TIMEOUT),
            weak_self: weak.clone(),
            network,
            endpoint: RefCell::new(ServiceEndpoint::default()),
            dns_request_complete: Cell::new(false),
            fresh_state: TcpConnectionState {
                primary_connector: RefCell::new(Some(TcpConnector::new(
                    weak.clone(),
                    ConnectorState::WaitForIPEndPoint,
                ))),
                current_endpoint_index: Cell::new(0),
            },
            attempted_address: Cell::new(None),
            last_attempt: Cell::new(OK),
            has_established_connection: Cell::new(false),
            state: state.clone(),
        })
    }

    fn deliver(&self, rv: i32, done: &Cell<Option<ConnectDone<HostConn>>>) {
        if let Some(done) = done.take() {
            done(self.pass_socket(), rv);
        }
    }

    pub(super) fn get_load_state(&self) -> LoadState {
        match self.fresh_state.primary_connector() {
            None => LoadState::LoadStateIdle,
            Some(connector) => connector.get_load_state(),
        }
    }

    pub(super) fn connect_internal(&self) -> i32 {
        self.state
            .set(self.get_load_state(), self.has_established_connection.get());
        if self.endpoint.borrow().is_valid() {
            return self.do_service_endpoints_updated(OK);
        }
        let resolve = self.network.resolve.clone();
        let job = self.weak_self.clone();
        // OnTimeout drops this future. Go lets the resolver finish and then
        // discards its result.
        self.spawn_host(async move {
            let result = resolve().await;
            let Some(j) = job.upgrade() else {
                return;
            };
            let rv = match result {
                Ok(endpoint) => {
                    *j.endpoint.borrow_mut() = endpoint;
                    OK
                }
                Err(err) => host_error(err),
            };
            j.on_service_endpoint_request_finished(rv);
        });
        ERR_IO_PENDING
    }

    fn do_service_endpoints_updated(&self, dns_request_final_result: i32) -> i32 {
        self.fresh_state.current_endpoint_index.set(0);
        self.dns_request_complete.set(true);
        if dns_request_final_result != OK {
            self.last_attempt.set(OK);
            return self.set_done(dns_request_final_result, None);
        }
        self.do_try_advance_waiting_connectors()
    }

    fn do_try_advance_waiting_connectors(&self) -> i32 {
        if !is_state_done(&self.fresh_state) {
            return self.advance_connection_state(&self.fresh_state);
        }
        ERR_IO_PENDING
    }

    fn do_connector_complete(&self, result: i32, connector: &TcpConnector) -> i32 {
        if result == OK || result == ERR_NETWORK_IO_SUSPENDED {
            return self.set_done(result, Some(connector));
        }
        let fresh_done = is_state_done(&self.fresh_state)
            && (self.fresh_state.primary_connector().is_some() || self.dns_request_complete.get());
        if fresh_done {
            return self.set_done(result, Some(connector));
        }
        ERR_IO_PENDING
    }

    fn advance_connection_state(&self, state: &TcpConnectionState) -> i32 {
        if let Some(primary_connector) = state.primary_connector() {
            if !primary_connector.is_done() {
                let mut rv = primary_connector.try_advance_state();
                if rv != ERR_IO_PENDING {
                    rv = self.do_connector_complete(rv, &primary_connector);
                    if rv != ERR_IO_PENDING {
                        return rv;
                    }
                }
            }
        }
        ERR_IO_PENDING
    }

    fn on_service_endpoint_request_finished(&self, rv: i32) {
        self.notify_delegate_if_done(self.do_service_endpoints_updated(rv));
    }

    pub(super) fn on_connector_complete(&self, result: i32, connector: &TcpConnector) {
        let rv = self.do_connector_complete(result, connector);
        if rv != ERR_IO_PENDING {
            self.notify_delegate_of_completion(rv);
        }
    }

    pub(super) fn get_next_ip_end_point(&self) -> Result<SocketAddr, NetError> {
        let state = &self.fresh_state;
        // The endpoint is usable for either family. Revisit it on failure
        // before moving past it, just as with a set of attempted addresses.
        while state.current_endpoint_index.get() < 1 {
            let addr = self.endpoint.borrow().addr;
            if let Some(endpoint) = addr {
                if self.attempted_address.get() != addr {
                    self.attempted_address.set(addr);
                    return Ok(endpoint);
                }
            }
            state
                .current_endpoint_index
                .set(state.current_endpoint_index.get() + 1);
        }
        if self.dns_request_complete.get() {
            return Err(ERR_NAME_NOT_RESOLVED);
        }
        Err(ERR_IO_PENDING)
    }

    fn reset_connection_state(&self, state: &TcpConnectionState) {
        let primary_connector = state.primary_connector.borrow_mut().take();
        drop(primary_connector);
        state.current_endpoint_index.set(0);
    }

    fn set_done(&self, mut result: i32, connector: Option<&TcpConnector>) -> i32 {
        if result == OK {
            let connector = connector.expect("a connector supplies the connected socket");
            self.set_socket(connector.pass_socket());
        } else {
            // Exhaustion reports the last real connect error, even though
            // GetNextIPEndPoint itself returned ERR_NAME_NOT_RESOLVED.
            if self.last_attempt.get() == OK {
                self.last_attempt.set(result);
            }
            result = self.last_attempt.get();
        }
        self.reset_connection_state(&self.fresh_state);
        result
    }

    fn notify_delegate_if_done(&self, result: i32) {
        if result != ERR_IO_PENDING {
            self.notify_delegate_of_completion(result);
        }
    }
}

fn is_state_done(state: &TcpConnectionState) -> bool {
    match state.primary_connector() {
        None => true,
        Some(connector) => connector.is_done(),
    }
}

impl Network {
    /// `done` runs exactly once unless the returned handle is dropped first,
    /// which cancels the connection. A connection that completes inside this
    /// call has run `done` already and returns None.
    pub fn connect_tcp(
        &self,
        state: &Rc<ConnectState>,
        runner: &Rc<SingleThreadTaskRunner>,
        done: ConnectDone<HostConn>,
    ) -> Option<Rc<dyn Any>> {
        let job = TcpConnectJob::new(runner, self.clone(), state);
        // Shared by the delegate and a synchronous result.
        let done = Rc::new(Cell::new(Some(done)));
        let (weak, delegate_done) = (Rc::downgrade(&job), done.clone());
        *job.delegate.borrow_mut() = Some(Box::new(move |rv| {
            if let Some(job) = weak.upgrade() {
                job.deliver(rv, &delegate_done);
            }
        }));
        let rv = job.connect(|| job.connect_internal());
        if rv != ERR_IO_PENDING {
            job.deliver(rv, &done);
            return None;
        }
        Some(job)
    }
}
