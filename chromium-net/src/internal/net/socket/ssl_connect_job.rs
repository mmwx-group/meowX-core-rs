// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/ssl_connect_job.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::ops::Deref;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{OnceClosure, TimeDelta};
use crate::internal::net::base::{
    close_host, is_certificate_error, HostConn, HostPortPair, LoadState, NetworkAnonymizationKey,
    ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_CONNECTION_RESET, ERR_ECH_NOT_NEGOTIATED,
    ERR_FAILED, ERR_IO_PENDING, ERR_SSL_PROTOCOL_ERROR, ERR_SSL_VERSION_OR_CIPHER_MISMATCH, OK,
};
use crate::internal::net::ssl;

pub(super) const SSL_HANDSHAKE_TIMEOUT: TimeDelta = TimeDelta::from_seconds(30);

// The SOCKS and tunnel states are missing: the connection to the first proxy
// is always direct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SslConnectState {
    SslTransportConnect,
    SslTransportConnectComplete,
    SslConnect,
    SslConnectComplete,
    SslNone,
}

/// The direct TCP transport uses the proxy address supplied by the host.
#[derive(Clone, Default)]
pub struct SSLSocketParams {
    pub host_and_port: HostPortPair,
    pub ssl_config: ssl::SocketConfig,
    pub network_anonymization_key: NetworkAnonymizationKey,
}

/// The connection to the first proxy is always DIRECT. The host resolver
/// supplies one address and optional ECH metadata, without stale results.
pub(super) struct SslConnectJob {
    connect_job: Rc<ConnectJob<Rc<dyn ssl::ConnectSocket>>>,
    weak_self: Weak<SslConnectJob>,
    state: Rc<ConnectState>,
    client: Rc<dyn ssl::ConnectContext>,
    params: SSLSocketParams,
    network: Network,

    pub(super) next_state: Cell<SslConnectState>,
    pub(super) nested_connect_job: RefCell<Option<Rc<TcpConnectJob>>>,
    pub(super) nested_socket: RefCell<Option<HostConn>>,
    pub(super) ssl_socket: RefCell<Option<Rc<dyn ssl::ConnectSocket>>>,
    service_endpoint_result: RefCell<ServiceEndpoint>,
    /// An empty list is present: it retries with ECH disabled.
    ech_retry_configs: RefCell<Option<Vec<u8>>>,
    pub(super) disable_legacy_crypto_with_fallback: Cell<bool>,
}

impl Deref for SslConnectJob {
    type Target = ConnectJob<Rc<dyn ssl::ConnectSocket>>;

    fn deref(&self) -> &ConnectJob<Rc<dyn ssl::ConnectSocket>> {
        &self.connect_job
    }
}

impl Network {
    /// `done` runs exactly once unless the returned handle is dropped first,
    /// which cancels the connection. A connection that completes inside this
    /// call has run `done` already and returns None.
    pub fn connect_ssl(
        &self,
        state: &Rc<ConnectState>,
        client: &Rc<dyn ssl::ConnectContext>,
        params: SSLSocketParams,
        done: ConnectDone<Rc<dyn ssl::ClientSocket>>,
    ) -> Option<Rc<dyn Any>> {
        let job = SslConnectJob::new(state, client, params, self.clone());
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

impl SslConnectJob {
    pub(super) fn new(
        state: &Rc<ConnectState>,
        client: &Rc<dyn ssl::ConnectContext>,
        params: SSLSocketParams,
        network: Network,
    ) -> Rc<SslConnectJob> {
        Rc::new_cyclic(|weak| SslConnectJob {
            connect_job: ConnectJob::new(client.runner(), TimeDelta::ZERO),
            weak_self: weak.clone(),
            state: state.clone(),
            client: client.clone(),
            params,
            network,
            next_state: Cell::new(SslConnectState::SslNone),
            nested_connect_job: RefCell::new(None),
            nested_socket: RefCell::new(None),
            ssl_socket: RefCell::new(None),
            service_endpoint_result: RefCell::new(ServiceEndpoint::default()),
            ech_retry_configs: RefCell::new(None),
            disable_legacy_crypto_with_fallback: Cell::new(true),
        })
    }

    fn deliver(&self, rv: i32, done: &Cell<Option<ConnectDone<Rc<dyn ssl::ClientSocket>>>>) {
        let (socket, rv) = self.take_result(rv);
        if let Some(done) = done.take() {
            done(socket, rv);
        }
    }

    fn take_result(&self, rv: i32) -> (Option<Rc<dyn ssl::ClientSocket>>, i32) {
        if rv != OK {
            // A rejected certificate leaves the socket on the nested job.
            if let Some(s) = self.pass_socket() {
                s.close();
            }
            self.close_ssl_socket();
            return (None, rv);
        }
        let socket = self.pass_socket();
        (socket.map(|s| s as Rc<dyn ssl::ClientSocket>), OK)
    }

    fn close_ssl_socket(&self) {
        let ssl_socket = self.ssl_socket.borrow_mut().take();
        if let Some(ssl_socket) = ssl_socket {
            ssl_socket.close();
        }
    }

    fn on_connect_job_complete(&self, result: i32) {
        self.on_io_complete(result);
    }

    fn on_io_complete(&self, result: i32) {
        let rv = self.do_loop(result);
        if rv != ERR_IO_PENDING {
            self.notify_delegate_of_completion(rv);
        }
    }

    fn do_loop(&self, result: i32) -> i32 {
        let mut rv = result;
        loop {
            let state = self.next_state.replace(SslConnectState::SslNone);
            rv = match state {
                SslConnectState::SslTransportConnect => self.do_transport_connect(),
                SslConnectState::SslTransportConnectComplete => {
                    self.do_transport_connect_complete(rv)
                }
                SslConnectState::SslConnect => self.do_ssl_connect(),
                SslConnectState::SslConnectComplete => self.do_ssl_connect_complete(rv),
                SslConnectState::SslNone => panic!("invalid SSLConnectJob state"),
            };
            if rv == ERR_IO_PENDING || self.next_state.get() == SslConnectState::SslNone {
                return rv;
            }
        }
    }

    pub(super) fn do_transport_connect(&self) -> i32 {
        self.next_state
            .set(SslConnectState::SslTransportConnectComplete);
        let nested = TcpConnectJob::new(&self.runner, self.network.clone(), &self.state);
        let previous = self.nested_connect_job.borrow_mut().replace(nested.clone());
        drop(previous);
        let job = self.weak_self.clone();
        *nested.delegate.borrow_mut() = Some(Box::new(move |rv| {
            if let Some(job) = job.upgrade() {
                job.on_connect_job_complete(rv);
            }
        }));
        // Authenticated retry configs apply to the same server, without new DNS.
        if self.ech_retry_configs.borrow().is_some() {
            *nested.endpoint.borrow_mut() = self.service_endpoint_result.borrow().clone();
        }
        nested.connect(|| nested.connect_internal())
    }

    pub(super) fn do_transport_connect_complete(&self, result: i32) -> i32 {
        if result == OK {
            self.next_state.set(SslConnectState::SslConnect);
            let nested = self
                .nested_connect_job
                .borrow()
                .clone()
                .expect("transport completed without a connect job");
            *self.nested_socket.borrow_mut() = nested.pass_socket();
            *self.service_endpoint_result.borrow_mut() = nested.endpoint.borrow().clone();
        }
        result
    }

    pub(super) fn do_ssl_connect(&self) -> i32 {
        self.next_state.set(SslConnectState::SslConnectComplete);
        self.reset_timer(SSL_HANDSHAKE_TIMEOUT);
        let mut ssl_config = self.params.ssl_config.clone();
        ssl_config.network_anonymization_key = self.params.network_anonymization_key.clone();
        ssl_config.ech_config_list = match &*self.ech_retry_configs.borrow() {
            Some(retry_configs) => retry_configs.clone(),
            None => self
                .service_endpoint_result
                .borrow()
                .ech_config_list
                .clone(),
        };
        if self.client.should_advertise_trust_anchor_ids() {
            ssl_config.trust_anchor_ids = self.client.select_all_trust_anchor_ids();
        }
        let nested_socket = self
            .nested_socket
            .borrow_mut()
            .take()
            .expect("TLS handshake without a transport");
        let ssl_socket = self.client.clone().create_connect_socket(
            nested_socket,
            self.params.host_and_port.clone(),
            ssl_config,
        );
        *self.ssl_socket.borrow_mut() = Some(ssl_socket.clone());
        let nested_connect_job = self.nested_connect_job.borrow_mut().take();
        drop(nested_connect_job);
        self.state.set(LoadState::LoadStateSSLHandshake, true);
        let job = self.weak_self.clone();
        ssl_socket.start_connect(Box::new(move |rv| {
            if let Some(job) = job.upgrade() {
                job.on_io_complete(rv);
            }
        }))
    }

    pub(super) fn do_ssl_connect_complete(&self, result: i32) -> i32 {
        // The TLS socket reports net errors already.
        let code = result;
        // v154 retries one legacy-crypto failure with the same TLS preferences.
        if self.disable_legacy_crypto_with_fallback.get()
            && (code == ERR_CONNECTION_CLOSED
                || code == ERR_CONNECTION_RESET
                || code == ERR_SSL_PROTOCOL_ERROR
                || code == ERR_SSL_VERSION_OR_CIPHER_MISMATCH)
        {
            self.disable_legacy_crypto_with_fallback.set(false);
            return self.reset_state_for_restart();
        }
        if self.ech_retry_configs.borrow().is_none()
            && code == ERR_ECH_NOT_NEGOTIATED
            && !self
                .service_endpoint_result
                .borrow()
                .ech_config_list
                .is_empty()
        {
            let ssl_socket = self.ssl_socket.borrow().clone();
            let retry_configs = ssl_socket
                .expect("TLS handshake completed without a socket")
                .get_ech_retry_configs();
            *self.ech_retry_configs.borrow_mut() = Some(retry_configs);
            return self.reset_state_for_restart();
        }
        if result != OK {
            let detail = self.ssl_socket.borrow().as_ref().and_then(|ssl_socket| ssl_socket.handshake_error());
            self.state.set_failure(Some(ConnectFailure { error: code, detail: detail.unwrap_or_default() }));
        }
        if result == OK || is_certificate_error(code) {
            let ssl_socket = self.ssl_socket.borrow_mut().take();
            self.set_socket(ssl_socket);
        }
        if result == OK || result == code || code == ERR_FAILED || code == ERR_ABORTED {
            return result;
        }
        code
    }

    // Only the direct connection to the first proxy is used by this job.
    fn get_initial_state(&self) -> SslConnectState {
        SslConnectState::SslTransportConnect
    }

    fn connect_internal(&self) -> i32 {
        self.next_state.set(self.get_initial_state());
        self.do_loop(OK)
    }

    pub(super) fn reset_state_for_restart(&self) -> i32 {
        self.reset_timer(TimeDelta::ZERO);
        self.next_state.set(self.get_initial_state());
        let nested_connect_job = self.nested_connect_job.borrow_mut().take();
        drop(nested_connect_job);
        let nested_socket = self.nested_socket.borrow_mut().take();
        if let Some(socket) = nested_socket {
            return close_host(Some(&self.runner), socket, Some(self.restart_closure()));
        }
        let ssl_socket = self.ssl_socket.borrow_mut().take();
        if let Some(socket) = ssl_socket {
            return socket.disconnect_for_retry(self.restart_closure());
        }
        OK
    }

    fn restart_closure(&self) -> OnceClosure {
        let job = self.weak_self.clone();
        Box::new(move || {
            if let Some(job) = job.upgrade() {
                job.on_io_complete(OK);
            }
        })
    }
}

impl Drop for SslConnectJob {
    fn drop(&mut self) {
        // A nested job or transport is canceled or closed with its field.
        self.close_ssl_socket();
    }
}
