// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_proxy_connect_job.cc (completion callbacks and host cancellation) in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;
use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::internal::net::base::{self, HostStream, StreamSocket};
use crate::internal::net::socket;
use crate::internal::url;

impl NetworkSession {
    /// The socket pool keeps a connect job alive if its caller goes away.
    /// Each job captures its own parameters, including the transient key.
    ///
    /// Go cancels a job through its context. Here the pool drops the handle.
    pub(super) fn start_connect(
        self: &Rc<Self>,
        endpoint: &url::SchemeHostPort,
        key: &base::NetworkAnonymizationKey,
        state: Rc<socket::ConnectState>,
        callback: socket::ConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        let params = self.create_proxy_params(
            base::host_port_pair_from_scheme_host_port(endpoint),
            self.context.chain.length() - 1,
            key,
        );
        let j = HttpProxyConnectJob::new(self, params, state, callback);
        let weak = Rc::downgrade(&j);
        j.connect_job.delegate.replace(Some(Box::new(move |rv| {
            if let Some(j) = weak.upgrade() {
                j.deliver_result(rv);
            }
        })));
        let rv = j.connect_job.connect(|| j.connect_internal());
        if rv != base::ERR_IO_PENDING {
            j.deliver_result(rv);
            return None;
        }
        Some(j)
    }
}

impl HttpProxyConnectJob {
    pub(super) fn reset_tunnel_timer(&self) {
        self.connect_job.reset_timer(http_proxy_connect_job_tunnel_timeout());
    }

    fn deliver_result(&self, rv: i32) {
        let (socket, rv) = self.take_result(rv);
        let callback = self.callback.take();
        if let Some(callback) = callback {
            callback(socket, rv);
        }
    }

    pub(super) fn take_result(&self, rv: i32) -> (Option<Rc<dyn StreamSocket>>, i32) {
        let nested_connect_job = self.nested_connect_job.take();
        drop(nested_connect_job);
        let conn = self.connect_job.pass_socket();
        if rv == base::OK {
            return (conn, rv);
        }
        let request = self.spdy_stream_request.take();
        if let Some(request) = request {
            request.cancel_request();
        }
        let quic_session_request = self.quic_session_request.take();
        if let (Some(request), Some(pool)) = (quic_session_request, &self.session.quic_session_pool) {
            pool.cancel_request(&request);
        }
        let quic_session = self.quic_session.take();
        if let Some(quic_session) = quic_session {
            if let Some(failure) = quic_session.connect_failure() {
                self.state.set_failure(Some(failure));
            }
            quic_session.cancel_request();
        }
        let transport_socket = self.transport_socket.take();
        let nested_socket = self.nested_socket.take();
        if let Some(conn) = conn {
            conn.close();
        } else if let Some(transport_socket) = transport_socket {
            transport_socket.close();
        } else if let Some(nested_socket) = nested_socket {
            nested_socket.close();
        }
        (None, rv)
    }

    /// The nested connection may complete before the factory returns. Its
    /// result then becomes the result of this step.
    pub(super) fn start_transport_connect(&self, scheme: base::ProxyScheme) -> i32 {
        let s = &self.session;
        let sync_result = Rc::new(Cell::new(None));
        let starting = Rc::new(Cell::new(true));
        let weak = self.weak_self.clone();
        let complete = {
            let (sync_result, starting) = (sync_result.clone(), starting.clone());
            move |nested_socket: Option<NestedSocket>, rv: i32| {
                let Some(j) = weak.upgrade() else {
                    if let Some(nested_socket) = nested_socket {
                        nested_socket.close();
                    }
                    return;
                };
                j.nested_socket.replace(nested_socket);
                if starting.get() {
                    sync_result.set(Some(rv));
                } else {
                    j.on_io_complete(rv);
                }
            }
        };
        let factory = &s.context.client_socket_factory;
        let handle = if scheme == base::ProxyScheme::SchemeHTTP {
            let runner = s.context.runner.clone();
            factory.connect_tcp(
                &self.state,
                &s.context.runner,
                Box::new(move |conn, rv| {
                    complete(conn.map(|conn| NestedSocket::Tcp(HostStream::new(conn, &runner))), rv);
                }),
            )
        } else {
            let (Some(client), Some(params)) = (&s.ssl_client_context, &self.params.ssl_params) else {
                return base::ERR_UNEXPECTED;
            };
            factory.connect_ssl(
                &self.state,
                client,
                params.clone(),
                Box::new(move |conn, rv| complete(conn.map(NestedSocket::Ssl), rv)),
            )
        };
        starting.set(false);
        if let Some(rv) = sync_result.take() {
            return rv;
        }
        self.nested_connect_job.replace(handle);
        base::ERR_IO_PENDING
    }
}

/// The pool dropped a job that had not completed.
impl Drop for HttpProxyConnectJob {
    fn drop(&mut self) {
        if self.callback.borrow().is_some() {
            self.take_result(base::ERR_ABORTED);
        }
    }
}
