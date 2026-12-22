// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;

use super::*;
use crate::internal::net::base::{NetError, ERR_IO_PENDING, ERR_NAME_NOT_RESOLVED, ERR_UNEXPECTED, OK};
use crate::internal::net::socket;
use crate::internal::quiche::quic::core::HostDatagramConn;

/// The error is a negative NetError.
pub type DatagramFuture = Pin<Box<dyn Future<Output = Result<HostDatagramConn, i32>>>>;

/// Network binds the host resolver and UDP socket factory to one configured
/// proxy. Go uses socket.Network for both transports. A future is dropped when
/// the pool closes or, for a port probe, when the session no longer needs it.
#[derive(Clone)]
pub struct Network {
    pub resolve: Rc<dyn Fn() -> socket::ResolveFuture>,
    pub dial: Rc<dyn Fn(SocketAddr) -> DatagramFuture>,
}

/// Both host operations return a final result and never schedule callbacks.
fn host_error(err: i32) -> NetError {
    if err >= 0 || err == ERR_IO_PENDING {
        return ERR_UNEXPECTED;
    }
    err
}

impl Network {
    /// QuicSessionPool::ConfigureSocket. The host dialer creates and connects
    /// the socket, including any platform socket options. HostDatagram provides
    /// no socket tags, DF, ECN or buffer-size controls.
    pub(super) async fn configure_socket(&self, addr: SocketAddr) -> Result<HostDatagramConn, NetError> {
        (self.dial)(addr).await.map_err(host_error)
    }
}

impl SessionPool {
    pub fn cancel_request(&self, r: &SessionRequest) {
        r.reset();
    }

    /// The host resolver and dialer end when their job drops them. Go waits
    /// for them before it destroys the sessions of the pool.
    pub(super) fn cancel_jobs(&self) -> Vec<Rc<DirectJob>> {
        self.closed.set(true);
        let jobs: Vec<_> = self.active_jobs.borrow().values().cloned().collect();
        for job in &jobs {
            let job = job.clone();
            self.runner.post_task(Box::new(move || job.cancel()));
        }
        jobs
    }
}

impl DirectJob {
    /// The job, not its first waiter, owns the resolver and dialer.
    pub(super) fn start_resolve_host(&self) -> i32 {
        if self.key.destination.host.is_empty() {
            return ERR_NAME_NOT_RESOLVED;
        }
        let pool = self.pool();
        let (j, network) = (self.weak_self.clone(), pool.network.clone());
        let resolver = pool.runner.spawn_host(async move {
            let result = (network.resolve)().await;
            let Some(j) = j.upgrade() else {
                return;
            };
            let mut rv = OK;
            match result {
                Ok(endpoint) => drop(j.endpoint.replace(endpoint)),
                Err(err) => rv = host_error(err),
            }
            j.on_resolve_host_complete(rv);
        });
        self.resolver.replace(Some(resolver));
        ERR_IO_PENDING
    }

    fn cancel(&self) {
        if self.done.is_closed() {
            return;
        }
        let attempt = self.session_attempt.borrow().clone();
        if let Some(attempt) = attempt {
            attempt.cancel();
            return;
        }
        let resolver = self.resolver.take();
        drop(resolver);
        self.on_resolve_host_complete(crate::internal::net::base::ERR_ABORTED);
    }
}
