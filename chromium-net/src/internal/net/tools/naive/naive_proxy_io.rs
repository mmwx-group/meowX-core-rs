// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust counterpart of naiveproxy-go e610e492 internal/net/tools/naive/naive_proxy_io.go: dial and
// shutdown bindings for net/tools/naive/naive_proxy.cc.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::HostTask;
use crate::internal::net::base::{self, NetError};
use crate::internal::net::socket;
use crate::internal::url;

/// Why there is no tunnel. Go returns one error that wraps both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialError {
    /// Chromium's result, which names the failure only roughly: ERR_PROXY_CONNECTION_FAILED,
    /// ERR_PROXY_CERTIFICATE_INVALID and ERR_QUIC_PROTOCOL_ERROR each have many reasons.
    pub error: NetError,
    /// The reason, if the connection to the proxy failed.
    pub failure: Option<socket::ConnectFailure>,
}

impl From<NetError> for DialError {
    fn from(error: NetError) -> DialError {
        DialError { error, failure: None }
    }
}

pub type DialCallback = Box<dyn FnOnce(Result<TunnelStream, DialError>)>;

/// DialRequest binds the host's dial to one Accept and Connect. Only the
/// network sequence touches it.
pub struct DialRequest {
    pub(super) endpoint: url::SchemeHostPort,
    pub(super) conn: RefCell<Option<Weak<Connection>>>,
    pub(super) canceled: Cell<bool>,
    callback: RefCell<Option<DialCallback>>,
    /// Watches for the caller giving up. It ends with the dial.
    watcher: RefCell<Option<HostTask>>,
}

impl DialRequest {
    pub(super) fn complete(&self, result: Result<TunnelStream, DialError>) {
        let watcher = self.watcher.take();
        drop(watcher);
        let callback = self.callback.take();
        if let Some(callback) = callback {
            callback(result);
        }
    }
}

impl Proxy {
    /// dial supplies the peer in place of Accept. Waiting callers do
    /// not enter the protocol sequence until the previous socket has moved to
    /// DoConnect. A pending CONNECT no longer owns the accept slot.
    ///
    /// `canceled` resolves when the caller no longer wants the tunnel. It
    /// has no effect after `callback` ran.
    pub fn dial(
        &self,
        endpoint: url::SchemeHostPort,
        canceled: impl std::future::Future<Output = ()> + 'static,
        callback: DialCallback,
    ) {
        if self.closed.get() {
            callback(Err(ERR_CLOSED.into()));
            return;
        }
        let d = Rc::new(DialRequest {
            endpoint,
            conn: RefCell::new(None),
            canceled: Cell::new(false),
            callback: RefCell::new(Some(callback)),
            watcher: RefCell::new(None),
        });
        let (weak_proxy, weak_dial) = (self.weak_self.clone(), Rc::downgrade(&d));
        let watcher = self.context.session.context.runner.spawn_host(async move {
            canceled.await;
            if let (Some(p), Some(d)) = (weak_proxy.upgrade(), weak_dial.upgrade()) {
                d.canceled.set(true);
                p.cancel_dial(&d, base::ERR_ABORTED);
            }
        });
        d.watcher.replace(Some(watcher));
        self.waiting.borrow_mut().push_back(d);
        self.maybe_accept();
    }

    /// Hands the oldest waiting dial to an outstanding Accept.
    pub(super) fn maybe_accept(&self) {
        if !self.accept_ready.get() {
            return;
        }
        let Some(d) = self.waiting.borrow_mut().pop_front() else {
            return;
        };
        self.accept_ready.set(false);
        let weak = self.weak_self.clone();
        self.context.session.context.runner.post_task(Box::new(move || {
            if let Some(p) = weak.upgrade() {
                let result = p.dial_error(&d).unwrap_or(base::OK);
                p.accepted.replace(Some(d));
                p.on_io_complete(result);
            }
        }));
    }

    pub(super) fn cancel_dial(&self, d: &Rc<DialRequest>, err: NetError) {
        if d.callback.borrow().is_none() {
            return;
        }
        let is_accepted = self.accepted.borrow().as_ref().is_some_and(|accepted| Rc::ptr_eq(accepted, d));
        if is_accepted {
            // The preamble of a new partition is pending.
            let getter = self.tunnels.borrow().get(&self.tunnel_index()).and_then(|t| t.url_getter.clone());
            if let Some(getter) = getter {
                let request = getter.requests.borrow()[0].clone();
                getter.cancel_job(&request, true);
            }
            self.on_io_complete(err);
            return;
        }
        let conn = d.conn.borrow().as_ref().and_then(Weak::upgrade);
        if let Some(conn) = conn {
            conn.server_socket_handle.cancel_request(true);
            self.on_connect_complete(&conn, err);
            return;
        }
        let position = self.waiting.borrow().iter().position(|waiting| Rc::ptr_eq(waiting, d));
        if let Some(position) = position {
            self.waiting.borrow_mut().remove(position);
            d.complete(Err(err.into()));
        }
        // Otherwise the posted accept is about to find dial_error.
    }

    pub(super) fn disconnect_connection(&self, conn: &Rc<Connection>, err: NetError) {
        let dial = conn.dial.borrow().clone();
        match dial {
            Some(dial) => self.cancel_dial(&dial, err),
            None => conn.disconnect(err),
        }
    }

    /// HttpNetworkSession::CloseIdleConnections covers all partition keys.
    pub(super) fn close_idle_connections(&self) {
        let getters: Vec<_> = self.tunnels.borrow().values().filter_map(|t| t.url_getter.clone()).collect();
        for getter in getters {
            getter.release_closed_streams();
        }
        self.context.session.close_idle_connections();
    }

    /// Cancels pending dials and closes every tunnel and session. The
    /// executor returns once the work already posted has run.
    pub fn close(&self) {
        if self.closed.replace(true) {
            return;
        }
        self.cleanup_timer.stop();
        let accepted = self.accepted.borrow().clone();
        if let Some(d) = accepted {
            self.cancel_dial(&d, ERR_CLOSED);
        }
        let connections: Vec<_> = self.connection_by_id.borrow().values().cloned().collect();
        for c in connections {
            self.disconnect_connection(&c, ERR_CLOSED);
        }
        let waiting = self.waiting.take();
        for d in waiting {
            d.complete(Err(ERR_CLOSED.into()));
        }
        self.destroy_tunnels();
        self.context.session.close();
    }
}
