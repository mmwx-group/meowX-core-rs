// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/client_socket_handle.cc (HttpNetworkSession socket lifetime) in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use crate::internal::net::base::StreamSocket;
use crate::internal::net::socket;

/// The handle of a tunnel requested through the session. The pool only holds
/// proxy sockets whose CONNECT state machine has succeeded.
pub struct ClientSocketHandle {
    pub(super) handle: Rc<socket::ClientSocketHandle>,
}

impl ClientSocketHandle {
    pub fn new() -> ClientSocketHandle {
        ClientSocketHandle { handle: socket::ClientSocketHandle::new() }
    }

    /// The tunnel of a handle that completed with OK.
    pub fn conn(&self) -> Rc<dyn StreamSocket> {
        self.handle.socket().expect("socket handle without a socket")
    }

    pub fn has_socket(&self) -> bool {
        self.handle.socket().is_some()
    }

    /// Why the last request failed, if its connect job knows.
    pub fn connect_failure(&self) -> Option<socket::ConnectFailure> {
        self.handle.connect_failure()
    }

    pub fn hold_preamble_socket(&self) {
        if let Some(socket) = self.handle.socket() {
            socket.observe_idle_transport();
        }
        self.release_closed_stream();
    }

    pub fn release_closed_stream(&self) {
        if self.handle.socket().is_some_and(|socket| !socket.is_connected()) {
            self.disconnect();
        }
    }

    /// HTTP/1 sockets dispatch their host Close. A multiplexed socket drops
    /// just its stream, leaving the transport with its session pool.
    pub fn disconnect(&self) {
        if let Some(socket) = self.handle.socket() {
            socket.close();
        }
    }

    pub fn reset(&self) {
        self.handle.reset();
    }

    pub fn cancel_request(&self, cancel_connect_job: bool) -> bool {
        self.handle.cancel_request(cancel_connect_job)
    }
}
