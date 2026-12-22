// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_network_session.cc (session handles) in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;
use std::rc::Rc;

use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::base::HostConn;
use crate::internal::net::{socket, ssl};

pub type TcpConnectCallback = Box<dyn FnOnce(Option<HostConn>, i32)>;
pub type SslConnectCallback = Box<dyn FnOnce(Option<Rc<dyn ssl::ClientSocket>>, i32)>;

/// All nested connection jobs resume on the owning network sequence. The
/// result only arrives through the callback, which may run before the call
/// returns. Dropping the returned handle cancels the connection.
pub trait ClientSocketFactory {
    fn connect_tcp(
        &self,
        state: &Rc<socket::ConnectState>,
        runner: &Rc<SingleThreadTaskRunner>,
        done: TcpConnectCallback,
    ) -> Option<Rc<dyn Any>>;
    fn connect_ssl(
        &self,
        state: &Rc<socket::ConnectState>,
        client: &Rc<dyn ssl::ConnectContext>,
        params: socket::SSLSocketParams,
        done: SslConnectCallback,
    ) -> Option<Rc<dyn Any>>;
}

impl ClientSocketFactory for socket::Network {
    fn connect_tcp(
        &self,
        state: &Rc<socket::ConnectState>,
        runner: &Rc<SingleThreadTaskRunner>,
        done: TcpConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        socket::Network::connect_tcp(self, state, runner, done)
    }

    fn connect_ssl(
        &self,
        state: &Rc<socket::ConnectState>,
        client: &Rc<dyn ssl::ConnectContext>,
        params: socket::SSLSocketParams,
        done: SslConnectCallback,
    ) -> Option<Rc<dyn Any>> {
        socket::Network::connect_ssl(self, state, client, params, done)
    }
}

pub fn new_client_socket_factory(network: socket::Network) -> Rc<dyn ClientSocketFactory> {
    Rc::new(network)
}
