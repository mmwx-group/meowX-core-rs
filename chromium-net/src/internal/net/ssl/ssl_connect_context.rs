// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// The parts of SSLClientContext and SSLClientSocket (net/socket in NaiveProxy
// v154.0.8037.49-5) that SSLConnectJob uses. Go names the concrete types; the
// tests of this port also run the job over a TLS stand-in.

use std::rc::Rc;

use super::*;
use crate::internal::base::{OnceClosure, SingleThreadTaskRunner};
use crate::internal::net::base::{CompletionOnceCallback, HostConn, HostPortPair};

pub trait ConnectContext {
    fn runner(&self) -> &Rc<SingleThreadTaskRunner>;
    fn should_advertise_trust_anchor_ids(&self) -> bool;
    fn select_all_trust_anchor_ids(&self) -> Vec<u8>;
    /// Takes ownership of the transport. The caller connects the TLS socket
    /// and must close it even if the handshake fails.
    fn create_connect_socket(
        self: Rc<Self>,
        conn: HostConn,
        host_and_port: HostPortPair,
        config: SocketConfig,
    ) -> Rc<dyn ConnectSocket>;
}

pub trait ConnectSocket: ClientSocket {
    /// The result, here or in the callback, is OK or a net error. Closing the
    /// socket drops the callback.
    fn start_connect(self: Rc<Self>, callback: CompletionOnceCallback) -> i32;
    /// Only called on ERR_ECH_NOT_NEGOTIATED.
    fn get_ech_retry_configs(&self) -> Vec<u8>;
    /// A retry must release its old connection before starting another attempt.
    fn disconnect_for_retry(&self, done: OnceClosure) -> i32;
    /// What BoringSSL says about a failed handshake.
    fn handshake_error(&self) -> Option<String>;
}

impl ConnectContext for NativeClientContext {
    fn runner(&self) -> &Rc<SingleThreadTaskRunner> {
        &self.runner
    }

    fn should_advertise_trust_anchor_ids(&self) -> bool {
        self.ssl_context_config.should_advertise_trust_anchor_ids()
    }

    fn select_all_trust_anchor_ids(&self) -> Vec<u8> {
        NativeClientContext::select_all_trust_anchor_ids(self)
    }

    fn create_connect_socket(
        self: Rc<Self>,
        conn: HostConn,
        host_and_port: HostPortPair,
        config: SocketConfig,
    ) -> Rc<dyn ConnectSocket> {
        NativeClientContext::create_ssl_client_socket(&self, conn, host_and_port, config)
    }
}

impl ConnectSocket for SslClientSocketImpl {
    fn start_connect(self: Rc<Self>, callback: CompletionOnceCallback) -> i32 {
        SslClientSocketImpl::connect(&self, callback)
    }

    fn get_ech_retry_configs(&self) -> Vec<u8> {
        SslClientSocketImpl::get_ech_retry_configs(self)
    }

    fn disconnect_for_retry(&self, done: OnceClosure) -> i32 {
        SslClientSocketImpl::disconnect_for_retry(self, done)
    }

    fn handshake_error(&self) -> Option<String> {
        SslClientSocketImpl::handshake_error(self)
    }
}

#[cfg(test)]
impl ConnectContext for ClientContext {
    fn runner(&self) -> &Rc<SingleThreadTaskRunner> {
        &self.runner
    }

    fn should_advertise_trust_anchor_ids(&self) -> bool {
        false
    }

    fn select_all_trust_anchor_ids(&self) -> Vec<u8> {
        Vec::new()
    }

    fn create_connect_socket(
        self: Rc<Self>,
        conn: HostConn,
        host_and_port: HostPortPair,
        config: SocketConfig,
    ) -> Rc<dyn ConnectSocket> {
        ClientContext::create_ssl_client_socket(&self, conn, host_and_port, config)
    }
}

#[cfg(test)]
impl ConnectSocket for Conn {
    fn start_connect(self: Rc<Self>, callback: CompletionOnceCallback) -> i32 {
        Conn::connect(&self, callback)
    }

    fn get_ech_retry_configs(&self) -> Vec<u8> {
        Conn::get_ech_retry_configs(self)
    }

    fn disconnect_for_retry(&self, done: OnceClosure) -> i32 {
        Conn::disconnect_for_retry(self, done)
    }

    fn handshake_error(&self) -> Option<String> {
        Conn::handshake_error(self)
    }
}
