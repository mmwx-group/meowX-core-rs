// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust bindings for net/http/http_network_session.cc and net/socket/ssl_client_socket.cc in
// NaiveProxy v154.0.8037.49-5 (counterpart of naiveproxy-go e610e492 internal/net/ssl/ssl_client_context.go).

//! Package ssl connects TLS connections made by the host to the sockets of
//! the network stack. The Go baseline drives its own TLS state machine here
//! and keeps the trust policy and session cache next to it; in this port the
//! host owns all three (see PORTING.md).

use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::base::{HostConn, HostPortPair};

/// A TLS connection established by the host.
pub struct HostTlsConn {
    /// The stream carrying application data.
    pub conn: HostConn,
    /// The ALPN protocol the server selected, or empty.
    pub negotiated_protocol: String,
    /// The server's ALPS extension for that protocol, if it sent one.
    pub peer_application_settings: Option<Vec<u8>>,
    /// The negotiated TLS version (0x0303 or 0x0304) and cipher suite.
    pub version: u16,
    pub cipher_suite: u16,
}

pub type HostTlsFuture = Pin<Box<dyn Future<Output = std::io::Result<HostTlsConn>>>>;

/// HostTls performs the TLS handshake over a transport the network stack
/// dialed. It decides the ClientHello, verifies the certificate for
/// `host_and_port` and resumes sessions as it sees fit. `config` carries
/// what the connect job selected: the ALPN protocols to offer, in order, and
/// the ALPS settings for them.
///
/// A failure maps to a net error through `map_system_error`; wrap a specific
/// one with `net_error_to_io_error` (for example ERR_CERT_AUTHORITY_INVALID).
/// The future is dropped when the connect job is canceled or times out.
pub trait HostTls {
    fn connect(&self, transport: HostConn, host_and_port: &HostPortPair, config: &SocketConfig) -> HostTlsFuture;
}

pub struct ClientContext {
    pub runner: Rc<SingleThreadTaskRunner>,
    pub(super) host: Rc<dyn HostTls>,
}

impl ClientContext {
    pub fn new(runner: &Rc<SingleThreadTaskRunner>, host: Rc<dyn HostTls>) -> Rc<ClientContext> {
        Rc::new(ClientContext { runner: runner.clone(), host })
    }

    /// CreateSSLClientSocket takes ownership of the transport. Its caller
    /// connects the TLS socket and must close it even if the handshake fails.
    pub fn create_ssl_client_socket(
        self: &Rc<Self>,
        conn: HostConn,
        host_and_port: HostPortPair,
        config: SocketConfig,
    ) -> Rc<Conn> {
        Conn::new(self, conn, host_and_port, config)
    }
}
