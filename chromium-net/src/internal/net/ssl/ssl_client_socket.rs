// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/ssl_client_socket.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::net::base::{CompletionOnceCallback, HostConn, HostPortPair, IOBuffer, StreamSocket};

/// ClientSocket is the StreamSocket surface of a TLS connection used by
/// HttpProxyConnectJob and SpdySession. IsConnected is the StreamSocket
/// method.
pub trait ClientSocket: StreamSocket {
    /// ERR_IO_PENDING retains only the callback. Zero bytes means EOF.
    fn read_if_ready(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32;
    fn cancel_read_if_ready(&self) -> i32;
    fn negotiated_protocol(&self) -> String;
    /// None when the server sent no ALPS extension. An explicitly empty
    /// extension is a present, empty value.
    fn peer_application_settings(&self) -> Option<Vec<u8>>;
    fn get_ssl_info(&self, info: &mut Info) -> bool;
}

pub fn serialize_next_protos(next_protos: &[String]) -> Vec<u8> {
    let mut wire_protos = Vec::new();
    for proto in next_protos {
        if proto.len() > 255 {
            continue;
        }
        if proto.is_empty() {
            continue;
        }
        wire_protos.push(proto.len() as u8);
        wire_protos.extend_from_slice(proto.as_bytes());
    }
    wire_protos
}

impl ClientContext {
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
