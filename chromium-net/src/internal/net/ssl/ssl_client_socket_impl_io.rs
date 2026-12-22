// Rust host binding standing in for net/socket/ssl_client_socket_impl.cc in NaiveProxy v154.0.8037.49-5
// (counterpart of naiveproxy-go e610e492 internal/net/ssl/ssl_client_socket_impl{,_io}.go).
//
// The Go files drive BoringSSL's handshake and record layer through a BIO
// adapter. This port leaves TLS to the host: Connect hands the transport to
// HostTls and, when the handshake is done, wraps the resulting stream. The
// methods and their results are the ones the connect job and SpdySession
// use on the Go type.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;

use super::*;
use crate::internal::base::{HostTask, OnceClosure};
use crate::internal::net::base::{
    close_host, map_system_error, AsyncStream, CompletionOnceCallback, HostConn, HostPortPair, HostStream, IOBuffer,
    NetError, StreamSocket, ERR_ABORTED, ERR_FAILED, ERR_IO_PENDING, ERR_SOCKET_NOT_CONNECTED, ERR_SSL_PROTOCOL_ERROR,
    ERR_UNEXPECTED, OK,
};

pub struct Conn {
    context: Rc<ClientContext>,
    host_and_port: HostPortPair,
    ssl_config: SocketConfig,

    transport: RefCell<Option<HostConn>>,
    handshake: RefCell<Option<HostTask>>,
    connect_callback: RefCell<Option<CompletionOnceCallback>>,
    stream: RefCell<Option<Rc<HostStream>>>,
    local_addr: Cell<Option<SocketAddr>>,
    remote_addr: Cell<Option<SocketAddr>>,

    closed: Cell<bool>,
    completed_connect: Cell<bool>,
    negotiated_protocol: RefCell<String>,
    peer_application_settings: RefCell<Option<Vec<u8>>>,
    /// Set once the server's certificate has been accepted.
    connection_status: Cell<Option<i32>>,
    handshake_error: RefCell<Option<String>>,
}

fn get_net_ssl_version(version: u16) -> Version {
    match version {
        0x0301 => CONNECTION_VERSION_TLS1,
        0x0302 => CONNECTION_VERSION_TLS11,
        0x0303 => CONNECTION_VERSION_TLS12,
        0x0304 => CONNECTION_VERSION_TLS13,
        // The version comes from the host. Report it as unknown: SpdySession
        // then refuses the connection as below TLS 1.2.
        _ => CONNECTION_VERSION_UNKNOWN,
    }
}

// During the handshake, a failure that is neither a net error nor a
// transport error is a TLS failure (mapOpenSSLErrorSSL's default).
fn map_host_handshake_error(err: &std::io::Error) -> NetError {
    let rv = map_system_error(err);
    if rv >= 0 || rv == ERR_IO_PENDING || rv == ERR_FAILED {
        return ERR_SSL_PROTOCOL_ERROR;
    }
    rv
}

/// MapHandshakeError maps the initial HTTPS proxy handshake for
/// SSLConnectJob. The connect callback of this binding already reports a
/// net error, so nothing is left to map.
pub fn map_handshake_error(result: i32) -> NetError {
    result
}

impl Conn {
    pub(super) fn new(
        client_context: &Rc<ClientContext>,
        conn: HostConn,
        host_and_port: HostPortPair,
        config: SocketConfig,
    ) -> Rc<Conn> {
        Rc::new(Conn {
            context: client_context.clone(),
            host_and_port,
            ssl_config: config,
            local_addr: Cell::new(conn.local_addr),
            remote_addr: Cell::new(conn.remote_addr),
            transport: RefCell::new(Some(conn)),
            handshake: RefCell::new(None),
            connect_callback: RefCell::new(None),
            stream: RefCell::new(None),
            closed: Cell::new(false),
            completed_connect: Cell::new(false),
            negotiated_protocol: RefCell::new(String::new()),
            peer_application_settings: RefCell::new(None),
            connection_status: Cell::new(None),
            handshake_error: RefCell::new(None),
        })
    }

    /// Connect starts the handshake. The callback runs unless the socket is
    /// closed first; the result is never available synchronously.
    pub fn connect(self: &Rc<Self>, callback: CompletionOnceCallback) -> i32 {
        if self.closed.get() {
            return ERR_ABORTED;
        }
        let Some(transport) = self.transport.borrow_mut().take() else {
            // Go: "naive: missing TLS transport".
            return ERR_UNEXPECTED;
        };
        let future = self.context.host.connect(transport, &self.host_and_port, &self.ssl_config);
        let weak = Rc::downgrade(self);
        *self.connect_callback.borrow_mut() = Some(callback);
        let task = self.context.runner.spawn_host(async move {
            let result = future.await;
            if let Some(c) = weak.upgrade() {
                c.on_handshake_complete(result);
            }
        });
        *self.handshake.borrow_mut() = Some(task);
        ERR_IO_PENDING
    }

    fn on_handshake_complete(&self, result: std::io::Result<HostTlsConn>) {
        let Some(callback) = self.connect_callback.borrow_mut().take() else {
            return;
        };
        let tls = match result {
            Ok(tls) => tls,
            Err(err) => {
                let rv = map_host_handshake_error(&err);
                *self.handshake_error.borrow_mut() = Some(err.to_string());
                callback(rv);
                return;
            }
        };
        *self.negotiated_protocol.borrow_mut() = next_proto_from_string(&tls.negotiated_protocol).to_string();
        *self.peer_application_settings.borrow_mut() = tls.peer_application_settings;
        let mut status = 0;
        connection_status_set_cipher_suite(tls.cipher_suite, &mut status);
        connection_status_set_version(get_net_ssl_version(tls.version), &mut status);
        self.connection_status.set(Some(status));
        if tls.conn.local_addr.is_some() {
            self.local_addr.set(tls.conn.local_addr);
        }
        if tls.conn.remote_addr.is_some() {
            self.remote_addr.set(tls.conn.remote_addr);
        }
        *self.stream.borrow_mut() = Some(HostStream::new(tls.conn, &self.context.runner));
        self.completed_connect.set(true);
        callback(OK);
    }

    /// The host's description of a failed handshake, for diagnostics.
    pub fn handshake_error(&self) -> Option<String> {
        self.handshake_error.borrow().clone()
    }

    /// GetECHRetryConfigs is only called on ERR_ECH_NOT_NEGOTIATED. ECH is
    /// the host's business in this port; it has no retry configs to pass on.
    pub fn get_ech_retry_configs(&self) -> Vec<u8> {
        Vec::new()
    }

    fn stream(&self) -> Option<Rc<HostStream>> {
        self.stream.borrow().clone()
    }

    // Returns false if the socket was already closed.
    fn detach(&self) -> bool {
        if self.closed.get() {
            return false;
        }
        self.closed.set(true);
        // Take everything out first: dropping a callback may drop the owner.
        let callback = self.connect_callback.borrow_mut().take();
        let handshake = self.handshake.borrow_mut().take();
        let transport = self.transport.borrow_mut().take();
        let stream = self.stream.borrow_mut().take();
        drop(callback);
        drop(handshake);
        drop(transport);
        if let Some(stream) = stream {
            stream.close();
        }
        true
    }

    /// A retry must release its old connection before starting another attempt.
    pub fn disconnect_for_retry(&self, done: OnceClosure) -> i32 {
        if self.detach() {
            return close_host(Some(&self.context.runner), (), Some(done));
        }
        OK
    }
}

impl AsyncStream for Conn {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        match self.stream() {
            Some(stream) => stream.read_async(buf, callback),
            None => ERR_SOCKET_NOT_CONNECTED,
        }
    }

    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        match self.stream() {
            Some(stream) => stream.write_async(buf, callback),
            None => ERR_SOCKET_NOT_CONNECTED,
        }
    }

    /// CloseWriteAsync drains close_notify after all accepted application data.
    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        match self.stream() {
            Some(stream) => stream.close_write_async(callback),
            None => ERR_SOCKET_NOT_CONNECTED,
        }
    }
}

impl StreamSocket for Conn {
    fn close(&self) {
        self.detach();
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr.get()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr.get()
    }

    fn is_connected(&self) -> bool {
        if !self.completed_connect.get() || self.closed.get() {
            return false;
        }
        self.stream().is_some_and(|stream| stream.is_connected())
    }

    fn is_connected_and_idle(&self) -> bool {
        if !self.completed_connect.get() || self.closed.get() {
            return false;
        }
        self.stream().is_some_and(|stream| stream.is_connected_and_idle())
    }
}

impl ClientSocket for Conn {
    fn read_if_ready(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if buf.is_empty() {
            return crate::internal::net::base::ERR_INVALID_ARGUMENT;
        }
        match self.stream() {
            Some(stream) => stream.read_if_ready(buf, callback),
            None => ERR_SOCKET_NOT_CONNECTED,
        }
    }

    fn cancel_read_if_ready(&self) -> i32 {
        match self.stream() {
            Some(stream) => stream.cancel_read_if_ready(),
            None => OK,
        }
    }

    fn negotiated_protocol(&self) -> String {
        self.negotiated_protocol.borrow().clone()
    }

    fn peer_application_settings(&self) -> Option<Vec<u8>> {
        self.peer_application_settings.borrow().clone()
    }

    fn get_ssl_info(&self, info: &mut Info) -> bool {
        *info = Info::default();
        let Some(status) = self.connection_status.get() else {
            return false;
        };
        info.connection_status = status;
        true
    }
}
