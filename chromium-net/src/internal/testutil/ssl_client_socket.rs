// Rust translation of naiveproxy-go internal/testutil/ssl_client_socket.go.

use std::net::SocketAddr;
use std::rc::Rc;

use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::base::{
    AsyncStream, CompletionOnceCallback, HostConn, HostStream, IOBuffer, StreamSocket,
    ERR_READ_IF_READY_NOT_IMPLEMENTED,
};
use crate::internal::net::ssl;

/// SSLClientSocket supplies TLS metadata for in-memory HTTP/2 wire tests.
pub struct SSLClientSocket {
    stream: Rc<HostStream>,
    pub alps: Option<Vec<u8>>,
}

impl SSLClientSocket {
    pub fn new(conn: HostConn, alps: Option<Vec<u8>>, runner: &Rc<SingleThreadTaskRunner>) -> Rc<SSLClientSocket> {
        Rc::new(SSLClientSocket { stream: HostStream::new(conn, runner), alps })
    }
}

impl AsyncStream for SSLClientSocket {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.stream.read_async(buf, callback)
    }
    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.stream.write_async(buf, callback)
    }
    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        self.stream.close_write_async(callback)
    }
}

impl StreamSocket for SSLClientSocket {
    fn close(&self) {
        self.stream.close()
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr()
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        self.stream.remote_addr()
    }
    fn is_connected(&self) -> bool {
        true
    }
}

impl ssl::ClientSocket for SSLClientSocket {
    fn read_if_ready(&self, _buf: IOBuffer, _callback: CompletionOnceCallback) -> i32 {
        ERR_READ_IF_READY_NOT_IMPLEMENTED
    }
    fn cancel_read_if_ready(&self) -> i32 {
        0
    }
    fn negotiated_protocol(&self) -> String {
        "h2".to_string()
    }
    fn peer_application_settings(&self) -> Option<Vec<u8>> {
        self.alps.clone()
    }
    fn get_ssl_info(&self, info: &mut ssl::Info) -> bool {
        // TLS 1.3, TLS_AES_128_GCM_SHA256.
        ssl::connection_status_set_cipher_suite(0x1301, &mut info.connection_status);
        ssl::connection_status_set_version(ssl::CONNECTION_VERSION_TLS13, &mut info.connection_status);
        true
    }
}
