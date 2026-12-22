// Rust translation of internal/net/spdy/session.go (naiveproxy-go e610e492).

//! The stream and request interfaces used by HttpProxyConnectJob and the
//! HTTP/2 and QUIC proxy sockets.
//!
//! A status or result is Chromium's `int rv`: OK, ERR_IO_PENDING or another
//! NetError. A callback is retained only when the call returned
//! ERR_IO_PENDING.

use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{CompletionOnceCallback, IOBuffer, StreamSocket};
use crate::internal::quiche::common::HttpHeaderBlock;

/// Completes QUICClientStream::read_initial_headers. The block is present
/// exactly when the result is not an error.
pub type HeadersCallback = Box<dyn FnOnce(Option<HttpHeaderBlock>, i32)>;

/// StreamDelegate receives the CONNECT events of a bidirectional SPDY stream.
/// The stream keeps handling DATA and flow control until on_close.
pub trait StreamDelegate {
    fn on_headers_sent(&self);
    fn on_headers_received(&self, headers: &HttpHeaderBlock);
    fn on_close(&self, status: i32);
}

/// ClientStream exposes the HTTP/2 stream state and the delegate's read queue.
pub trait ClientStream: StreamSocket {
    fn set_delegate(&self, delegate: Option<Weak<dyn StreamDelegate>>);
    fn fail_pending_read(&self, status: i32);
    fn set_priority(&self, priority: Priority) -> i32;
    fn send_request_headers(&self, headers: HttpHeaderBlock, end_stream: bool) -> i32;
    fn is_closed(&self) -> bool;
    fn is_open(&self) -> bool;
    fn read_buffer_empty(&self) -> bool;
}

/// QUICClientStream is the QuicChromiumClientStream::Handle used by
/// QuicProxyClientSocket. A successful write_stream_data accepts the whole
/// body.
pub trait QUICClientStream {
    fn set_priority(&self, priority: Priority) -> i32;
    fn is_open(&self) -> bool;
    fn has_bytes_to_read(&self) -> bool;
    fn write_headers(&self, headers: HttpHeaderBlock, fin: bool) -> i32;
    /// `(Some(headers), OK)`, or `(None, rv)` with a negative rv. The callback
    /// receives the same pair.
    fn read_initial_headers(&self, callback: HeadersCallback) -> (Option<HttpHeaderBlock>, i32);
    /// `> 0` bytes, 0 at the end of the body, or a NetError.
    fn read_body(&self, buffer: IOBuffer, callback: CompletionOnceCallback) -> i32;
    fn cancel_read_body(&self);
    fn write_stream_data(&self, data: IOBuffer, fin: bool, callback: CompletionOnceCallback)
        -> i32;
    fn close_write(&self) -> i32;
    /// Drops the outstanding callbacks without running them.
    fn close(&self);
    fn local_addr(&self) -> Option<SocketAddr>;
    fn remote_addr(&self) -> Option<SocketAddr>;
}

/// Session creates one SpdyStreamRequest for each HTTP/2 proxy tunnel.
pub trait Session {
    fn new_stream_request(&self) -> Rc<dyn StreamRequest>;
}

pub trait StreamRequest {
    fn start_request(&self, priority: Priority, callback: CompletionOnceCallback) -> i32;
    fn cancel_request(&self);
    /// The stream of a completed request; `None` when there is none.
    fn release_stream(&self) -> Option<Rc<dyn ClientStream>>;
}
