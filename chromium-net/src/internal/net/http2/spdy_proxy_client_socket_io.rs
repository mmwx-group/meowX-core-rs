// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::net::SocketAddr;
use std::rc::Weak;

use super::*;
use crate::internal::net::base::{
    AsyncStream, CompletionOnceCallback, IOBuffer, NetError, StreamSocket, ERR_ABORTED,
    ERR_CONNECTION_CLOSED, ERR_CONNECTION_RESET, ERR_IO_PENDING, OK,
};
use crate::internal::net::spdy::{self, Priority};
use crate::internal::quiche::common::HttpHeaderBlock;

/// Go: ErrResponseComplete, joined to the error. Marks a failed upload whose
/// response can still be read.
const RESPONSE_COMPLETE_OFFSET: i32 = -1_000_000;

pub fn with_response_complete(err: NetError) -> NetError {
    err + RESPONSE_COMPLETE_OFFSET
}

/// The underlying error when `rv` carries the mark.
pub fn response_complete(rv: i32) -> Option<NetError> {
    (rv <= RESPONSE_COMPLETE_OFFSET).then(|| rv - RESPONSE_COMPLETE_OFFSET)
}

impl SpdyProxyClientSocket {
    fn check_stream(&self) -> i32 {
        if self.spdy_stream().is_some() {
            return OK;
        }
        if self.err.get() != OK {
            return self.err.get();
        }
        ERR_CONNECTION_CLOSED
    }

    pub(super) fn upload_error(&self, err: NetError) -> NetError {
        // The automatic FIN may still be in flight, or OnClose may already
        // have detached the stream. In both cases the socket retains the DATA.
        if err != OK
            && !self.disconnected.get()
            && self.err.get() == OK
            && self.response.borrow().is_some()
            && (self.end_stream_state.get() == EndStreamState::EndStreamSent
                || self.spdy_stream().is_none())
        {
            return with_response_complete(err);
        }
        err
    }

    pub(super) fn write_error(&self) -> NetError {
        if self.disconnected.get() {
            // net.ErrClosed
            return ERR_ABORTED;
        }
        if self.err.get() != OK {
            return self.err.get();
        }
        // io.ErrClosedPipe
        ERR_CONNECTION_RESET
    }
}

impl spdy::ClientStream for SpdyProxyClientSocket {
    fn set_delegate(&self, delegate: Option<Weak<dyn spdy::StreamDelegate>>) {
        self.header_delegate.replace(delegate);
    }

    /// OnIOComplete in the CONNECT state machine invokes only the pending read
    /// when a Fast Open response fails. Its callback can disconnect the socket.
    fn fail_pending_read(&self, status: i32) {
        let callback = self.read_callback.take();
        if let Some(callback) = callback {
            self.user_buffer.replace(None);
            callback(status);
        }
    }

    fn set_priority(&self, priority: Priority) -> i32 {
        let rv = self.check_stream();
        if rv != OK {
            return rv;
        }
        if let Some(stream) = self.spdy_stream() {
            stream.set_priority(priority);
        }
        OK
    }

    fn send_request_headers(&self, headers: HttpHeaderBlock, end_stream: bool) -> i32 {
        let Some(stream) = self.spdy_stream() else {
            return self.check_stream();
        };
        let status = if end_stream {
            SpdySendStatus::NoMoreDataToSend
        } else {
            SpdySendStatus::MoreDataToSend
        };
        stream.send_request_headers(headers, status)
    }

    fn is_closed(&self) -> bool {
        self.spdy_stream().is_none()
    }

    fn is_open(&self) -> bool {
        self.spdy_stream().is_some_and(|stream| stream.is_open())
    }

    fn read_buffer_empty(&self) -> bool {
        self.read_buffer_queue.is_empty()
    }
}

impl AsyncStream for SpdyProxyClientSocket {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.do_read_async(buf, callback)
    }

    /// A failure is reported as `with_response_complete(err)` when the
    /// response is intact and only the upload has to stop.
    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.do_write_async(buf, callback)
    }

    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        let stream = self.spdy_stream();
        if self.fin_complete.get() || stream.as_ref().is_some_and(|st| st.is_locally_closed()) {
            return OK;
        }
        if stream.is_none() {
            return self.write_error();
        }
        self.fin_callback.replace(Some(callback));
        self.maybe_send_end_stream();
        ERR_IO_PENDING
    }
}

impl StreamSocket for SpdyProxyClientSocket {
    fn close(&self) {
        if !self.disconnected.get() {
            self.disconnect();
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }
}
