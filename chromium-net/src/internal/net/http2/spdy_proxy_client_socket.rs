// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{
    CompletionOnceCallback, IOBuffer, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_IO_PENDING,
    ERR_SOCKET_NOT_CONNECTED, OK,
};
use crate::internal::net::spdy::{self, Buffer, ReadQueue};
use crate::internal::quiche::common::HttpHeaderBlock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum EndStreamState {
    None = 0,
    EndStreamReceived = 1,
    EndStreamSent = 2,
}

/// The CONNECT state machine in net/http receives the header callbacks.
/// DATA and END_STREAM stay with this delegate after the stream detaches.
///
/// Go stores it inline in its Stream. Here it is the handle that a
/// StreamRequest releases; dropping it disconnects, as its destructor does.
pub struct SpdyProxyClientSocket {
    session: Weak<Session>,
    spdy_stream: RefCell<Option<Weak<Stream>>>,
    pub(super) header_delegate: RefCell<Option<Weak<dyn spdy::StreamDelegate>>>,
    pub(super) disconnected: Cell<bool>,
    pub(super) headers_sent: Cell<bool>,
    pub(super) response: RefCell<Option<HttpHeaderBlock>>,
    pub(super) read_buffer_queue: ReadQueue,
    pub(super) user_buffer: RefCell<Option<IOBuffer>>,
    pub(super) read_callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) write_callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) write_buffer_len: Cell<usize>,
    pub(super) end_stream_state: Cell<EndStreamState>,

    /// The Go relay can also initiate a half-close.
    pub(super) fin_callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) fin_complete: Cell<bool>,
    pub(super) err: Cell<i32>,

    /// The addresses stay available after the session is gone.
    pub(super) local_addr: Option<SocketAddr>,
    pub(super) remote_addr: Option<SocketAddr>,

    weak_self: Weak<SpdyProxyClientSocket>,
}

impl SpdyProxyClientSocket {
    pub(super) fn new(session: &Session, stream: &Rc<Stream>) -> Rc<SpdyProxyClientSocket> {
        let conn = session.conn();
        let c = Rc::new_cyclic(|weak| SpdyProxyClientSocket {
            session: session.weak_self(),
            spdy_stream: RefCell::new(Some(Rc::downgrade(stream))),
            header_delegate: RefCell::new(None),
            disconnected: Cell::new(false),
            headers_sent: Cell::new(false),
            response: RefCell::new(None),
            read_buffer_queue: ReadQueue::new(),
            user_buffer: RefCell::new(None),
            read_callback: RefCell::new(None),
            write_callback: RefCell::new(None),
            write_buffer_len: Cell::new(0),
            end_stream_state: Cell::new(EndStreamState::None),
            fin_callback: RefCell::new(None),
            fin_complete: Cell::new(false),
            err: Cell::new(OK),
            local_addr: conn.local_addr(),
            remote_addr: conn.remote_addr(),
            weak_self: weak.clone(),
        });
        stream.set_delegate(Rc::downgrade(&c));
        c
    }

    /// None once the stream has detached.
    pub(super) fn spdy_stream(&self) -> Option<Rc<Stream>> {
        self.spdy_stream.borrow().as_ref()?.upgrade()
    }

    fn header_delegate(&self) -> Option<Rc<dyn spdy::StreamDelegate>> {
        self.header_delegate.borrow().as_ref()?.upgrade()
    }

    /// Posts `task` unless the session is gone, or the socket by the time
    /// the task runs.
    fn post_task(&self, task: impl FnOnce(&SpdyProxyClientSocket) + 'static) {
        let Some(session) = self.session.upgrade() else {
            return;
        };
        let weak = self.weak_self.clone();
        session.runner.post_task(Box::new(move || {
            if let Some(c) = weak.upgrade() {
                task(&c);
            }
        }));
    }

    pub(super) fn disconnect(&self) {
        self.read_buffer_queue.clear();
        self.user_buffer.replace(None);
        // Dropping a callback may release its owner, so no cell is borrowed
        // meanwhile.
        let read_callback = self.read_callback.take();
        self.write_buffer_len.set(0);
        let write_callback = self.write_callback.take();
        let fin_callback = self.fin_callback.take();
        self.header_delegate.replace(None);
        self.disconnected.set(true);
        if let Some(stream) = self.spdy_stream() {
            stream.cancel(ERR_ABORTED);
        }
        drop((read_callback, write_callback, fin_callback));
    }

    pub(super) fn do_read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        let rv = self.read_if_ready(&buf, callback);
        if rv == ERR_IO_PENDING {
            self.user_buffer.replace(Some(buf));
        }
        rv
    }

    pub(super) fn read_if_ready(&self, buf: &IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.disconnected.get() {
            return ERR_SOCKET_NOT_CONNECTED;
        }
        if self.spdy_stream().is_none() && self.read_buffer_queue.is_empty() {
            return 0;
        }
        // A reply may already be buffered when OnHeadersSent reenters Read
        // through Fast Open. Deliver its headers before exposing any DATA.
        let mut result = 0;
        if self.headers_sent.get() || self.spdy_stream().is_none() {
            result = self.populate_user_read_buffer(buf);
            // A consume callback may tear down the session and disconnect us.
            if self.disconnected.get() {
                return ERR_CONNECTION_CLOSED;
            }
        }
        if result == 0 {
            self.read_callback.replace(Some(callback));
            return ERR_IO_PENDING;
        }
        result as i32
    }

    pub(super) fn cancel_read_if_ready(&self) {
        self.read_callback.replace(None);
    }

    fn populate_user_read_buffer(&self, data: &IOBuffer) -> usize {
        self.read_buffer_queue.dequeue(data)
    }

    pub(super) fn do_write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        let stream = match self.spdy_stream() {
            Some(stream)
                if !self.disconnected.get() && stream.io_state.get() != StreamState::Idle =>
            {
                stream
            }
            _ => return self.upload_error(ERR_SOCKET_NOT_CONNECTED),
        };
        if self.end_stream_state.get() == EndStreamState::EndStreamSent {
            return self.upload_error(ERR_CONNECTION_CLOSED);
        }
        if stream.is_locally_closed() {
            return self.write_error();
        }
        if buf.is_empty() {
            return 0;
        }
        let len = buf.len();
        stream.send_data(buf, SpdySendStatus::MoreDataToSend);
        self.write_callback.replace(Some(callback));
        self.write_buffer_len.set(len);
        ERR_IO_PENDING
    }

    pub(super) fn run_write_callback(&self, result: i32) {
        // OnClose can consume the callback before the posted task runs.
        let callback = self.write_callback.take();
        if let Some(callback) = callback {
            self.write_buffer_len.set(0);
            callback(result);
        }
        if self.disconnected.get() || self.spdy_stream().is_none() {
            return;
        }
        if self.end_stream_state.get() == EndStreamState::EndStreamReceived
            || self.fin_callback.borrow().is_some()
        {
            self.post_task(|c| c.maybe_send_end_stream());
        }
    }

    pub(super) fn on_headers_sent(&self) {
        // A blocking host write can finish after its reply was read. Deliver
        // callbacks in wire order, unless OnHeadersSent closed the socket.
        if let Some(d) = self.header_delegate() {
            d.on_headers_sent();
            if self.disconnected.get() || self.spdy_stream().is_none() {
                return;
            }
        }
        self.headers_sent.set(true);
        let response = self.response.borrow().clone();
        if let (Some(response), Some(d)) = (response, self.header_delegate()) {
            d.on_headers_received(&response);
            if !self.read_buffer_queue.is_empty()
                || self.end_stream_state.get() == EndStreamState::EndStreamReceived
            {
                self.complete_read();
            }
        }
        if self.end_stream_state.get() == EndStreamState::EndStreamReceived
            || self.fin_callback.borrow().is_some()
        {
            self.maybe_send_end_stream();
        }
    }

    pub(super) fn on_headers_received(&self, response_headers: HttpHeaderBlock) {
        self.response.replace(Some(response_headers.clone()));
        if self.headers_sent.get() {
            if let Some(d) = self.header_delegate() {
                d.on_headers_received(&response_headers);
            }
        }
    }

    /// `None` is the end-of-stream notification.
    pub(super) fn on_data_received(&self, buffer: Option<Rc<Buffer>>) {
        if let Some(buffer) = buffer {
            self.read_buffer_queue.enqueue(buffer);
        } else if self.end_stream_state.get() == EndStreamState::None {
            self.end_stream_state.set(EndStreamState::EndStreamReceived);
            if self.spdy_stream().is_some() {
                self.post_task(|c| c.maybe_send_end_stream());
            }
        }
        self.complete_read();
    }

    pub(super) fn complete_read(&self) {
        if self.read_callback.borrow().is_none() {
            return;
        }
        // Let OnClose report a FIN already in flight before delivering
        // EOF to a relay that may immediately disconnect the socket.
        if self.read_buffer_queue.is_empty() && self.fin_in_flight() {
            return;
        }
        let Some(callback) = self.read_callback.take() else {
            return;
        };
        let user_buffer = self.user_buffer.borrow().clone();
        match user_buffer {
            Some(user_buffer) => {
                let n = self.populate_user_read_buffer(&user_buffer);
                if self.disconnected.get() {
                    return;
                }
                self.user_buffer.replace(None);
                // Zero bytes is EOF.
                callback(n as i32);
            }
            None => callback(OK),
        }
    }

    pub(super) fn on_data_sent(&self) {
        if self.end_stream_state.get() == EndStreamState::EndStreamSent {
            self.fin_complete.set(true);
            let callback = self.fin_callback.take();
            if let Some(callback) = callback {
                callback(OK);
            }
            return;
        }
        let rv = self.write_buffer_len.get() as i32;
        // Unwind SpdyStream's write callback chain before resuming the relay.
        self.post_task(move |c| c.run_write_callback(rv));
    }

    /// SpdyProxyClientSocket::OnTrailers only emits a diagnostic.
    pub(super) fn on_trailers(&self, _: &HttpHeaderBlock) {}

    pub(super) fn on_close(&self, status: i32) {
        self.spdy_stream.replace(None);
        self.err.set(status);
        let write_callback = self.write_callback.take();
        self.write_buffer_len.set(0);

        let d = self.header_delegate();
        self.header_delegate.replace(None);
        if let Some(d) = d {
            d.on_close(if status == OK {
                ERR_CONNECTION_CLOSED
            } else {
                status
            });
        }
        // Report a failed local FIN before a pending EOF can close the relay.
        let callback = self.fin_callback.take();
        if let Some(callback) = callback {
            callback(self.write_error());
        }
        if self.read_callback.borrow().is_some() {
            self.on_data_received(None);
        }
        if let Some(write_callback) = write_callback {
            if !self.disconnected.get() {
                write_callback(self.upload_error(ERR_CONNECTION_CLOSED));
            }
        }
    }

    pub(super) fn maybe_send_end_stream(&self) {
        if self.end_stream_state.get() == EndStreamState::EndStreamSent {
            return;
        }
        let Some(stream) = self.spdy_stream() else {
            return;
        };
        if stream.is_locally_closed() || !self.headers_sent.get() {
            return;
        }
        if self.write_callback.borrow().is_some() || stream.pending_send_data.borrow().is_some() {
            return;
        }
        stream.send_data(IOBuffer::default(), SpdySendStatus::NoMoreDataToSend);
        self.end_stream_state.set(EndStreamState::EndStreamSent);
    }

    pub(super) fn fin_in_flight(&self) -> bool {
        let (Some(stream), Some(session)) = (self.spdy_stream(), self.session.upgrade()) else {
            return false;
        };
        let pending = stream.pending_send_data.borrow().is_some();
        pending
            && stream.pending_send_status.get() == SpdySendStatus::NoMoreDataToSend
            && session.is_in_flight_write_stream(&stream)
    }
}

impl Drop for SpdyProxyClientSocket {
    fn drop(&mut self) {
        if !self.disconnected.get() {
            self.disconnect();
        }
    }
}
