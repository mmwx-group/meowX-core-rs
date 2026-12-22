// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_proxy_client_socket_io_test.go.

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use tokio::sync::oneshot;

use super::spdy_session_test::*;
use super::*;
use crate::internal::net::base::{
    AsyncStream, CompletionOnceCallback, IOBuffer, StreamSocket, ERR_ABORTED,
    ERR_CONNECTION_CLOSED, ERR_IO_PENDING, OK,
};
use crate::internal::net::spdy::{ClientStream, StreamDelegate};
use crate::internal::quiche::common::HttpHeaderBlock;

/// Awaitable bindings for wire tests. Observe the same delegate events as
/// CONNECT.
#[derive(Default)]
pub(super) struct TestStreamDelegate {
    pub(super) sent: RefCell<Option<oneshot::Sender<i32>>>,
    pub(super) received: RefCell<Option<oneshot::Sender<i32>>>,
}

fn notify(tx: &RefCell<Option<oneshot::Sender<i32>>>, rv: i32) {
    if let Some(tx) = tx.take() {
        let _ = tx.send(rv);
    }
}

impl StreamDelegate for TestStreamDelegate {
    fn on_headers_sent(&self) {
        notify(&self.sent, OK);
    }

    fn on_headers_received(&self, _: &HttpHeaderBlock) {
        notify(&self.received, OK);
    }

    fn on_close(&self, status: i32) {
        notify(&self.sent, status);
        notify(&self.received, status);
    }
}

/// Only the wire tests wait on a single stream. They run the same
/// asynchronous operations as the relay and await them outside the network
/// sequence.
pub(super) struct TestStream {
    socket: Rc<SpdyProxyClientSocket>,
    /// The socket refers to its delegate weakly.
    delegate: RefCell<Option<Rc<TestStreamDelegate>>>,
}

impl std::ops::Deref for TestStream {
    type Target = SpdyProxyClientSocket;
    fn deref(&self) -> &SpdyProxyClientSocket {
        &self.socket
    }
}

pub(super) type Operation = oneshot::Receiver<i32>;

/// The result of an operation. Close drops its callback: net.ErrClosed.
pub(super) async fn finish(op: Operation) -> i32 {
    within("operation", op).await.unwrap_or(ERR_ABORTED)
}

impl TestStream {
    pub(super) fn new(socket: Rc<SpdyProxyClientSocket>) -> TestStream {
        TestStream {
            socket,
            delegate: RefCell::new(None),
        }
    }

    /// The live stream.
    pub(super) fn stream(&self) -> Rc<Stream> {
        self.spdy_stream().expect("the stream has closed")
    }

    /// 0 once the stream has closed.
    pub(super) fn id(&self) -> u32 {
        self.spdy_stream()
            .map_or(0, |stream| stream.stream_id.get())
    }

    pub(super) fn start(
        &self,
        start: impl FnOnce(&SpdyProxyClientSocket, CompletionOnceCallback) -> i32,
    ) -> Operation {
        let (tx, rx) = oneshot::channel();
        if self.disconnected.get() {
            return rx;
        }
        // Either the callback or a synchronous result completes the
        // operation, never both. Only the callback keeps the channel open.
        let tx = Rc::new(RefCell::new(Some(tx)));
        let callback_tx = tx.clone();
        let rv = start(self, Box::new(move |rv| notify(&callback_tx, rv)));
        if rv != ERR_IO_PENDING {
            notify(&tx, rv);
        }
        rx
    }

    pub(super) async fn send_request_headers_and_wait(
        &self,
        headers: HttpHeaderBlock,
        end_stream: bool,
    ) -> i32 {
        let (tx, rx) = oneshot::channel();
        self.observe(TestStreamDelegate {
            sent: RefCell::new(Some(tx)),
            received: RefCell::new(None),
        });
        let rv = self.send_request_headers(headers, end_stream);
        if rv != ERR_IO_PENDING {
            return rv;
        }
        within("request headers", rx).await.unwrap()
    }

    pub(super) fn observe(&self, delegate: TestStreamDelegate) {
        let delegate = Rc::new(delegate);
        let weak: Weak<dyn StreamDelegate> = Rc::downgrade(&delegate) as Weak<dyn StreamDelegate>;
        self.set_delegate(Some(weak));
        self.delegate.replace(Some(delegate));
    }

    pub(super) async fn read_response(&self) -> Result<HttpHeaderBlock, i32> {
        if self.response.borrow().is_none() {
            // checkStream
            if self.is_closed() {
                let err = self.err.get();
                return Err(if err != OK {
                    err
                } else {
                    ERR_CONNECTION_CLOSED
                });
            }
            let (tx, rx) = oneshot::channel();
            self.observe(TestStreamDelegate {
                sent: RefCell::new(None),
                received: RefCell::new(Some(tx)),
            });
            let rv = within("response headers", rx).await.unwrap();
            if rv != OK {
                return Err(rv);
            }
        }
        Ok(self.response.borrow().clone().unwrap())
    }

    /// Up to `size` bytes; none at the end of the stream.
    pub(super) async fn read(&self, size: usize) -> Result<Vec<u8>, i32> {
        let buf = IOBuffer::new(size);
        let rv = finish(self.start(|c, done| c.read_async(buf.clone(), done))).await;
        if rv < 0 {
            return Err(rv);
        }
        Ok(buf.slice(..rv as usize).to_vec())
    }

    /// Go: io.ReadFull.
    pub(super) async fn read_full(&self, size: usize) -> Vec<u8> {
        let mut data = Vec::new();
        while data.len() < size {
            let b = self.read(size - data.len()).await.unwrap();
            assert!(!b.is_empty(), "unexpected EOF after {data:?}");
            data.extend(b);
        }
        data
    }

    /// Go: io.ReadAll.
    pub(super) async fn read_all(&self) -> Result<Vec<u8>, i32> {
        let mut data = Vec::new();
        loop {
            let b = self.read(4096).await?;
            if b.is_empty() {
                return Ok(data);
            }
            data.extend(b);
        }
    }

    pub(super) async fn write(&self, b: &[u8]) -> i32 {
        let buf = IOBuffer::from_slice(b);
        finish(self.start(|c, done| c.write_async(buf, done))).await
    }

    pub(super) async fn close_write(&self) -> i32 {
        finish(self.start(|c, done| c.close_write_async(done))).await
    }

    pub(super) fn close(&self) {
        StreamSocket::close(&*self.socket);
    }
}
