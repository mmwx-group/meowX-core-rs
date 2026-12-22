// Rust translation of internal/net/http3/quic_chromium_client_stream_io_test.go (naiveproxy-go e610e492).
//
// Go tests run beside the connection sequence and wait outside it. Here the
// test body shares its thread, so it calls the sequence directly and awaits
// completions. An i32 result is a byte count (0 at EOF) or a NetError.

use std::cell::{Cell, RefCell};
use std::ops::Deref;
use std::rc::Rc;
use std::time::Duration;

use tokio::sync::oneshot;

use super::*;
use crate::internal::net::base::{CompletionOnceCallback, IOBuffer, ERR_ABORTED, ERR_IO_PENDING, ERR_TIMED_OUT, OK};
use crate::internal::net::spdy::{HeadersCallback, Priority, QUICClientStream};
use crate::internal::quiche::common::HttpHeaderBlock;

type HeaderResult = (Option<HttpHeaderBlock>, i32);

pub(super) struct TestStream {
    pub(super) stream: Rc<Stream>,
    pub(super) headers: RefCell<Option<oneshot::Receiver<HeaderResult>>>,
    closed: Cell<bool>,
}

impl Deref for TestStream {
    type Target = Stream;
    fn deref(&self) -> &Stream {
        &self.stream
    }
}

impl TestStream {
    pub(super) fn new(stream: Rc<Stream>) -> TestStream {
        TestStream { stream, headers: RefCell::default(), closed: Cell::default() }
    }

    pub(super) fn id(&self) -> u64 {
        self.raw.id()
    }

    pub(super) fn is_open(&self) -> bool {
        self.stream.is_open()
    }

    pub(super) fn set_priority(&self, priority: Priority) -> i32 {
        self.stream.set_priority(priority)
    }

    pub(super) fn send_request_headers(&self, headers: HttpHeaderBlock, fin: bool) -> i32 {
        self.stream.write_headers(headers, fin)
    }

    /// Issue exactly one ReadInitialHeaders, including in tests that send
    /// early data before waiting for the response.
    pub(super) fn start_headers(&self) -> i32 {
        let (tx, rx) = oneshot::channel();
        self.headers.replace(Some(rx));
        let tx = Rc::new(Cell::new(Some(tx)));
        let sent = tx.clone();
        let complete: HeadersCallback = Box::new(move |response, rv| {
            let _ = sent.take().unwrap().send((response, rv));
        });
        let (response, rv) = self.stream.read_initial_headers(complete);
        if rv != ERR_IO_PENDING {
            let (tx, rx) = oneshot::channel();
            let _ = tx.send((response, rv));
            self.headers.replace(Some(rx));
        }
        rv
    }

    /// Closes the stream if the response is late, as a context deadline does in Go.
    pub(super) async fn read_response(&self, limit: Duration) -> Result<HttpHeaderBlock, i32> {
        if self.headers.borrow().is_none() {
            self.start_headers();
        }
        if self.closed.get() {
            return Err(ERR_ABORTED);
        }
        let headers = self.headers.take().unwrap();
        match tokio::time::timeout(limit, headers).await {
            Err(_) => {
                self.close();
                self.headers.replace(Some(oneshot::channel().1));
                Err(ERR_TIMED_OUT)
            }
            // Close drops the callback.
            Ok(Err(_)) => Err(ERR_ABORTED),
            Ok(Ok((Some(response), OK))) => Ok(response),
            Ok(Ok((_, rv))) => Err(rv),
        }
    }

    async fn wait(&self, start: impl FnOnce(CompletionOnceCallback) -> i32) -> i32 {
        if self.closed.get() {
            return ERR_ABORTED;
        }
        let (tx, rx) = oneshot::channel();
        let rv = start(Box::new(move |rv| {
            let _ = tx.send(rv);
        }));
        if rv != ERR_IO_PENDING {
            return rv;
        }
        match tokio::time::timeout(Duration::from_secs(15), rx).await {
            Ok(rv) => rv.unwrap_or(ERR_ABORTED),
            Err(_) => {
                self.close();
                ERR_TIMED_OUT
            }
        }
    }

    /// Reads at most `max` bytes. The result is empty at EOF.
    pub(super) async fn read(&self, max: usize) -> Result<Vec<u8>, i32> {
        let buffer = IOBuffer::new(max);
        let rv = self.wait(|done| self.stream.read_body(buffer.clone(), done)).await;
        if rv < 0 {
            return Err(rv);
        }
        Ok(buffer.with(|data| data[..rv as usize].to_vec()))
    }

    /// io.ReadFull
    pub(super) async fn read_full(&self, n: usize) -> Result<Vec<u8>, i32> {
        let mut out = Vec::new();
        while out.len() < n {
            let data = self.read(n - out.len()).await?;
            assert!(!data.is_empty(), "stream {}: EOF after {} of {n} bytes", self.id(), out.len());
            out.extend(data);
        }
        Ok(out)
    }

    /// io.ReadAll
    pub(super) async fn read_all(&self) -> Result<Vec<u8>, i32> {
        let mut out = Vec::new();
        loop {
            let data = self.read(64 << 10).await?;
            if data.is_empty() {
                return Ok(out);
            }
            out.extend(data);
        }
    }

    pub(super) async fn write(&self, data: &[u8]) -> i32 {
        self.wait(|done| self.stream.write_stream_data(IOBuffer::from_slice(data), false, done)).await
    }

    pub(super) fn close_write(&self) -> i32 {
        self.stream.close_write()
    }

    pub(super) fn close(&self) {
        if !self.closed.replace(true) {
            QUICClientStream::close(&*self.stream);
        }
    }
}
