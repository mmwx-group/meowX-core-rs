// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust transport bindings for net/socket/socket_bio_adapter.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).
//
// The Go binding also supports a blocking net.Conn, which it hands to a
// goroutine per operation, and probes the transport for the optional
// interfaces with type assertions. Every transport is a HostStream here: it
// has all of them, and its completions already run on the network sequence.

use std::cell::RefCell;
use std::ops::Range;
use std::rc::Rc;

use super::*;
use crate::internal::boringssl::ssl::{self as bssl, Error};
use crate::internal::net::base::*;

/// More than one connection rarely holds on to its buffers at the same time.
const MAX_FREE_SOCKET_BUFFERS: usize = 4;

thread_local! {
    /// Go's freeSocketBuffers. Go clears them, because a buffer passed to a host may be
    /// reused by another one. That costs more than the copies in and out. Here a read
    /// appends to a buffer without contents, and a write shows the host only what the ring
    /// holds.
    static FREE_SOCKET_BUFFERS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Returns storage of DEFAULT_OPEN_SSL_BUFFER_SIZE without contents.
pub(super) fn acquire_read_buffer() -> Vec<u8> {
    let mut buf = FREE_SOCKET_BUFFERS.with_borrow_mut(Vec::pop).unwrap_or_default();
    buf.clear();
    buf.reserve_exact(DEFAULT_OPEN_SSL_BUFFER_SIZE);
    buf
}

/// Returns DEFAULT_OPEN_SSL_BUFFER_SIZE bytes with stale contents.
pub(super) fn acquire_write_buffer() -> Vec<u8> {
    let mut buf = FREE_SOCKET_BUFFERS.with_borrow_mut(Vec::pop).unwrap_or_default();
    buf.resize(DEFAULT_OPEN_SSL_BUFFER_SIZE, 0);
    buf
}

pub(super) fn release_socket_buffer(buf: Vec<u8>) {
    FREE_SOCKET_BUFFERS.with_borrow_mut(|free| {
        if free.len() < MAX_FREE_SOCKET_BUFFERS {
            free.push(buf);
        }
    });
}

/// The StreamSocket operations SocketBIOAdapter needs. ERR_IO_PENDING from
/// `read_if_ready` retains only the callback, which reports readiness with
/// OK. `write_async` owns its view of the buffer until it completes. Both
/// deliver callbacks asynchronously, only for pending operations.
pub(super) trait TransportSocket: StreamSocket {
    fn read_if_ready(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32;
    /// Rust only: `read_if_ready` of up to `max` bytes to the end of `out`. It asks for the
    /// callback only if it has to wait.
    fn read_if_ready_append(
        &self,
        out: &mut Vec<u8>,
        max: usize,
        callback: &dyn Fn() -> CompletionOnceCallback,
    ) -> i32 {
        let buf = IOBuffer::new(max);
        let rv = self.read_if_ready(buf.clone(), callback());
        buf.with(|buf| out.extend_from_slice(&buf[..max.min(rv.max(0) as usize)]));
        rv
    }
    /// Rust only: `write_async` that asks for the callback only if it has to wait.
    fn write_async_lazy(&self, buf: IOBuffer, callback: &dyn Fn() -> CompletionOnceCallback) -> i32 {
        self.write_async(buf, callback())
    }
    /// Whether Close leaves an accepted write to finish: the type assertion
    /// to asyncWriteSocket in Go. HostStream takes the place of a plain
    /// net.Conn and drops it.
    fn is_async_write_socket(&self) -> bool {
        false
    }
}

impl TransportSocket for HostStream {
    fn read_if_ready(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        HostStream::read_if_ready(self, buf, callback)
    }

    fn read_if_ready_append(
        &self,
        out: &mut Vec<u8>,
        max: usize,
        callback: &dyn Fn() -> CompletionOnceCallback,
    ) -> i32 {
        HostStream::read_if_ready_append(self, out, max, callback)
    }

    fn write_async_lazy(&self, buf: IOBuffer, callback: &dyn Fn() -> CompletionOnceCallback) -> i32 {
        HostStream::write_async_lazy(self, buf, callback)
    }
}

/// The BIO that BoringSSL holds. The adapter is shared with its socket.
pub(super) struct SocketBIO(pub(super) Rc<SocketBIOAdapter>);

impl bssl::Transport for SocketBIO {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        self.0.read(buf)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        self.0.write(buf)
    }

    fn read_append(&mut self, out: &mut Vec<u8>, max: usize) -> Result<usize, Error> {
        self.0.read_append(out, max)
    }

    fn write_storage(&mut self, storage: &mut Vec<u8>, range: Range<usize>) -> Option<usize> {
        self.0.write_storage(storage, range)
    }
}

impl SocketBIOAdapter {
    pub(super) fn is_connected(&self) -> bool {
        self.conn.as_ref().is_some_and(|conn| conn.is_connected())
    }

    pub(super) fn is_connected_and_idle(&self) -> bool {
        self.conn.as_ref().is_some_and(|conn| conn.is_connected_and_idle())
    }

    /// Appends up to `max` bytes to `out`.
    pub(super) fn transport_read_if_ready(&self, out: &mut Vec<u8>, max: usize) -> i32 {
        let Some(conn) = &self.conn else {
            return ERR_SOCKET_NOT_CONNECTED;
        };
        conn.read_if_ready_append(out, max, &|| {
            let a = self.weak_self.clone();
            Box::new(move |rv| {
                if let Some(a) = a.upgrade() {
                    a.on_socket_read_if_ready_complete(rv);
                }
            })
        })
    }

    /// write transfers only the contiguous prefix to the transport. The BIO
    /// owns the rest of the ring while this write is outstanding.
    pub(super) fn transport_write(&self, buf: IOBuffer) -> i32 {
        let Some(conn) = &self.conn else {
            return ERR_SOCKET_NOT_CONNECTED;
        };
        let size = buf.len();
        conn.write_async_lazy(buf, &|| {
            let a = self.weak_self.clone();
            Box::new(move |rv| {
                if let Some(a) = a.upgrade() {
                    a.on_socket_write_complete(size, rv);
                }
            })
        })
    }

    /// CloseWrite also waits on a non-full write ring. Draining it must not
    /// signal read readiness.
    pub(super) fn complete_close_write(&self, c: &Rc<SslClientSocketImpl>) {
        let rv = c.flush_close_write();
        if rv != ERR_IO_PENDING {
            c.do_write_callback(rv);
        }
    }
}
