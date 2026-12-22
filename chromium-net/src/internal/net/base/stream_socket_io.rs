// Rust host binding for net/socket/stream_socket.h in NaiveProxy v154.0.8037.49-5
// (counterpart of naiveproxy-go e610e492 internal/net/base/stream_socket_io.go).
// Protocol sockets consume synchronous results inline. Only ERR_IO_PENDING
// arms a completion.
//
// The Go binding hands a blocking net.Conn to a goroutine per operation.
// Here the host stream is a tokio AsyncRead + AsyncWrite that is polled on
// the client's network sequence itself: once when the operation starts, and
// again from a posted task each time the host wakes it.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::rc::{Rc, Weak};
use std::task::{Context, Poll};

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use super::*;
use crate::internal::base::{HostWaker, OnceClosure, SingleThreadTaskRunner};

/// net::CompletionOnceCallback. The argument is a byte count (`>= 0`) or a
/// NetError (`< 0`).
pub type CompletionOnceCallback = Box<dyn FnOnce(i32)>;

/// Results are Chromium's: `>= 0` is a byte count available now (a read of
/// 0 is EOF), ERR_IO_PENDING retains the callback, any other negative value
/// is an error and the callback is dropped.
pub trait AsyncStream {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32;
    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32;
    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32;
}

/// StreamSocket is the nonblocking transport owned by a protocol socket.
/// Only the host adapter and the application endpoint expose blocking I/O.
///
/// Close drops any outstanding callback without running it.
///
/// The Go code probes for IsConnected, IsConnectedAndIdle and
/// ObserveIdleTransport with type assertions. Here they are methods whose
/// defaults are the answers for a socket that does not implement them.
pub trait StreamSocket: AsyncStream {
    fn close(&self);
    fn local_addr(&self) -> Option<SocketAddr>;
    fn remote_addr(&self) -> Option<SocketAddr>;
    fn is_connected(&self) -> bool {
        false
    }
    fn is_connected_and_idle(&self) -> bool {
        false
    }
    fn observe_idle_transport(&self) {}
}

/// What the host hands over for a connection: any tokio stream. It is Send
/// so that the host can pass it on to its own TLS implementation.
pub trait HostIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> HostIo for T {}

/// A host net.Conn may be another proxy with no pollable file descriptor.
pub struct HostConn {
    pub io: Box<dyn HostIo>,
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: Option<SocketAddr>,
}

impl HostConn {
    pub fn new(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> HostConn {
        HostConn { io: Box::new(io), local_addr: None, remote_addr: None }
    }
}

struct PendingRead {
    /// None for ReadIfReady, which retains only a callback.
    buf: Option<IOBuffer>,
    callback: CompletionOnceCallback,
}

#[derive(Clone, Copy, PartialEq)]
enum WriteStage {
    Writing,
    Flushing,
    ShuttingDown,
}

struct PendingWrite {
    buf: IOBuffer,
    written: usize,
    stage: WriteStage,
    callback: Option<CompletionOnceCallback>,
}

#[derive(PartialEq)]
enum Probe {
    Closed,
    Idle,
    Readable,
}

/// HostStream adapts a host stream to the callback interface. A write
/// completes only when the whole buffer has been accepted and flushed, as
/// net.Conn.Write does in the Go binding.
pub struct HostStream {
    runner: Rc<SingleThreadTaskRunner>,
    conn: RefCell<Option<Box<dyn HostIo>>>,
    local_addr: Option<SocketAddr>,
    remote_addr: Option<SocketAddr>,
    read_waker: RefCell<Option<HostWaker>>,
    write_waker: RefCell<Option<HostWaker>>,
    pending_read: RefCell<Option<PendingRead>>,
    pending_write: RefCell<Option<PendingWrite>>,
    /// A byte taken off the host stream by a connectivity probe. A generic
    /// stream cannot be peeked, so the probe reads and the next Read
    /// returns it first.
    read_ahead: RefCell<Vec<u8>>,
    /// EOF (0) or the error that ended the read side.
    read_result: Cell<Option<i32>>,
}

fn map_host_error(err: &std::io::Error) -> i32 {
    let rv = map_system_error(err);
    if rv >= 0 || rv == ERR_IO_PENDING {
        return ERR_UNEXPECTED;
    }
    rv
}

impl HostStream {
    pub fn new(conn: HostConn, runner: &Rc<SingleThreadTaskRunner>) -> Rc<HostStream> {
        Rc::new_cyclic(|weak: &Weak<HostStream>| {
            let (r, w) = (weak.clone(), weak.clone());
            let read_waker = runner.new_host_waker(Rc::new(move || {
                if let Some(s) = r.upgrade() {
                    s.on_read_ready();
                }
            }));
            let write_waker = runner.new_host_waker(Rc::new(move || {
                if let Some(s) = w.upgrade() {
                    s.on_write_ready();
                }
            }));
            HostStream {
                runner: runner.clone(),
                conn: RefCell::new(Some(conn.io)),
                local_addr: conn.local_addr,
                remote_addr: conn.remote_addr,
                read_waker: RefCell::new(Some(read_waker)),
                write_waker: RefCell::new(Some(write_waker)),
                pending_read: RefCell::new(None),
                pending_write: RefCell::new(None),
                read_ahead: RefCell::new(Vec::new()),
                read_result: Cell::new(None),
            }
        })
    }

    pub fn runner(&self) -> &Rc<SingleThreadTaskRunner> {
        &self.runner
    }

    /// Takes the host stream back, as when a TLS handshake is about to wrap
    /// it. Outstanding operations are dropped as in Close.
    pub fn detach(&self) -> Option<HostConn> {
        let io = self.conn.borrow_mut().take();
        self.close();
        io.map(|io| HostConn { io, local_addr: self.local_addr, remote_addr: self.remote_addr })
    }

    fn poll_read(&self, mut dst: &mut [u8]) -> Poll<i32> {
        self.poll_read_buf(&mut dst)
    }

    fn poll_read_buf(&self, dst: &mut impl BufMut) -> Poll<i32> {
        if !dst.has_remaining_mut() {
            return Poll::Ready(0);
        }
        {
            let mut ahead = self.read_ahead.borrow_mut();
            if !ahead.is_empty() {
                let n = ahead.len().min(dst.remaining_mut());
                dst.put_slice(&ahead[..n]);
                ahead.drain(..n);
                return Poll::Ready(n as i32);
            }
        }
        if let Some(rv) = self.read_result.get() {
            return Poll::Ready(rv);
        }
        let mut conn = self.conn.borrow_mut();
        let Some(conn) = conn.as_mut() else {
            return Poll::Ready(ERR_SOCKET_NOT_CONNECTED);
        };
        let Some(waker) = self.read_waker.borrow().as_ref().map(|w| w.waker().clone()) else {
            return Poll::Ready(ERR_SOCKET_NOT_CONNECTED);
        };
        let mut cx = Context::from_waker(&waker);
        let read = pin!(conn.read_buf(dst));
        match read.poll(&mut cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => {
                if n == 0 {
                    self.read_result.set(Some(0));
                }
                Poll::Ready(n as i32)
            }
            Poll::Ready(Err(err)) => {
                let rv = map_host_error(&err);
                self.read_result.set(Some(rv));
                Poll::Ready(rv)
            }
        }
    }

    fn poll_write(&self, p: &mut PendingWrite) -> Poll<i32> {
        let mut conn = self.conn.borrow_mut();
        let Some(conn) = conn.as_mut() else {
            return Poll::Ready(ERR_SOCKET_NOT_CONNECTED);
        };
        let Some(waker) = self.write_waker.borrow().as_ref().map(|w| w.waker().clone()) else {
            return Poll::Ready(ERR_SOCKET_NOT_CONNECTED);
        };
        let mut cx = Context::from_waker(&waker);
        loop {
            match p.stage {
                WriteStage::Writing => {
                    if p.written == p.buf.len() {
                        p.stage = WriteStage::Flushing;
                        continue;
                    }
                    let written = p.written;
                    match p.buf.with(|data| Pin::new(&mut *conn).poll_write(&mut cx, &data[written..])) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => return Poll::Ready(ERR_CONNECTION_CLOSED),
                        Poll::Ready(Ok(n)) => p.written += n,
                        Poll::Ready(Err(err)) => return Poll::Ready(map_host_error(&err)),
                    }
                }
                WriteStage::Flushing => {
                    return match Pin::new(&mut *conn).poll_flush(&mut cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(())) => Poll::Ready(p.written as i32),
                        Poll::Ready(Err(err)) => Poll::Ready(map_host_error(&err)),
                    };
                }
                WriteStage::ShuttingDown => {
                    return match Pin::new(&mut *conn).poll_shutdown(&mut cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(())) => Poll::Ready(OK),
                        Poll::Ready(Err(err)) => Poll::Ready(map_host_error(&err)),
                    };
                }
            }
        }
    }

    fn start_write(&self, buf: IOBuffer, stage: WriteStage, callback: impl FnOnce() -> CompletionOnceCallback) -> i32 {
        if self.pending_write.borrow().is_some() {
            return ERR_UNEXPECTED;
        }
        let mut p = PendingWrite { buf, written: 0, stage, callback: None };
        match self.poll_write(&mut p) {
            Poll::Ready(rv) => rv,
            Poll::Pending => {
                p.callback = Some(callback());
                *self.pending_write.borrow_mut() = Some(p);
                ERR_IO_PENDING
            }
        }
    }

    fn on_read_ready(&self) {
        let Some(pending) = self.pending_read.borrow_mut().take() else {
            return;
        };
        let Some(buf) = pending.buf else {
            // ReadIfReady: the caller reads again and learns the result.
            (pending.callback)(OK);
            return;
        };
        match buf.with_mut(|dst| self.poll_read(dst)) {
            Poll::Pending => {
                *self.pending_read.borrow_mut() = Some(PendingRead { buf: Some(buf), callback: pending.callback });
            }
            Poll::Ready(rv) => (pending.callback)(rv),
        }
    }

    fn on_write_ready(&self) {
        let Some(mut pending) = self.pending_write.borrow_mut().take() else {
            return;
        };
        match self.poll_write(&mut pending) {
            Poll::Pending => *self.pending_write.borrow_mut() = Some(pending),
            Poll::Ready(rv) => {
                let callback = pending.callback.take();
                drop(pending); // The callback may want the storage of the buffer back.
                if let Some(callback) = callback {
                    callback(rv);
                }
            }
        }
    }

    /// ReadIfReady is Read, except that ERR_IO_PENDING retains only the
    /// callback: it runs with OK once another attempt is worthwhile.
    pub fn read_if_ready(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.pending_read.borrow().is_some() {
            return ERR_UNEXPECTED;
        }
        match buf.with_mut(|dst| self.poll_read(dst)) {
            Poll::Ready(rv) => rv,
            Poll::Pending => {
                *self.pending_read.borrow_mut() = Some(PendingRead { buf: None, callback });
                ERR_IO_PENDING
            }
        }
    }

    /// ReadIfReady of up to `max` bytes to the end of `out`, which spares the caller
    /// clearing the space first. It asks for the callback only if it has to wait.
    pub fn read_if_ready_append(
        &self,
        out: &mut Vec<u8>,
        max: usize,
        callback: &dyn Fn() -> CompletionOnceCallback,
    ) -> i32 {
        if self.pending_read.borrow().is_some() {
            return ERR_UNEXPECTED;
        }
        match self.poll_read_buf(&mut out.limit(max)) {
            Poll::Ready(rv) => rv,
            Poll::Pending => {
                *self.pending_read.borrow_mut() = Some(PendingRead { buf: None, callback: callback() });
                ERR_IO_PENDING
            }
        }
    }

    /// `write_async` that asks for the callback only if it has to wait.
    pub fn write_async_lazy(&self, buf: IOBuffer, callback: &dyn Fn() -> CompletionOnceCallback) -> i32 {
        self.start_write(buf, WriteStage::Writing, callback)
    }

    pub fn cancel_read_if_ready(&self) -> i32 {
        let pending = self.pending_read.borrow_mut().take();
        drop(pending);
        OK
    }

    // TCPSocket::IsConnected and IsConnectedAndIdle peek at the receive
    // queue. A host stream is read instead, and the byte kept for the next
    // Read.
    fn probe(&self) -> Probe {
        if self.conn.borrow().is_none() {
            return Probe::Closed;
        }
        if !self.read_ahead.borrow().is_empty() {
            return Probe::Readable;
        }
        if self.read_result.get().is_some() {
            return Probe::Closed;
        }
        // An outstanding read has found nothing and holds the read waker.
        if self.pending_read.borrow().is_some() {
            return Probe::Idle;
        }
        let mut byte = [0u8; 1];
        match self.poll_read(&mut byte) {
            Poll::Pending => Probe::Idle,
            Poll::Ready(n) if n > 0 => {
                self.read_ahead.borrow_mut().push(byte[0]);
                Probe::Readable
            }
            Poll::Ready(_) => Probe::Closed,
        }
    }
}

impl AsyncStream for HostStream {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.pending_read.borrow().is_some() {
            return ERR_UNEXPECTED;
        }
        match buf.with_mut(|dst| self.poll_read(dst)) {
            Poll::Ready(rv) => rv,
            Poll::Pending => {
                *self.pending_read.borrow_mut() = Some(PendingRead { buf: Some(buf), callback });
                ERR_IO_PENDING
            }
        }
    }

    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.start_write(buf, WriteStage::Writing, || callback)
    }

    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        self.start_write(IOBuffer::default(), WriteStage::ShuttingDown, || callback)
    }
}

impl StreamSocket for HostStream {
    fn close(&self) {
        // Release everything only after the cells are no longer borrowed:
        // dropping a callback may drop the owner of this stream.
        let conn = self.conn.borrow_mut().take();
        let read = self.pending_read.borrow_mut().take();
        let write = self.pending_write.borrow_mut().take();
        let read_waker = self.read_waker.borrow_mut().take();
        let write_waker = self.write_waker.borrow_mut().take();
        drop((read, write, read_waker, write_waker));
        drop(conn);
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }

    fn is_connected(&self) -> bool {
        self.probe() != Probe::Closed
    }

    fn is_connected_and_idle(&self) -> bool {
        self.probe() == Probe::Idle
    }
}

/// CloseHost releases a socket supplied by the host dialer. Dropping a
/// tokio stream does not block, so unlike the Go binding it happens at once;
/// only the continuation is posted to the client's network sequence.
pub fn close_host<T>(runner: Option<&Rc<SingleThreadTaskRunner>>, conn: T, done: Option<OnceClosure>) -> i32 {
    drop(conn);
    let Some(runner) = runner else {
        return OK;
    };
    if let Some(done) = done {
        runner.post_task(done);
    }
    ERR_IO_PENDING
}
