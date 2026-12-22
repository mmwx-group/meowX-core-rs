// Rust-only file: naiveproxy-go has a single TLS binding.
//
// `HostTls` is how the first phase of this port asks the host for a TLS
// connection. Here the translated state machine answers instead, so a
// `ClientContext` can run on it unchanged. A caller that can use
// `SslClientSocketImpl` itself should: this interface has no room for ECH
// retry configs or for the text of a handshake error.

use std::cell::RefCell;
use std::io;
use std::mem::ManuallyDrop;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{ready, Context, Poll, Waker};
use std::thread::{self, ThreadId};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;
use crate::internal::net::base::*;

impl HostTls for NativeClientContext {
    fn connect(&self, transport: HostConn, host_and_port: &HostPortPair, config: &SocketConfig) -> HostTlsFuture {
        let context = self.weak_self.upgrade().expect("NativeClientContext: not in an Rc");
        // SSLConnectJob fills these in. A ClientContext has none to give it.
        let mut config = config.clone();
        if context.should_advertise_trust_anchor_ids() {
            config.trust_anchor_ids = context.select_all_trust_anchor_ids();
        }
        // Dropping the future drops the socket and with it the transport.
        let socket = context.create_ssl_client_socket(transport, host_and_port.clone(), config);
        Box::pin(async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let mut rv = socket.connect(Box::new(move |rv| {
                let _ = tx.send(rv);
            }));
            if rv == ERR_IO_PENDING {
                rv = rx.await.unwrap_or(ERR_ABORTED);
            }
            if rv != OK {
                return Err(net_error_to_io_error(rv));
            }
            let (version, cipher_suite) = socket.with_tls(|tls| (tls.version(), tls.cipher_suite()));
            Ok(HostTlsConn {
                negotiated_protocol: socket.negotiated_protocol(),
                peer_application_settings: socket.peer_application_settings(),
                version,
                cipher_suite,
                conn: HostConn {
                    local_addr: socket.local_addr(),
                    remote_addr: socket.remote_addr(),
                    io: Box::new(NativeHostIo(ThreadBound::new(HostIoState { socket, write: Rc::default() }))),
                },
            })
        })
    }
}

/// A value of the network sequence behind an interface that asks for `Send`.
pub(super) struct ThreadBound<T> {
    thread: ThreadId,
    value: ManuallyDrop<T>,
}

// SAFETY: `get` and `drop` only touch the value on the thread that made it,
// and thread IDs are never reused.
unsafe impl<T> Send for ThreadBound<T> {}

impl<T> ThreadBound<T> {
    pub(super) fn new(value: T) -> ThreadBound<T> {
        ThreadBound { thread: thread::current().id(), value: ManuallyDrop::new(value) }
    }

    pub(super) fn get(&mut self) -> &mut T {
        assert!(self.thread == thread::current().id(), "TLS stream used off the network sequence");
        &mut self.value
    }
}

impl<T> Drop for ThreadBound<T> {
    fn drop(&mut self) {
        // Elsewhere the value leaks: its reference counts are not atomic.
        if self.thread == thread::current().id() {
            // SAFETY: the value is not used after this.
            unsafe { ManuallyDrop::drop(&mut self.value) };
        }
    }
}

#[derive(Default)]
struct WriteState {
    pending: bool,
    shutdown: bool,
    /// The error of a write that `poll_write` had already accepted.
    error: Option<NetError>,
    waker: Option<Waker>,
}

struct HostIoState {
    socket: Rc<SslClientSocketImpl>,
    write: Rc<RefCell<WriteState>>,
}

impl HostIoState {
    fn write_callback(&self) -> CompletionOnceCallback {
        let write = self.write.clone();
        Box::new(move |rv| {
            let waker = {
                let mut write = write.borrow_mut();
                write.pending = false;
                if rv < 0 {
                    write.error = Some(rv);
                }
                write.waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        })
    }

    /// Waits for the outstanding write.
    fn poll_pending_write(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut write = self.write.borrow_mut();
        if write.pending {
            write.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(match write.error {
            Some(rv) => Err(net_error_to_io_error(rv)),
            None => Ok(()),
        })
    }
}

struct NativeHostIo(ThreadBound<HostIoState>);

impl AsyncRead for NativeHostIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let state = self.0.get();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let data = IOBuffer::new(buf.remaining());
        // A second poll replaces the waker of the first one.
        state.socket.cancel_read_if_ready();
        let waker = cx.waker().clone();
        let rv = state.socket.read_if_ready(data.clone(), Box::new(move |_| waker.wake()));
        if rv == ERR_IO_PENDING {
            return Poll::Pending;
        }
        if rv < 0 {
            return Poll::Ready(Err(net_error_to_io_error(rv)));
        }
        data.slice(..rv as usize).with(|data| buf.put_slice(data));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NativeHostIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let state = self.0.get();
        ready!(state.poll_pending_write(cx))?;
        let rv = state.socket.write_async(IOBuffer::from_slice(data), state.write_callback());
        if rv == ERR_IO_PENDING {
            // The socket keeps the copy. The next call or a flush waits for it.
            state.write.borrow_mut().pending = true;
            return Poll::Ready(Ok(data.len()));
        }
        if rv < 0 {
            return Poll::Ready(Err(net_error_to_io_error(rv)));
        }
        Poll::Ready(Ok(rv as usize))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.get().poll_pending_write(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = self.0.get();
        ready!(state.poll_pending_write(cx))?;
        if state.write.borrow().shutdown {
            return Poll::Ready(Ok(()));
        }
        state.write.borrow_mut().shutdown = true;
        let rv = state.socket.close_write_async(state.write_callback());
        if rv == ERR_IO_PENDING {
            state.write.borrow_mut().pending = true;
            return state.poll_pending_write(cx);
        }
        if rv < 0 {
            return Poll::Ready(Err(net_error_to_io_error(rv)));
        }
        Poll::Ready(Ok(()))
    }
}
