// The application replaces NaiveConnection's accepted SOCKS socket. Keep
// its byte stream separate from NaivePaddingSocket and the proxy transport.
// Rust counterpart of naiveproxy-go e610e492 internal/net/tools/naive/client_socket.go:
// the blocking net.Conn becomes a tokio stream, so deadlines are left to the
// caller and every wait is a registered Waker.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;
use crate::internal::net::base::{net_error_to_io_error, NetError, ERR_ABORTED, ERR_IO_PENDING, OK};

/// net.ErrClosed. MapSystemError gives it the same code.
pub(super) const ERR_CLOSED: NetError = ERR_ABORTED;

/// One bounded application-to-proxy queue. Pull takes all bytes currently
/// available up to kBufferSize. Subsequent writes may accumulate during Push.
/// There is no flush delay and the producer's slice is never retained.
#[derive(Default)]
struct State {
    /// Resumptions of the network sequence.
    on_pull: Option<Waker>,
    on_push: Option<Waker>,
    on_close: Option<Waker>,
    /// The application's reader and writer.
    reader: Option<Waker>,
    writer: Option<Waker>,

    /// A pending server-to-application Push.
    incoming: Vec<u8>,
    incoming_pos: usize,
    out: Vec<u8>,
    /// A Pull has handed bytes to the server.
    writing: bool,
    fin_requested: bool,
    fin_sent: bool,
    fin_err: NetError,
    /// Terminal result. OK is EOF from the proxy.
    err: Option<NetError>,
}

impl State {
    fn wake_application(&mut self) -> [Option<Waker>; 2] {
        [self.reader.take(), self.writer.take()]
    }

    fn write_error(&self) -> Option<NetError> {
        match self.err {
            Some(OK) => Some(ERR_CLOSED),
            None if self.fin_requested => Some(ERR_CLOSED),
            err => err,
        }
    }
}

/// Run outside the lock. An application waker is arbitrary code.
fn wake(wakers: impl IntoIterator<Item = Option<Waker>>) {
    for waker in wakers.into_iter().flatten() {
        waker.wake();
    }
}

fn register(slot: &mut Option<Waker>, cx: &Context<'_>) {
    match slot {
        Some(w) if w.will_wake(cx.waker()) => {}
        _ => *slot = Some(cx.waker().clone()),
    }
}

/// The network sequence's half.
#[derive(Clone, Default)]
pub(super) struct ClientSocket {
    state: Arc<Mutex<State>>,
}

pub(super) enum Pulled {
    Data(Vec<u8>),
    /// CloseWrite drained every accepted application write.
    Fin,
    Err(NetError),
}

impl ClientSocket {
    pub(super) fn new(on_close: Waker) -> ClientSocket {
        let s = ClientSocket::default();
        s.lock().on_close = Some(on_close);
        s
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn disconnect(&self, err: NetError) {
        let wakers = {
            let mut s = self.lock();
            s.err = Some(err);
            (s.on_pull, s.on_push, s.on_close) = (None, None, None);
            s.incoming = Vec::new();
            s.incoming_pos = 0;
            s.out = Vec::new();
            s.wake_application()
        };
        wake(wakers);
    }

    /// Stop accepting uploads while the application drains the response.
    /// If Close already handed shutdown to this writer, it must finish it.
    pub(super) fn stop_writing(&self) -> bool {
        let mut s = self.lock();
        if s.err.is_some() {
            return false;
        }
        s.fin_requested = true;
        s.writing = false;
        s.out = Vec::new();
        true
    }

    /// A short application read keeps the current block and its flow-control
    /// credit pending. Only the last byte schedules the next upstream Pull.
    pub(super) fn push(&self, b: &[u8], resume: &Waker) -> i32 {
        let reader = {
            let mut s = self.lock();
            if let Some(err) = s.err {
                return if err == OK { ERR_CLOSED } else { err };
            }
            s.incoming.clear();
            s.incoming.extend_from_slice(b);
            s.incoming_pos = 0;
            s.on_push = Some(resume.clone());
            s.reader.take()
        };
        wake([reader]);
        ERR_IO_PENDING
    }

    /// pull transfers the entire buffer to the server-facing Push. Once the
    /// local side half-closes, drain all accepted bytes before sending the FIN.
    /// None is ERR_IO_PENDING.
    pub(super) fn pull(&self, resume: &Waker) -> Option<Pulled> {
        let (data, writer) = {
            let mut s = self.lock();
            s.writing = false;
            if s.out.is_empty() {
                if let Some(err) = s.err {
                    return Some(Pulled::Err(err));
                }
                if s.fin_requested {
                    return Some(Pulled::Fin);
                }
                s.on_pull = Some(resume.clone());
                return None;
            }
            s.writing = true;
            (std::mem::take(&mut s.out), s.writer.take())
        };
        wake([writer]);
        Some(Pulled::Data(data))
    }

    pub(super) fn finish_write(&self, err: NetError) {
        let writer = {
            let mut s = self.lock();
            s.fin_sent = true;
            s.fin_err = err;
            s.writer.take()
        };
        wake([writer]);
    }

    pub(super) fn application_side(&self, proxy_addr: Option<SocketAddr>) -> TunnelStream {
        TunnelStream { socket: self.clone(), proxy_addr }
    }
}

/// The application's half of a tunnel. Dropping it closes the tunnel. As
/// with a local TCP socket, bytes accepted before that still reach the
/// relay. The proxy owner and idle cleanup can always abort an outstanding
/// transport write.
pub struct TunnelStream {
    socket: ClientSocket,
    proxy_addr: Option<SocketAddr>,
}

impl TunnelStream {
    /// The address of the proxy that carries the tunnel.
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.proxy_addr
    }
}

impl std::fmt::Debug for TunnelStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelStream").field("proxy_addr", &self.proxy_addr).finish_non_exhaustive()
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let resume = {
            let mut s = self.socket.lock();
            match s.err {
                Some(OK) => return Poll::Ready(Ok(())),
                Some(err) => return Poll::Ready(Err(net_error_to_io_error(err))),
                None => {}
            }
            let available = s.incoming.len() - s.incoming_pos;
            if available == 0 {
                register(&mut s.reader, cx);
                return Poll::Pending;
            }
            let n = available.min(buf.remaining());
            buf.put_slice(&s.incoming[s.incoming_pos..s.incoming_pos + n]);
            s.incoming_pos += n;
            if n < available {
                return Poll::Ready(Ok(()));
            }
            s.incoming = Vec::new();
            s.incoming_pos = 0;
            s.on_push.take()
        };
        wake([resume]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        if b.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let (n, resume) = {
            let mut s = self.socket.lock();
            if let Some(err) = s.write_error() {
                return Poll::Ready(Err(net_error_to_io_error(err)));
            }
            let n = b.len().min(MAX_BUFFER_SIZE - s.out.len());
            if n == 0 {
                register(&mut s.writer, cx);
                return Poll::Pending;
            }
            s.out.extend_from_slice(&b[..n]);
            (n, s.on_pull.take())
        };
        wake([resume]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// CloseWrite.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let resume = {
            let mut s = self.socket.lock();
            if s.fin_sent {
                return Poll::Ready(match s.fin_err {
                    OK => Ok(()),
                    err => Err(net_error_to_io_error(err)),
                });
            }
            if let Some(err) = s.err {
                let err = if err == OK { ERR_CLOSED } else { err };
                return Poll::Ready(Err(net_error_to_io_error(err)));
            }
            s.fin_requested = true;
            register(&mut s.writer, cx);
            s.on_pull.take()
        };
        wake([resume]);
        Poll::Pending
    }
}

impl Drop for TunnelStream {
    fn drop(&mut self) {
        let wakers = {
            let mut s = self.socket.lock();
            if s.err.is_none() {
                s.err = Some(ERR_CLOSED);
                s.on_push = None;
                s.incoming = Vec::new();
                s.incoming_pos = 0;
            }
            if s.writing || !s.out.is_empty() {
                // The client-side Pull owns the remaining drain and disconnect.
                [None, None]
            } else {
                [s.on_close.take(), None]
            }
        };
        wake(wakers);
    }
}
