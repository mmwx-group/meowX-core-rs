// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust host binding for net/socket/datagram_client_socket.h in NaiveProxy v154.0.8037.49-5
// (counterpart of the net.Conn that naiveproxy-go e610e492 hands to internal/quiche/quic/core).
//
// The Go binding gives a blocking net.Conn to one reader and one writer
// goroutine. Here the host socket is polled on the client's network sequence
// itself, once when an operation starts and again after the host wakes it.

use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

/// A connected datagram socket of the host. One call moves one datagram.
pub trait HostDatagram: Send {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>>;
    /// A datagram longer than `buf` is truncated to it.
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
}

pub struct HostDatagramConn {
    pub io: Box<dyn HostDatagram>,
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: Option<SocketAddr>,
}

/// The reader and the writer of one path share this socket. Closing it drops
/// the host socket, and fails the operations that are still waiting.
pub(super) struct DatagramSocket {
    io: RefCell<Option<Box<dyn HostDatagram>>>,
    pub(super) local_addr: Option<SocketAddr>,
    pub(super) remote_addr: Option<SocketAddr>,
    close_waker: RefCell<Option<Waker>>,
}

impl DatagramSocket {
    pub(super) fn new(conn: HostDatagramConn) -> Rc<DatagramSocket> {
        Rc::new(DatagramSocket {
            io: RefCell::new(Some(conn.io)),
            local_addr: conn.local_addr,
            remote_addr: conn.remote_addr,
            close_waker: RefCell::default(),
        })
    }

    pub(super) fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        let Some(io) = &mut *self.io.borrow_mut() else {
            return Poll::Ready(Err(closed_error()));
        };
        let result = io.poll_send(cx, packet);
        if result.is_pending() {
            *self.close_waker.borrow_mut() = Some(cx.waker().clone());
        }
        result
    }

    pub(super) fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        match &mut *self.io.borrow_mut() {
            Some(io) => io.poll_recv(cx, buf),
            None => Poll::Ready(Err(closed_error())),
        }
    }

    /// Idempotent, as closeOnce in Go.
    pub(super) fn close(&self) {
        let io = self.io.borrow_mut().take();
        drop(io);
        let waker = self.close_waker.borrow_mut().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.io.borrow().is_none()
    }
}

/// net.ErrClosed, which MapSystemError turns into ERR_ABORTED.
fn closed_error() -> io::Error {
    use crate::internal::net::base::{net_error_to_io_error, ERR_ABORTED};
    net_error_to_io_error(ERR_ABORTED)
}
