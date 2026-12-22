// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_packet_reader.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use super::*;
use crate::internal::base::{SingleThreadTaskRunner, TimeTicks};
use crate::internal::net::base::{map_system_error, ERR_MSG_TOO_BIG};

/// readBuffer in Go. A longer datagram fills the extra byte.
const READ_BUFFER_SIZE: usize = MAX_INCOMING_PACKET_SIZE + 1;

impl ChromiumPacketReader {
    /// Chromium can synchronously read a burst of datagrams before yielding.
    /// The host socket holds the datagrams of the burst until the sequence
    /// asks for them, and `wake` runs once it has one after a pending read.
    /// Without a runner nothing wakes the reader.
    pub(super) fn start_read_loop(&self, runner: Option<&Rc<SingleThreadTaskRunner>>, wake: Rc<dyn Fn()>) {
        if self.started.replace(true) {
            return;
        }
        *self.waker.borrow_mut() = runner.map(|runner| runner.new_host_waker(wake));
        self.start_reading(TimeTicks::now());
    }

    /// One nonblocking read of the socket.
    pub(super) fn poll_read(&self) -> Option<DatagramRead> {
        if !self.started.get() || !self.read_pending.get() || self.stopped.get() || self.finished.get() {
            return None;
        }
        let waker = self.waker.borrow();
        let mut cx = Context::from_waker(waker.as_ref().map_or(Waker::noop(), |waker| waker.waker()));
        let mut packet = self.packet.borrow_mut();
        packet.resize(READ_BUFFER_SIZE, 0);
        let result = match self.socket.poll_recv(&mut cx, &mut packet) {
            Poll::Pending => return None,
            // More than MAX_INCOMING_PACKET_SIZE bytes cannot be a packet for
            // this connection. The visitor discards it by its length.
            Poll::Ready(Ok(n)) => Ok(n),
            Poll::Ready(Err(err)) => Err(map_system_error(&err)),
        };
        if result.is_err_and(|err| err != ERR_MSG_TOO_BIG) {
            self.finished.set(true);
        }
        Some(result)
    }

    /// The socket is already closed. Invalidate a nested OnReadComplete,
    /// including a path discarded while visiting a packet.
    pub(super) fn stop_reading(&self) {
        self.stopped.set(true);
        self.join();
    }

    pub(super) fn join(&self) {
        let waker = self.waker.borrow_mut().take();
        drop(waker);
        self.finished.set(true);
        self.packet.take();
    }
}
