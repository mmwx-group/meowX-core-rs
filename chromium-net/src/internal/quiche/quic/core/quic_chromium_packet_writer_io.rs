// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_packet_writer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::task::{ready, Context, Poll, Waker};

use super::*;
use crate::internal::base::{OneShotTimer, SingleThreadTaskRunner};
use crate::internal::net::base::{map_system_error, ERR_FAILED};

/// QuicSessionPool::ConfigureSocket requests space for 20 outgoing
/// packets. Use the same bound for one submission. Each packet is still a
/// separate write of the host socket.
pub(super) const MAX_PACKETS_PER_BATCH: usize = 20;

#[derive(Debug, Default)]
pub(super) struct WriteBatch {
    pub(super) packets: Vec<Vec<u8>>,
    pub(super) next: usize,
    /// Datagrams of the current submission already written, from `next` on.
    pub(super) sent: usize,
}

impl ChromiumPacketWriter {
    /// Go hands each submission to a worker. Here the socket is written on the
    /// sequence at once, and the result waits for the same dispatch. A write
    /// that would block continues when the host wakes it.
    pub(super) fn new(
        socket: Rc<DatagramSocket>,
        runner: Option<Rc<SingleThreadTaskRunner>>,
        wake: Rc<dyn Fn()>,
    ) -> Rc<ChromiumPacketWriter> {
        Rc::new_cyclic(|weak_self: &std::rc::Weak<ChromiumPacketWriter>| {
            let waker = runner.as_ref().map(|runner| {
                let weak = weak_self.clone();
                runner.new_host_waker(Rc::new(move || {
                    if let Some(writer) = weak.upgrade() {
                        writer.write_packets();
                    }
                }))
            });
            ChromiumPacketWriter {
                weak_self: weak_self.clone(),
                socket,
                packet: Cell::default(),
                retry_count: Cell::default(),
                retry_timer: OneShotTimer::new(),
                runner: RefCell::new(runner),
                in_flight: Cell::default(),
                completed: Cell::default(),
                batch: RefCell::default(),
                waker: RefCell::new(waker),
                wake,
                force_write_blocked: Cell::default(),
            }
        })
    }

    /// ConsumeData may produce more than one datagram synchronously. Only
    /// keep a packet while it has another one to serialize. Never wait for
    /// new stream data to fill a batch.
    pub(super) fn submit_packet(&self, packet: Vec<u8>, continuing: bool) -> bool {
        {
            let mut b = self.batch.borrow_mut();
            if b.packets.is_empty() && packet.is_empty() {
                return false;
            }
            if !packet.is_empty() {
                b.packets.push(packet);
                if continuing && b.packets.len() < MAX_PACKETS_PER_BATCH {
                    return true;
                }
            }
        }
        self.write_batch();
        false
    }

    pub(super) fn write_batch(&self) {
        self.packet.set(true);
        self.start_write();
    }

    pub(super) fn release_batch(&self) {
        let mut b = self.batch.borrow_mut();
        b.packets.clear();
        b.next = 0;
        b.sent = 0;
    }

    pub(super) fn start_write(&self) {
        self.in_flight.set(true);
        self.write_packets();
    }

    /// Continues the submission on the host's waker, then announces its result.
    pub(super) fn write_packets(&self) {
        let result = {
            let waker = self.waker.borrow();
            let mut cx = Context::from_waker(waker.as_ref().map_or(Waker::noop(), |waker| waker.waker()));
            self.poll_write_packets(&mut cx)
        };
        if let Poll::Ready(result) = result {
            self.completed.set(Some(result));
            (self.wake)();
        }
    }

    /// Stop at the first failed write. The network sequence owns retries and
    /// timers. Pending when there is no submission.
    fn poll_write_packets(&self, cx: &mut Context<'_>) -> Poll<DatagramWrite> {
        if !self.in_flight.get() {
            return Poll::Pending;
        }
        let mut b = self.batch.borrow_mut();
        loop {
            let i = b.next + b.sent;
            let packet = &b.packets[i];
            let mut result = DatagramWrite { sent: b.sent, ..Default::default() };
            match ready!(self.socket.poll_send(cx, packet)) {
                Ok(n) => {
                    result.n = n;
                    if n != packet.len() {
                        // io.ErrShortWrite
                        result.err = Some(ERR_FAILED);
                    }
                }
                Err(err) => result.err = Some(map_system_error(&err)),
            }
            if result.err.is_none() && i + 1 < b.packets.len() {
                b.sent += 1;
                continue;
            }
            b.sent = 0;
            self.in_flight.set(false);
            return Poll::Ready(result);
        }
    }

    /// `<-w.completed` for the closing packets.
    pub(super) fn poll_write_complete(&self, cx: &mut Context<'_>) -> Poll<DatagramWrite> {
        match self.completed.take() {
            Some(result) => Poll::Ready(result),
            None => self.poll_write_packets(cx),
        }
    }

    pub(super) fn take_completed(&self) -> Option<DatagramWrite> {
        self.completed.take()
    }
}
