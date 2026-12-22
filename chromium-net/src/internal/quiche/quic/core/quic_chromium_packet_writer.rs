// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_packet_writer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{HostWaker, OneShotTimer, SingleThreadTaskRunner, TimeDelta, TimeTicks};
use crate::internal::net::base::{NetError, ERR_NO_BUFFER_SPACE};

pub(super) const MAX_WRITE_RETRIES: i32 = 12;

/// The protocol loop owns the writer. While blocked, the batch holds the
/// ciphertext awaiting completion. Retrying a socket write must not allocate
/// another packet number, advance a key phase, count the packet in flight
/// again, or change the ciphertext.
pub(super) struct ChromiumPacketWriter {
    pub(super) weak_self: Weak<ChromiumPacketWriter>,
    pub(super) socket: Rc<DatagramSocket>,
    /// w.packet != nil: the packet at `batch.next` awaits its completion.
    pub(super) packet: Cell<bool>,
    pub(super) retry_count: Cell<i32>,
    pub(super) retry_timer: OneShotTimer,
    pub(super) runner: RefCell<Option<Rc<SingleThreadTaskRunner>>>,
    /// The socket owns the packet: w.pending in Go.
    pub(super) in_flight: Cell<bool>,
    pub(super) completed: Cell<Option<DatagramWrite>>,
    pub(super) batch: RefCell<WriteBatch>,
    pub(super) waker: RefCell<Option<HostWaker>>,
    pub(super) wake: Rc<dyn Fn()>,

    pub(super) force_write_blocked: Cell<bool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct DatagramWrite {
    pub(super) n: usize,
    /// The mapped system error.
    pub(super) err: Option<NetError>,
    /// Successful datagrams preceding this result.
    pub(super) sent: usize,
}

impl ChromiumPacketWriter {
    /// writeClosingPackets drains the outstanding write before submitting
    /// close packets. The caller closes the socket to bound the wait.
    pub(super) async fn write_closing_packets(&self, datagrams: Vec<Vec<u8>>) {
        if datagrams.is_empty() {
            return;
        }
        if self.is_write_blocked() {
            let result = poll_fn(|cx| self.poll_write_complete(cx)).await;
            if result.err.is_some() || self.on_write_complete(result).is_err() {
                return;
            }
        }
        for packet in datagrams {
            if self.write_packet_to_socket(packet).await.is_err() || self.is_write_blocked() {
                return;
            }
        }
    }

    /// Called only after closing the connection, which cancels a blocked write.
    pub(super) fn on_socket_closed(&self) {
        self.in_flight.set(false);
        self.completed.set(None);
        self.packet.set(false);
        self.release_batch();
        let waker = self.waker.borrow_mut().take();
        drop(waker);
    }

    pub(super) fn write_packet(&self, packet: Vec<u8>) {
        *self.batch.borrow_mut() = WriteBatch { packets: vec![packet], ..Default::default() };
        self.write_batch();
    }

    pub(super) fn retry_packet_after_no_buffers(&self) {
        self.start_write();
    }

    pub(super) fn is_write_blocked(&self) -> bool {
        self.force_write_blocked.get() || self.packet.get()
    }

    pub(super) fn has_packet(&self) -> bool {
        self.packet.get()
    }

    pub(super) fn maybe_retry_after_write_error(&self, err: NetError) -> bool {
        if err != ERR_NO_BUFFER_SPACE {
            return false;
        }
        let retry_count = self.retry_count.get();
        if retry_count >= MAX_WRITE_RETRIES {
            return false;
        }
        self.packet.set(true);
        // The final CONNECTION_CLOSE is written after the runner detaches.
        // A failed close datagram cannot be resubmitted on a later turn.
        if let Some(runner) = &*self.runner.borrow() {
            let weak = self.weak_self.clone();
            self.retry_timer.start(
                runner,
                TimeDelta::from_milliseconds(1 << retry_count),
                Box::new(move || {
                    if let Some(writer) = weak.upgrade() {
                        writer.retry_packet_after_no_buffers();
                    }
                }),
            );
        }
        self.retry_count.set(retry_count + 1);
        true
    }

    /// A final CONNECTION_CLOSE has no future event loop to receive callbacks.
    /// Complete its bounded write before closing the socket.
    pub(super) async fn write_packet_to_socket(&self, packet: Vec<u8>) -> Result<(), NetError> {
        self.retry_timer.stop();
        *self.batch.borrow_mut() = WriteBatch { packets: vec![packet], ..Default::default() };
        self.packet.set(true);
        self.in_flight.set(true);
        let result = poll_fn(|cx| self.poll_write_complete(cx)).await;
        self.on_write_complete(result)
    }

    pub(super) fn on_write_complete(&self, result: DatagramWrite) -> Result<(), NetError> {
        self.packet.set(false);
        if result.err.is_some() && result.sent != 0 {
            // Each datagram has its own retry budget. Keep the failed
            // ciphertext and its unsent successors in order.
            self.batch.borrow_mut().next += result.sent;
            self.retry_count.set(0);
        }
        if let Some(err) = result.err {
            if result.n == 0 && self.maybe_retry_after_write_error(err) {
                return Ok(());
            }
        }
        self.release_batch();
        self.retry_count.set(0);
        result.err.map_or(Ok(()), Err)
    }

    /// OnWriteComplete calls the active session's delegate synchronously.
    /// Probing and closing sockets have separate completion paths.
    pub(super) fn dispatch_write_complete(&self, s: &Session, result: DatagramWrite) {
        if let Err(err) = self.on_write_complete(result) {
            s.on_write_error(err);
        } else if !s.has_error() && !self.is_write_blocked() {
            s.on_write_unblocked(TimeTicks::now());
        }
    }
}

impl QuicConnection {
    /// An asynchronous write can finish during a packet callback. Make the
    /// writer available before attempting a nested response without blocking
    /// the protocol loop on an outstanding send or ENOBUFS backoff.
    pub(super) fn take_write_completion(&self) {
        let Some(writer) = self.writer() else {
            return;
        };
        if writer.force_write_blocked.get() || !writer.has_packet() || writer.retry_timer.is_running() {
            return;
        }
        // A newly promoted writer must run its first OnWriteUnblocked on
        // the event loop, outside the current packet's nested callbacks.
        if self.visitor().migration().is_some_and(|m| m.send_packet_after_migration.get()) {
            return;
        }
        if let Some(result) = writer.take_completed() {
            if let Err(err) = writer.on_write_complete(result) {
                self.on_write_error(err);
            }
        }
    }
}
