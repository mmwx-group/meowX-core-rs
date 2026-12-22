// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_packet_reader.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;
use crate::internal::base::{HostWaker, TimeDelta, TimeTicks};
use crate::internal::net::base::{NetError, ERR_MSG_TOO_BIG};

pub(super) const YIELD_AFTER_PACKETS_READ: i32 = 32;
pub(super) const YIELD_AFTER_DURATION: TimeDelta = TimeDelta::from_milliseconds(2);

/// The byte count or the mapped system error of one read. The datagram is in
/// the reader's buffer.
pub(super) type DatagramRead = Result<usize, NetError>;

/// QuicUseReadMultiple is disabled. StartReading takes one datagram at a
/// time and keeps its buffer until the visitor returns.
pub(super) struct ChromiumPacketReader {
    pub(super) socket: Rc<DatagramSocket>,
    pub(super) read_pending: Cell<bool>,
    pub(super) stopped: Cell<bool>,
    pub(super) num_packets_read: Cell<i32>,
    pub(super) yield_after: Cell<TimeTicks>,

    /// StartReadLoop has run.
    pub(super) started: Cell<bool>,
    /// A terminal read error ended the loop.
    pub(super) finished: Cell<bool>,
    pub(super) waker: RefCell<Option<HostWaker>>,
    pub(super) packet: RefCell<Vec<u8>>,
}

impl ChromiumPacketReader {
    pub(super) fn new(socket: Rc<DatagramSocket>) -> Rc<ChromiumPacketReader> {
        Rc::new(ChromiumPacketReader {
            socket,
            read_pending: Cell::default(),
            stopped: Cell::default(),
            num_packets_read: Cell::default(),
            yield_after: Cell::default(),
            started: Cell::default(),
            finished: Cell::default(),
            waker: RefCell::default(),
            packet: RefCell::default(),
        })
    }

    pub(super) fn start_reading(&self, now: TimeTicks) {
        if self.stopped.get() || self.read_pending.get() {
            return;
        }
        if self.num_packets_read.get() == 0 {
            self.yield_after.set(now + YIELD_AFTER_DURATION);
        }
        self.read_pending.set(true);
    }

    /// Only a datagram the socket already holds counts as synchronous.
    /// Waiting for the host already yields the thread. A zero packet count
    /// makes the session post the next OnReadComplete.
    pub(super) fn read_if_ready(&self, now: TimeTicks) -> Option<DatagramRead> {
        if self.finished.get() {
            return None;
        }
        match self.poll_read() {
            Some(d) => {
                self.should_yield(now);
                Some(d)
            }
            None => {
                self.num_packets_read.set(0);
                None
            }
        }
    }

    pub(super) fn should_yield(&self, now: TimeTicks) -> bool {
        self.num_packets_read.add(1);
        if self.num_packets_read.get() > YIELD_AFTER_PACKETS_READ || now > self.yield_after.get() {
            self.num_packets_read.set(0);
            return true;
        }
        false
    }

    pub(super) fn close_socket(&self) {
        self.socket.close();
    }

    pub(super) fn process_read_result(self: &Rc<Self>, s: &Session, d: DatagramRead, now: TimeTicks) -> bool {
        self.read_pending.set(false);
        let n = match d {
            Ok(0) | Err(ERR_MSG_TOO_BIG) => return true,
            Err(err) => return s.on_read_error(err, self),
            Ok(n) => n,
        };
        // The buffer leaves the reader while the visitor runs.
        let packet = self.packet.take();
        if n > packet.len() {
            return true;
        }
        let ok = s.on_chromium_packet(&packet[..n], now);
        if self.stopped.get() {
            return false;
        }
        *self.packet.borrow_mut() = packet;
        ok
    }

    pub(super) fn on_read_complete(self: &Rc<Self>, s: &Session, d: DatagramRead, now: TimeTicks) {
        if let Some(migration) = s.migration() {
            *migration.receiving.borrow_mut() = Some(self.clone());
        }
        if self.process_read_result(s, d, now) && !s.has_error() {
            self.start_reading(TimeTicks::now());
        }
        if let Some(migration) = s.migration() {
            *migration.receiving.borrow_mut() = None;
        }
    }
}
