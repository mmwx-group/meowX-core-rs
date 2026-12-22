// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_flow_controller.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::TimeTicks;

pub(super) const SESSION_FLOW_CONTROL_MULTIPLIER: f32 = 1.5;

/// QuicFlowController tracks the offsets of one stream or the connection.
/// Session owns both the connection and its sent-packet manager in this port.
pub(super) struct FlowController {
    pub(super) session: Weak<Session>,
    pub(super) id: u32,
    pub(super) is_connection_flow_controller: bool,

    pub(super) bytes_sent: Cell<u64>,
    pub(super) send_window_offset: Cell<u64>,

    pub(super) bytes_consumed: Cell<u64>,
    pub(super) highest_received_byte_offset: Cell<u64>,
    pub(super) receive_window_offset: Cell<u64>,
    pub(super) receive_window_size: Cell<u64>,
    pub(super) receive_window_size_limit: u64,
    pub(super) auto_tune_receive_window: bool,

    pub(super) last_blocked_send_window_offset: Cell<u64>,
    pub(super) prev_window_update_time: Cell<TimeTicks>,
}

impl FlowController {
    /// A stream reaches sessionFlowController through its session.
    pub(super) fn new(
        session: Weak<Session>,
        id: u32,
        is_connection_flow_controller: bool,
        send_window_offset: u64,
        receive_window_offset: u64,
        receive_window_size_limit: u64,
        should_auto_tune_receive_window: bool,
    ) -> FlowController {
        FlowController {
            session,
            id,
            is_connection_flow_controller,
            bytes_sent: Cell::default(),
            send_window_offset: Cell::new(send_window_offset),
            bytes_consumed: Cell::default(),
            highest_received_byte_offset: Cell::default(),
            receive_window_offset: Cell::new(receive_window_offset),
            receive_window_size: Cell::new(receive_window_offset),
            receive_window_size_limit,
            auto_tune_receive_window: should_auto_tune_receive_window,
            last_blocked_send_window_offset: Cell::default(),
            prev_window_update_time: Cell::default(),
        }
    }

    /// A flow controller is part of its session, or of a stream that owns it.
    fn session(&self) -> Rc<Session> {
        self.session.upgrade().expect("the session owns its flow controllers")
    }

    pub(super) fn add_bytes_consumed(&self, bytes_consumed: u64, now: TimeTicks) {
        self.bytes_consumed.add(bytes_consumed);
        self.maybe_send_window_update(now);
    }

    pub(super) fn update_highest_received_offset(&self, new_offset: u64) -> bool {
        if new_offset <= self.highest_received_byte_offset.get() {
            return false;
        }
        self.highest_received_byte_offset.set(new_offset);
        true
    }

    pub(super) fn add_bytes_sent(&self, bytes_sent: u64) {
        let total = self.bytes_sent.get().wrapping_add(bytes_sent);
        let send_window_offset = self.send_window_offset.get();
        if total > send_window_offset {
            self.bytes_sent.set(send_window_offset);
            // bytesSent already holds the window offset when Go formats this.
            let over = send_window_offset.wrapping_sub(send_window_offset.wrapping_add(bytes_sent));
            let err = new_connection_close_frame(
                Q_FLOW_CONTROL_SENT_TOO_MUCH_DATA,
                0,
                format!("{over}bytes over send window offset"),
                F_STREAM,
            );
            self.session().fail(err.into(), false);
            return;
        }
        self.bytes_sent.set(total);
    }

    pub(super) fn flow_control_violation(&self) -> bool {
        self.highest_received_byte_offset.get() > self.receive_window_offset.get()
    }

    pub(super) fn maybe_increase_max_window_size(&self, now: TimeTicks) {
        let prev = self.prev_window_update_time.replace(now);
        if prev.is_null() {
            return;
        }

        if !self.auto_tune_receive_window {
            return;
        }

        let session = self.session();
        let rtt = session.sent.rtt.borrow().smoothed;
        if rtt.is_zero() {
            return;
        }

        let since_last = now - prev;
        let two_rtt = rtt * 2;
        if since_last >= two_rtt {
            return;
        }

        let old_window = self.receive_window_size.get();
        self.increase_window_size();
        if self.receive_window_size.get() > old_window && !self.is_connection_flow_controller {
            session.flow_controller.ensure_window_at_least(
                (SESSION_FLOW_CONTROL_MULTIPLIER * self.receive_window_size.get() as f32) as u64,
            );
        }
    }

    pub(super) fn increase_window_size(&self) {
        let size = self.receive_window_size.get().wrapping_mul(2);
        self.receive_window_size.set(min_bytes(size, self.receive_window_size_limit));
    }

    pub(super) fn window_update_threshold(&self) -> u64 {
        self.receive_window_size.get() / 2
    }

    pub(super) fn maybe_send_window_update(&self, now: TimeTicks) {
        if self.session().has_error() {
            return;
        }

        let available_window = self.receive_window_offset.get().wrapping_sub(self.bytes_consumed.get());
        let threshold = self.window_update_threshold();

        if self.prev_window_update_time.get().is_null() {
            // Treat the initial window as a window update.
            self.prev_window_update_time.set(now);
        }

        if available_window >= threshold {
            return;
        }

        self.maybe_increase_max_window_size(now);
        self.update_receive_window_offset_and_send_window_update(available_window);
    }

    pub(super) fn update_receive_window_offset_and_send_window_update(&self, available_window: u64) {
        self.receive_window_offset.set(
            self.receive_window_offset.get().wrapping_add(self.receive_window_size.get().wrapping_sub(available_window)),
        );
        self.send_window_update();
    }

    pub(super) fn maybe_send_blocked(&self) {
        let send_window_offset = self.send_window_offset.get();
        if self.send_window_size() != 0 || self.last_blocked_send_window_offset.get() >= send_window_offset {
            return;
        }
        self.last_blocked_send_window_offset.set(send_window_offset);
        self.session().send_blocked(self.id, send_window_offset);
    }

    pub(super) fn update_send_window_offset(&self, new_send_window_offset: u64) -> bool {
        if new_send_window_offset <= self.send_window_offset.get() {
            return false;
        }

        let was_previously_blocked = self.is_blocked();
        self.send_window_offset.set(new_send_window_offset);
        was_previously_blocked
    }

    pub(super) fn ensure_window_at_least(&self, window_size: u64) {
        if self.receive_window_size.get() >= window_size {
            return;
        }

        let available_window = self.receive_window_offset.get().wrapping_sub(self.bytes_consumed.get());
        self.increase_window_size();
        self.update_receive_window_offset_and_send_window_update(available_window);
    }

    pub(super) fn is_blocked(&self) -> bool {
        self.send_window_size() == 0
    }

    pub(super) fn send_window_size(&self) -> u64 {
        self.send_window_offset.get().saturating_sub(self.bytes_sent.get())
    }

    pub(super) fn send_window_update(&self) {
        let mut id = self.id;
        if self.is_connection_flow_controller {
            id = INVALID_STREAM_ID;
        }
        self.session().send_window_update(id, self.receive_window_offset.get());
    }
}
