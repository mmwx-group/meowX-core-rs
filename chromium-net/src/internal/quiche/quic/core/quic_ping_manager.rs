// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_ping_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

/// The proxy leaves retransmittable-on-wire timeout disabled. Only
/// keep-alive contributes a deadline in this client.
#[derive(Default)]
pub(super) struct PingManager {
    pub(super) keep_alive_timeout: Cell<TimeDelta>,
    pub(super) keep_alive_deadline: Cell<TimeTicks>,
    pub(super) alarm: Cell<TimeTicks>,
}

impl PingManager {
    pub(super) fn set_alarm(&self, now: TimeTicks, should_keep_alive: bool) {
        self.update_deadlines(now, should_keep_alive);
        if self.keep_alive_deadline.get().is_null() {
            self.alarm.set(TimeTicks::default());
            return;
        }
        update_alarm(&self.alarm, self.keep_alive_deadline.get(), TimeDelta::from_seconds(1));
    }

    pub(super) fn on_alarm(
        &self,
        delegate: &QuicConnection,
        writer: Option<&ChromiumPacketWriter>,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        if self.keep_alive_deadline.get().is_null() {
            return Ok(());
        }
        self.keep_alive_deadline.set(TimeTicks::default());
        delegate.on_keep_alive_timeout(writer, now)
    }

    pub(super) fn stop(&self) {
        self.alarm.set(TimeTicks::default());
        self.keep_alive_deadline.set(TimeTicks::default());
    }

    pub(super) fn set_keep_alive_timeout(&self, keep_alive_timeout: TimeDelta) {
        self.keep_alive_timeout.set(keep_alive_timeout);
    }

    fn update_deadlines(&self, now: TimeTicks, should_keep_alive: bool) {
        self.keep_alive_deadline.set(TimeTicks::default());
        if !should_keep_alive {
            return;
        }
        self.keep_alive_deadline.set(now + self.keep_alive_timeout.get());
    }
}
