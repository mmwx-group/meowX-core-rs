// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_idle_network_detector.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

/// This client does not negotiate shorter timeouts for sent packets
/// or enable the optional memory-reduction alarm. The connection owns the
/// detector and passes itself as the delegate of on_alarm.
pub(super) struct IdleNetworkDetector {
    pub(super) start_time: Cell<TimeTicks>,
    pub(super) handshake_timeout: Cell<TimeDelta>,
    pub(super) time_of_last_received_packet: Cell<TimeTicks>,
    pub(super) time_of_first_packet_sent_after_receiving: Cell<TimeTicks>,
    pub(super) idle_network_timeout: Cell<TimeDelta>,
    pub(super) alarm: Cell<TimeTicks>,
    pub(super) stopped: Cell<bool>,
}

impl IdleNetworkDetector {
    pub(super) fn new(now: TimeTicks) -> IdleNetworkDetector {
        IdleNetworkDetector {
            start_time: Cell::new(now),
            handshake_timeout: Cell::new(INFINITE_DURATION),
            time_of_last_received_packet: Cell::new(now),
            time_of_first_packet_sent_after_receiving: Cell::default(),
            idle_network_timeout: Cell::new(INFINITE_DURATION),
            alarm: Cell::default(),
            stopped: Cell::new(false),
        }
    }

    pub(super) fn on_alarm(&self, delegate: &QuicConnection, now: TimeTicks) -> Result<(), QuicError> {
        if self.handshake_timeout.get() == INFINITE_DURATION {
            return delegate.on_idle_network_detected(now);
        }
        if self.idle_network_timeout.get() == INFINITE_DURATION {
            return delegate.on_handshake_timeout(now);
        }
        if self.last_network_activity_time() + self.idle_network_timeout.get()
            > self.start_time.get() + self.handshake_timeout.get()
        {
            return delegate.on_handshake_timeout(now);
        }
        delegate.on_idle_network_detected(now)
    }

    pub(super) fn set_timeouts(&self, handshake_timeout: TimeDelta, idle_network_timeout: TimeDelta) {
        self.handshake_timeout.set(handshake_timeout);
        self.idle_network_timeout.set(idle_network_timeout);
        self.set_alarm();
    }

    pub(super) fn stop_detection(&self) {
        self.alarm.set(TimeTicks::default());
        self.handshake_timeout.set(INFINITE_DURATION);
        self.idle_network_timeout.set(INFINITE_DURATION);
        self.stopped.set(true);
    }

    pub(super) fn on_packet_sent(&self, now: TimeTicks) {
        if self.time_of_first_packet_sent_after_receiving.get() > self.time_of_last_received_packet.get() {
            return;
        }
        self.time_of_first_packet_sent_after_receiving
            .set(later(self.time_of_first_packet_sent_after_receiving.get(), now));
        self.set_alarm();
    }

    pub(super) fn on_packet_received(&self, now: TimeTicks) {
        self.time_of_last_received_packet.set(later(self.time_of_last_received_packet.get(), now));
        self.set_alarm();
    }

    pub(super) fn set_alarm(&self) {
        if self.stopped.get() {
            return;
        }
        let mut new_deadline = TimeTicks::default();
        if self.handshake_timeout.get() != INFINITE_DURATION {
            new_deadline = self.start_time.get() + self.handshake_timeout.get();
        }
        if self.idle_network_timeout.get() != INFINITE_DURATION {
            let idle_network_deadline = self.get_idle_network_deadline();
            new_deadline = earlier(new_deadline, idle_network_deadline);
        }
        update_alarm(&self.alarm, new_deadline, ALARM_GRANULARITY);
    }

    pub(super) fn get_idle_network_deadline(&self) -> TimeTicks {
        if self.idle_network_timeout.get() == INFINITE_DURATION {
            return TimeTicks::default();
        }
        self.last_network_activity_time() + self.idle_network_timeout.get()
    }

    pub(super) fn last_network_activity_time(&self) -> TimeTicks {
        later(self.time_of_last_received_packet.get(), self.time_of_first_packet_sent_after_receiving.get())
    }
}
