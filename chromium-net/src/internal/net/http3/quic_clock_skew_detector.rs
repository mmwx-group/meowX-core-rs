// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_clock_skew_detector.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;

use crate::internal::base::{Time, TimeDelta, TimeTicks};

pub(super) struct QuicClockSkewDetector {
    pub(super) last_ticks_time: Cell<TimeTicks>,
    pub(super) last_wall_time: Cell<Time>,
}

impl QuicClockSkewDetector {
    pub(super) fn new(ticks_now: TimeTicks, wall_now: Time) -> QuicClockSkewDetector {
        QuicClockSkewDetector { last_ticks_time: Cell::new(ticks_now), last_wall_time: Cell::new(wall_now) }
    }

    pub(super) fn clock_skew_detected(&self, ticks_now: TimeTicks, wall_now: Time) -> bool {
        let ticks_delta = ticks_now - self.last_ticks_time.replace(ticks_now);
        let wall_delta = wall_now - self.last_wall_time.replace(wall_now);
        let offset = wall_delta - ticks_delta;
        offset >= TimeDelta::from_seconds(1)
    }
}
