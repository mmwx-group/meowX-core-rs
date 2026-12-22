// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/congestion_control/rtt_stats.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

pub(super) const RTT_ALPHA: f32 = 0.125;
pub(super) const RTT_ONE_MINUS_ALPHA: f32 = 1.0 - RTT_ALPHA;
pub(super) const RTT_BETA: f32 = 0.25;
pub(super) const RTT_ONE_MINUS_BETA: f32 = 1.0 - RTT_BETA;

#[derive(Clone, Debug, Default)]
pub(super) struct RttStats {
    pub(super) latest: TimeDelta,
    pub(super) minimum: TimeDelta,
    pub(super) smoothed: TimeDelta,
    pub(super) previous: TimeDelta,
    pub(super) mean_deviation: TimeDelta,
    pub(super) initial: TimeDelta,
    pub(super) last_update: TimeTicks,
}

fn abs_microseconds(d: TimeDelta) -> i64 {
    d.in_microseconds().abs()
}

impl RttStats {
    pub(super) fn new() -> RttStats {
        RttStats { initial: INITIAL_RTT, ..Default::default() }
    }

    pub(super) fn expire_smoothed_metrics(&mut self) {
        self.mean_deviation =
            max_delta(self.mean_deviation, microseconds(abs_microseconds(self.smoothed - self.latest)));
        self.smoothed = max_delta(self.smoothed, self.latest);
    }

    pub(super) fn update_rtt(&mut self, send_delta: TimeDelta, ack_delay: TimeDelta, now: TimeTicks) -> bool {
        if send_delta == INFINITE_DURATION || send_delta.in_microseconds() <= 0 {
            return false;
        }

        self.last_update = now;
        // QUICHE computes the minimum before subtracting the ACK delay.
        if self.minimum.is_zero() || self.minimum > send_delta {
            self.minimum = send_delta;
        }

        let mut rtt_sample = send_delta;
        self.previous = self.smoothed;
        if rtt_sample > ack_delay && rtt_sample - self.minimum >= ack_delay {
            rtt_sample = rtt_sample - ack_delay;
        }
        self.latest = rtt_sample;

        if self.smoothed.is_zero() {
            self.smoothed = rtt_sample;
            self.mean_deviation = microseconds(rtt_sample.in_microseconds() / 2);
        } else {
            // Round each float product before adding, as in UpdateRtt.
            // QuicTime::Delta rounds each operand of the smoothed RTT sum.
            self.mean_deviation = microseconds(
                (RTT_ONE_MINUS_BETA * self.mean_deviation.in_microseconds() as f32
                    + RTT_BETA * abs_microseconds(self.smoothed - rtt_sample) as f32) as i64,
            );
            self.smoothed =
                scale_delta(self.smoothed, RTT_ONE_MINUS_ALPHA as f64) + scale_delta(rtt_sample, RTT_ALPHA as f64);
        }
        true
    }

    pub(super) fn smoothed_or_initial_rtt(&self) -> TimeDelta {
        if self.smoothed.is_zero() {
            return self.initial;
        }
        self.smoothed
    }

    pub(super) fn set_initial_rtt(&mut self, initial_rtt: TimeDelta) {
        if initial_rtt.in_microseconds() <= 0 {
            return;
        }
        self.initial = initial_rtt;
    }
}
