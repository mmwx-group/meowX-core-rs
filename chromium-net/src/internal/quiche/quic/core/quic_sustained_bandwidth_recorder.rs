// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_sustained_bandwidth_recorder.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::{Time, TimeDelta, TimeTicks};

/// The default value corresponds to QuicSustainedBandwidthRecorder().
#[derive(Clone, Debug, Default)]
pub(super) struct SustainedBandwidthRecorder {
    pub(super) has_estimate: bool,
    pub(super) is_recording: bool,
    pub(super) bandwidth_estimate_recorded_during_slow_start: bool,
    pub(super) bandwidth_estimate: Bandwidth,
    pub(super) max_bandwidth_estimate: Bandwidth,
    pub(super) max_bandwidth_timestamp: i64,
    pub(super) start_time: TimeTicks,
}

impl SustainedBandwidthRecorder {
    pub(super) fn record_estimate(
        &mut self,
        in_recovery: bool,
        in_slow_start: bool,
        estimate: Bandwidth,
        estimate_time: TimeTicks,
        wall_time: Time,
        srtt: TimeDelta,
    ) {
        if in_recovery {
            self.is_recording = false;
            return;
        }

        if !self.is_recording {
            self.start_time = estimate_time;
            self.is_recording = true;
            return;
        }

        if estimate_time - self.start_time >= srtt * 3 {
            self.has_estimate = true;
            self.bandwidth_estimate_recorded_during_slow_start = in_slow_start;
            self.bandwidth_estimate = estimate;
        }

        if estimate > self.max_bandwidth_estimate {
            self.max_bandwidth_estimate = estimate;
            self.max_bandwidth_timestamp = wall_time.unix();
        }
    }
}
