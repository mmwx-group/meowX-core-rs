// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_network_blackhole_detector.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;

use super::*;
use crate::internal::base::TimeTicks;

/// A larger acknowledged packet may establish a previous MTU even when
/// this client does not initiate active MTU discovery.
#[derive(Default)]
pub(super) struct NetworkBlackholeDetector {
    pub(super) path_degrading_deadline: Cell<TimeTicks>,
    pub(super) blackhole_deadline: Cell<TimeTicks>,
    pub(super) path_mtu_reduction_deadline: Cell<TimeTicks>,
    pub(super) alarm: Cell<TimeTicks>,
    pub(super) permanently_cancelled: Cell<bool>,
}

impl NetworkBlackholeDetector {
    pub(super) fn on_alarm(&self, delegate: &QuicConnection) -> Result<(), QuicError> {
        let next_deadline = self.get_earliest_deadline();
        if next_deadline.is_null() {
            return Ok(());
        }
        if self.path_degrading_deadline.get() == next_deadline {
            self.path_degrading_deadline.set(TimeTicks::default());
            delegate.on_path_degrading_detected();
        }
        if self.path_mtu_reduction_deadline.get() == next_deadline {
            self.path_mtu_reduction_deadline.set(TimeTicks::default());
            delegate.on_path_mtu_reduction_detected();
        }
        if self.blackhole_deadline.get() == next_deadline {
            self.blackhole_deadline.set(TimeTicks::default());
            delegate.on_blackhole_detected()?;
        }
        self.update_alarm();
        Ok(())
    }

    pub(super) fn stop_detection(&self, permanent: bool) {
        if permanent {
            self.permanently_cancelled.set(true);
        }
        self.alarm.set(TimeTicks::default());
        self.path_degrading_deadline.set(TimeTicks::default());
        self.blackhole_deadline.set(TimeTicks::default());
        self.path_mtu_reduction_deadline.set(TimeTicks::default());
    }

    pub(super) fn restart_detection(
        &self,
        path_degrading_deadline: TimeTicks,
        blackhole_deadline: TimeTicks,
        path_mtu_reduction_deadline: TimeTicks,
    ) {
        self.path_degrading_deadline.set(path_degrading_deadline);
        self.blackhole_deadline.set(blackhole_deadline);
        self.path_mtu_reduction_deadline.set(path_mtu_reduction_deadline);
        self.update_alarm();
    }

    fn get_earliest_deadline(&self) -> TimeTicks {
        let mut result = TimeTicks::default();
        for t in [
            self.path_degrading_deadline.get(),
            self.blackhole_deadline.get(),
            self.path_mtu_reduction_deadline.get(),
        ] {
            if t.is_null() {
                continue;
            }
            if result.is_null() || t < result {
                result = t;
            }
        }
        result
    }

    fn update_alarm(&self) {
        if self.permanently_cancelled.get() {
            return;
        }
        update_alarm(&self.alarm, self.get_earliest_deadline(), ALARM_GRANULARITY);
    }

    pub(super) fn is_detection_in_progress(&self) -> bool {
        !self.alarm.get().is_null()
    }
}
