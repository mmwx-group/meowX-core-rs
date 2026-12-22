// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/time/time_win.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[link(name = "kernel32")]
extern "system" {
    fn QueryPerformanceFrequency(frequency: *mut i64) -> i32;
    fn QueryPerformanceCounter(value: *mut i64) -> i32;
}

/// Maps Chromium's high-resolution clock origin onto the TimeTicks timeline.
/// Only the initial sample needs an absolute counter value.
pub(super) fn time_ticks_origin_micros() -> i64 {
    let mut frequency: i64 = 0;
    let mut value: i64 = 0;
    // SAFETY: both calls write one i64 through a valid pointer.
    if unsafe { QueryPerformanceFrequency(&mut frequency) } == 0 || frequency <= 0 {
        return TIME_TICKS_FALLBACK_ORIGIN_MICROS;
    }
    if unsafe { QueryPerformanceCounter(&mut value) } == 0 {
        return TIME_TICKS_FALLBACK_ORIGIN_MICROS;
    }
    qpc_value_to_time_delta(value, frequency).in_microseconds()
}

/// A failed clock query treats an unset sample as older than any idle timeout.
pub(super) const TIME_TICKS_FALLBACK_ORIGIN_MICROS: i64 = 1 << 52;

/// null_time_ticks returns the origin of the performance counter on the TimeTicks timeline.
pub fn null_time_ticks() -> TimeTicks {
    TimeTicks::default()
}

pub(super) fn qpc_value_to_time_delta(qpc_value: i64, ticks_per_second: i64) -> TimeDelta {
    const QPC_OVERFLOW_THRESHOLD: i64 = 0x8637BD05AF7;
    const MICROSECONDS_PER_SECOND: i64 = 1000000;
    if qpc_value < QPC_OVERFLOW_THRESHOLD {
        return TimeDelta::from_microseconds(qpc_value * MICROSECONDS_PER_SECOND / ticks_per_second);
    }
    let whole_seconds = qpc_value / ticks_per_second;
    let leftover_ticks = qpc_value - whole_seconds * ticks_per_second;
    TimeDelta::from_microseconds(
        whole_seconds * MICROSECONDS_PER_SECOND + leftover_ticks * MICROSECONDS_PER_SECOND / ticks_per_second,
    )
}
