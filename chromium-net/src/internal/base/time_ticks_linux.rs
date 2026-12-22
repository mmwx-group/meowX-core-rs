// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust binding for base/time/time_now_posix.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// The current CLOCK_MONOTONIC reading in microseconds, sampled once to
/// anchor TimeTicks. TimeTicks then counts from the zero of that clock, as
/// in Chromium, and the null value is that zero point.
pub(super) fn time_ticks_origin_micros() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec through a valid pointer.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return TIME_TICKS_FALLBACK_ORIGIN_MICROS;
    }
    nanoseconds((ts.tv_sec as i64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as i64)).in_microseconds()
}

/// A failed clock query treats an unset sample as older than any idle timeout.
pub(super) const TIME_TICKS_FALLBACK_ORIGIN_MICROS: i64 = 1 << 52;

/// null_time_ticks returns the zero of CLOCK_MONOTONIC on the TimeTicks timeline.
pub fn null_time_ticks() -> TimeTicks {
    TimeTicks::default()
}
