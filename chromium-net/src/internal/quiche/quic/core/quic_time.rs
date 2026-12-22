// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_time.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

/// QuicTime::Delta::Infinite, with the value of the Go baseline (the largest
/// time.Duration in whole microseconds). Go declares it in quic_framer_read.go.
pub(super) const INFINITE_DURATION: TimeDelta = TimeDelta::from_microseconds(i64::MAX / 1000);

/// QUICHE's time base in this build is a signed count of microseconds.
pub(super) const fn microseconds(us: i64) -> TimeDelta {
    TimeDelta::from_microseconds(us)
}

pub(super) fn scale_delta(lhs: TimeDelta, rhs: f64) -> TimeDelta {
    microseconds((lhs.in_microseconds() as f64 * rhs).round() as i64)
}

pub(super) fn min_delta(a: TimeDelta, b: TimeDelta) -> TimeDelta {
    if a < b {
        return a;
    }
    b
}

pub(super) fn max_delta(a: TimeDelta, b: TimeDelta) -> TimeDelta {
    if a > b {
        return a;
    }
    b
}

pub(super) fn min_bytes(a: u64, b: u64) -> u64 {
    if a < b {
        return a;
    }
    b
}

pub(super) fn max_bytes(a: u64, b: u64) -> u64 {
    if a > b {
        return a;
    }
    b
}

pub(super) fn earlier(a: TimeTicks, b: TimeTicks) -> TimeTicks {
    if a.is_null() || !b.is_null() && b < a {
        return b;
    }
    a
}

pub(super) fn later(a: TimeTicks, b: TimeTicks) -> TimeTicks {
    if b > a {
        return b;
    }
    a
}

/// QuicAlarmMultiplexer::FireAlarms. The same deadline test applies to
/// the read and write deadlines exposed by the stream interface.
pub(super) fn expired(deadline: TimeTicks, time_now: TimeTicks) -> bool {
    !deadline.is_null() && time_now >= deadline
}

/// QuicTime::Delta::ToDebuggingValue uses integral units in error text.
pub(super) fn delta_debugging_value(d: TimeDelta) -> String {
    let us = d.in_microseconds();
    let absolute_value = us.wrapping_abs();
    if absolute_value >= NUM_MICROS_PER_SECOND && absolute_value % NUM_MICROS_PER_SECOND == 0 {
        return format!("{}s", us / NUM_MICROS_PER_SECOND);
    }
    if absolute_value >= NUM_MICROS_PER_MILLI && absolute_value % NUM_MICROS_PER_MILLI == 0 {
        return format!("{}ms", us / NUM_MICROS_PER_MILLI);
    }
    format!("{us}us")
}
