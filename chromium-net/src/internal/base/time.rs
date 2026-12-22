// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/time/time.{h,cc} and time_now_posix.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::ops::{Add, AddAssign, Div, Mul, Neg, Sub, SubAssign};
use std::sync::OnceLock;

use super::*;

/// base::TimeDelta: a signed span in whole microseconds. Arithmetic saturates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeDelta(i64);

impl TimeDelta {
    pub const ZERO: TimeDelta = TimeDelta(0);
    pub const MAX: TimeDelta = TimeDelta(i64::MAX);

    pub const fn from_microseconds(us: i64) -> TimeDelta {
        TimeDelta(us)
    }
    pub const fn from_milliseconds(ms: i64) -> TimeDelta {
        TimeDelta(ms.saturating_mul(1_000))
    }
    pub const fn from_seconds(s: i64) -> TimeDelta {
        TimeDelta(s.saturating_mul(1_000_000))
    }
    pub const fn from_minutes(m: i64) -> TimeDelta {
        TimeDelta(m.saturating_mul(60_000_000))
    }
    pub const fn from_hours(h: i64) -> TimeDelta {
        TimeDelta(h.saturating_mul(3_600_000_000))
    }
    pub const fn in_microseconds(self) -> i64 {
        self.0
    }
    pub const fn in_milliseconds(self) -> i64 {
        self.0 / 1_000
    }
    pub const fn in_seconds(self) -> i64 {
        self.0 / 1_000_000
    }
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }
    pub const fn is_positive(self) -> bool {
        self.0 > 0
    }
    /// A negative span waits for no time.
    pub fn to_std(self) -> std::time::Duration {
        std::time::Duration::from_micros(self.0.max(0) as u64)
    }
}

impl From<std::time::Duration> for TimeDelta {
    fn from(d: std::time::Duration) -> TimeDelta {
        TimeDelta(i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
    }
}

impl Add for TimeDelta {
    type Output = TimeDelta;
    fn add(self, rhs: TimeDelta) -> TimeDelta {
        TimeDelta(self.0.saturating_add(rhs.0))
    }
}
impl Sub for TimeDelta {
    type Output = TimeDelta;
    fn sub(self, rhs: TimeDelta) -> TimeDelta {
        TimeDelta(self.0.saturating_sub(rhs.0))
    }
}
impl AddAssign for TimeDelta {
    fn add_assign(&mut self, rhs: TimeDelta) {
        *self = *self + rhs;
    }
}
impl SubAssign for TimeDelta {
    fn sub_assign(&mut self, rhs: TimeDelta) {
        *self = *self - rhs;
    }
}
impl Neg for TimeDelta {
    type Output = TimeDelta;
    fn neg(self) -> TimeDelta {
        TimeDelta(self.0.saturating_neg())
    }
}
impl Mul<i64> for TimeDelta {
    type Output = TimeDelta;
    fn mul(self, rhs: i64) -> TimeDelta {
        TimeDelta(self.0.saturating_mul(rhs))
    }
}
impl Div<i64> for TimeDelta {
    type Output = TimeDelta;
    fn div(self, rhs: i64) -> TimeDelta {
        TimeDelta(self.0 / rhs)
    }
}

/// nanoseconds converts to the whole microseconds stored by TimeDelta
/// (truncating toward zero).
pub fn nanoseconds(n: i64) -> TimeDelta {
    TimeDelta(n / 1_000)
}

/// base::Time: a wall clock value in microseconds since the Unix epoch,
/// without a monotonic reading.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Time(i64);

impl Time {
    pub const fn from_unix_microseconds(us: i64) -> Time {
        Time(us)
    }
    pub const fn unix_microseconds(self) -> i64 {
        self.0
    }
    /// Whole seconds since the Unix epoch.
    pub const fn unix(self) -> i64 {
        self.0.div_euclid(1_000_000)
    }
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

impl Sub for Time {
    type Output = TimeDelta;
    fn sub(self, rhs: Time) -> TimeDelta {
        TimeDelta(self.0.saturating_sub(rhs.0))
    }
}
impl Add<TimeDelta> for Time {
    type Output = Time;
    fn add(self, rhs: TimeDelta) -> Time {
        Time(self.0.saturating_add(rhs.0))
    }
}

/// time_now returns a wall clock value without a monotonic reading.
pub fn time_now() -> Time {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => Time(i64::try_from(d.as_micros()).unwrap_or(i64::MAX)),
        Err(e) => Time(-i64::try_from(e.duration().as_micros()).unwrap_or(i64::MAX)),
    }
}

/// base::TimeTicks: a monotonic sample in microseconds. Zero is the null
/// value, which is also the origin of the system monotonic clock where the
/// platform exposes it (see time_ticks_*.rs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeTicks(i64);

impl TimeTicks {
    pub const fn from_microseconds(us: i64) -> TimeTicks {
        TimeTicks(us)
    }
    pub const fn in_microseconds(self) -> i64 {
        self.0
    }
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
    pub fn now() -> TimeTicks {
        time_ticks_now()
    }
}

impl Add<TimeDelta> for TimeTicks {
    type Output = TimeTicks;
    fn add(self, rhs: TimeDelta) -> TimeTicks {
        TimeTicks(self.0.saturating_add(rhs.0))
    }
}
impl Sub<TimeDelta> for TimeTicks {
    type Output = TimeTicks;
    fn sub(self, rhs: TimeDelta) -> TimeTicks {
        TimeTicks(self.0.saturating_sub(rhs.0))
    }
}
impl Sub for TimeTicks {
    type Output = TimeDelta;
    fn sub(self, rhs: TimeTicks) -> TimeDelta {
        TimeDelta(self.0.saturating_sub(rhs.0))
    }
}
impl AddAssign<TimeDelta> for TimeTicks {
    fn add_assign(&mut self, rhs: TimeDelta) {
        *self = *self + rhs;
    }
}

// TimeTicks has an unspecified, shared origin. Each sample is the platform's
// reading at the first use plus the time elapsed since, in whole
// microseconds. The elapsed part comes from tokio's clock, which is the
// system monotonic clock in production and the paused clock under test.
struct TicksOrigin {
    instant: tokio::time::Instant,
    base_micros: i64,
}

static TIME_TICKS_ORIGIN: OnceLock<TicksOrigin> = OnceLock::new();

pub fn time_ticks_now() -> TimeTicks {
    let origin = TIME_TICKS_ORIGIN.get_or_init(|| TicksOrigin {
        instant: tokio::time::Instant::now(),
        base_micros: time_ticks_origin_micros(),
    });
    let now = tokio::time::Instant::now();
    // A paused test clock may sit slightly before the shared origin.
    let elapsed = match now.checked_duration_since(origin.instant) {
        Some(d) => i64::try_from(d.as_micros()).unwrap_or(i64::MAX),
        None => -i64::try_from(origin.instant.duration_since(now).as_micros()).unwrap_or(i64::MAX),
    };
    TimeTicks(origin.base_micros.saturating_add(elapsed))
}
