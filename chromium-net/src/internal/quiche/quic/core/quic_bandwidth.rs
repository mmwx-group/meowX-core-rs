// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_bandwidth.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::TimeDelta;

/// QuicBandwidth stores a nonnegative, signed bit rate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Bandwidth(pub(super) i64);

pub(super) fn bandwidth_from_k_bits_per_second(k_bits_per_second: i64) -> Bandwidth {
    Bandwidth(k_bits_per_second.wrapping_mul(1000))
}

pub(super) fn bandwidth_from_bytes_and_time_delta(bytes: u64, delta: TimeDelta) -> Bandwidth {
    if bytes == 0 {
        return Bandwidth(0);
    }
    // A host duration shorter than the source clock tick would divide by zero.
    if delta.in_microseconds() <= 0 {
        return Bandwidth(0);
    }
    let num_micro_bits = 8u64.wrapping_mul(bytes).wrapping_mul(NUM_MICROS_PER_SECOND as u64) as i64;
    if num_micro_bits < delta.in_microseconds() {
        return Bandwidth(1);
    }
    Bandwidth(num_micro_bits / delta.in_microseconds())
}

impl Bandwidth {
    pub(super) fn transfer_time(self, bytes: u64) -> TimeDelta {
        if self.0 == 0 {
            return TimeDelta::ZERO;
        }
        microseconds((bytes.wrapping_mul(8).wrapping_mul(NUM_MICROS_PER_SECOND as u64) / self.0 as u64) as i64)
    }

    /// operator*(QuicBandwidth, float) rounds after the float multiplication.
    pub(super) fn times(self, factor: f32) -> Bandwidth {
        Bandwidth(((self.0 as f32 * factor) as f64).round() as i64)
    }
}
