// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/congestion_control/cubic_bytes.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

pub(super) const CUBE_SCALE: u32 = 40;
pub(super) const CUBE_CONGESTION_WINDOW_SCALE: u64 = 410;
pub(super) const CUBE_FACTOR: u64 = (1 << CUBE_SCALE) / CUBE_CONGESTION_WINDOW_SCALE / DEFAULT_TCP_MSS;
pub(super) const DEFAULT_CUBIC_BACKOFF_FACTOR: f32 = 0.7;
pub(super) const BETA_LAST_MAX: f32 = 0.85;
pub(super) const DEFAULT_NUM_CONNECTIONS: i32 = 2;

#[derive(Clone, Debug)]
pub(super) struct CubicBytes {
    pub(super) num_connections: i32,
    pub(super) epoch: TimeTicks,
    pub(super) last_max_congestion_window: u64,
    pub(super) acked_bytes_count: u64,
    pub(super) estimated_tcp_congestion_window: u64,
    pub(super) origin_point_congestion_window: u64,
    pub(super) time_to_origin_point: u32,
    pub(super) last_target_congestion_window: u64,
}

impl CubicBytes {
    pub(super) fn new() -> CubicBytes {
        CubicBytes {
            num_connections: DEFAULT_NUM_CONNECTIONS,
            epoch: TimeTicks::default(),
            last_max_congestion_window: 0,
            acked_bytes_count: 0,
            estimated_tcp_congestion_window: 0,
            origin_point_congestion_window: 0,
            time_to_origin_point: 0,
            last_target_congestion_window: 0,
        }
    }

    pub(super) fn alpha(&self) -> f32 {
        let beta = self.beta();
        (3 * self.num_connections * self.num_connections) as f32 * (1.0 - beta) / (1.0 + beta)
    }

    pub(super) fn beta(&self) -> f32 {
        ((self.num_connections - 1) as f32 + DEFAULT_CUBIC_BACKOFF_FACTOR) / self.num_connections as f32
    }

    pub(super) fn beta_last_max(&self) -> f32 {
        ((self.num_connections - 1) as f32 + BETA_LAST_MAX) / self.num_connections as f32
    }

    pub(super) fn reset_cubic_state(&mut self) {
        *self = CubicBytes { num_connections: self.num_connections, ..CubicBytes::new() };
    }

    pub(super) fn on_application_limited(&mut self) {
        self.epoch = TimeTicks::default();
    }

    pub(super) fn congestion_window_after_packet_loss(&mut self, current_congestion_window: u64) -> u64 {
        if current_congestion_window + DEFAULT_TCP_MSS < self.last_max_congestion_window {
            self.last_max_congestion_window =
                (self.beta_last_max() * current_congestion_window as f32) as i32 as u64;
        } else {
            self.last_max_congestion_window = current_congestion_window;
        }

        self.epoch = TimeTicks::default();
        (current_congestion_window as f32 * self.beta()) as i32 as u64
    }

    pub(super) fn congestion_window_after_ack(
        &mut self,
        acked_bytes: u64,
        current_congestion_window: u64,
        delay_min: TimeDelta,
        event_time: TimeTicks,
    ) -> u64 {
        self.acked_bytes_count += acked_bytes;

        if self.epoch.is_null() {
            self.epoch = event_time;
            self.acked_bytes_count = acked_bytes;
            self.estimated_tcp_congestion_window = current_congestion_window;
            if self.last_max_congestion_window <= current_congestion_window {
                self.time_to_origin_point = 0;
                self.origin_point_congestion_window = current_congestion_window;
            } else {
                self.time_to_origin_point =
                    ((CUBE_FACTOR * (self.last_max_congestion_window - current_congestion_window)) as f64).cbrt()
                        as u32;
                self.origin_point_congestion_window = self.last_max_congestion_window;
            }
        }

        // Time in 1/1024 second units from the start of the epoch.
        let elapsed_time = ((event_time + delay_min - self.epoch).in_microseconds() << 10) / NUM_MICROS_PER_SECOND;
        let mut difference = self.time_to_origin_point as i64 - elapsed_time;
        if difference < 0 {
            difference = -difference;
        }
        let offset = difference as u64;
        let delta_congestion_window = CUBE_CONGESTION_WINDOW_SCALE
            .wrapping_mul(offset)
            .wrapping_mul(offset)
            .wrapping_mul(offset)
            .wrapping_mul(DEFAULT_TCP_MSS)
            >> CUBE_SCALE;

        let add_delta = elapsed_time > self.time_to_origin_point as i64;
        let mut target_congestion_window = if add_delta {
            self.origin_point_congestion_window.wrapping_add(delta_congestion_window)
        } else {
            self.origin_point_congestion_window.wrapping_sub(delta_congestion_window)
        };
        target_congestion_window =
            min_bytes(target_congestion_window, current_congestion_window + self.acked_bytes_count / 2);

        // The C++ compound assignment rounds the entire sum to float before
        // converting back to a byte count.
        self.estimated_tcp_congestion_window = (self.estimated_tcp_congestion_window as f32
            + self.acked_bytes_count as f32 * (self.alpha() * DEFAULT_TCP_MSS as f32)
                / self.estimated_tcp_congestion_window as f32) as u64;
        self.acked_bytes_count = 0;
        self.last_target_congestion_window = target_congestion_window;
        if target_congestion_window < self.estimated_tcp_congestion_window {
            target_congestion_window = self.estimated_tcp_congestion_window;
        }

        target_congestion_window
    }
}
