// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/congestion_control/hybrid_slow_start.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::TimeDelta;

pub(super) const HYBRID_START_LOW_WINDOW: u64 = 16;
pub(super) const HYBRID_START_MIN_SAMPLES: u32 = 8;
pub(super) const HYBRID_START_DELAY_FACTOR_EXP: u32 = 3;
pub(super) const HYBRID_START_DELAY_MIN_THRESHOLD_US: i64 = 4000;
pub(super) const HYBRID_START_DELAY_MAX_THRESHOLD_US: i64 = 16000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub(super) enum HystartState {
    HystartNotFound = 0,
    HystartDelay,
}

#[derive(Clone, Debug)]
pub(super) struct HybridSlowStart {
    pub(super) started: bool,
    pub(super) hystart_found: HystartState,
    pub(super) last_sent_packet_number: u64,
    pub(super) end_packet_number: u64,
    pub(super) rtt_sample_count: u32,
    pub(super) current_min_rtt: TimeDelta,
}

impl HybridSlowStart {
    pub(super) fn new() -> HybridSlowStart {
        HybridSlowStart {
            started: false,
            hystart_found: HystartState::HystartNotFound,
            last_sent_packet_number: NO_PACKET_NUMBER,
            end_packet_number: NO_PACKET_NUMBER,
            rtt_sample_count: 0,
            current_min_rtt: TimeDelta::ZERO,
        }
    }

    pub(super) fn on_packet_acked(&mut self, acked_packet_number: u64) {
        if self.is_end_of_round(acked_packet_number) {
            self.started = false;
        }
    }

    pub(super) fn on_packet_sent(&mut self, packet_number: u64) {
        self.last_sent_packet_number = packet_number;
    }

    pub(super) fn start_receive_round(&mut self, last_sent: u64) {
        self.end_packet_number = last_sent;
        self.current_min_rtt = TimeDelta::ZERO;
        self.rtt_sample_count = 0;
        self.started = true;
    }

    pub(super) fn is_end_of_round(&self, ack: u64) -> bool {
        self.end_packet_number == NO_PACKET_NUMBER || self.end_packet_number <= ack
    }

    pub(super) fn should_exit_slow_start(
        &mut self,
        latest_rtt: TimeDelta,
        min_rtt: TimeDelta,
        congestion_window: u64,
    ) -> bool {
        if !self.started {
            self.start_receive_round(self.last_sent_packet_number);
        }

        if self.hystart_found != HystartState::HystartNotFound {
            return true;
        }

        self.rtt_sample_count = self.rtt_sample_count.wrapping_add(1);
        if self.rtt_sample_count <= HYBRID_START_MIN_SAMPLES
            && (self.current_min_rtt.is_zero() || self.current_min_rtt > latest_rtt)
        {
            self.current_min_rtt = latest_rtt;
        }
        if self.rtt_sample_count == HYBRID_START_MIN_SAMPLES {
            let min_rtt_increase_threshold_us = (min_rtt.in_microseconds() >> HYBRID_START_DELAY_FACTOR_EXP)
                .min(HYBRID_START_DELAY_MAX_THRESHOLD_US)
                .max(HYBRID_START_DELAY_MIN_THRESHOLD_US);
            let min_rtt_increase_threshold = microseconds(min_rtt_increase_threshold_us);
            if self.current_min_rtt > min_rtt + min_rtt_increase_threshold {
                self.hystart_found = HystartState::HystartDelay;
            }
        }
        congestion_window >= HYBRID_START_LOW_WINDOW && self.hystart_found != HystartState::HystartNotFound
    }
}
