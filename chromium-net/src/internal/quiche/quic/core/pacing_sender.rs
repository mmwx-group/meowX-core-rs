// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/congestion_control/pacing_sender.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

pub(super) const INITIAL_UNPACED_BURST: u32 = 10;
pub(super) const LUMPY_PACING_SIZE: u64 = 2;
pub(super) const LUMPY_PACING_CWND_FRACTION: f64 = 0.25;
pub(super) const LUMPY_PACING_MIN_BANDWIDTH_KBPS: i64 = 1200;

pub(super) struct PacingSender {
    pub(super) sender: TcpCubicSenderBytes,
    pub(super) max_pacing_rate: Bandwidth,
    pub(super) burst_tokens: u32,
    pub(super) ideal_next_packet_send_time: TimeTicks,
    pub(super) initial_burst_size: u32,
    pub(super) lumpy_tokens: u32,
    pub(super) pacing_limited: bool,
}

impl PacingSender {
    pub(super) fn new(rtt: Rc<RefCell<RttStats>>, stats: Rc<QuicConnectionStats>) -> PacingSender {
        PacingSender {
            sender: TcpCubicSenderBytes::new(rtt, stats),
            max_pacing_rate: Bandwidth(0),
            burst_tokens: INITIAL_UNPACED_BURST,
            ideal_next_packet_send_time: TimeTicks::default(),
            initial_burst_size: INITIAL_UNPACED_BURST,
            lumpy_tokens: 0,
            pacing_limited: false,
        }
    }

    pub(super) fn on_congestion_event(
        &mut self,
        rtt_updated: bool,
        bytes_in_flight: u64,
        event_time: TimeTicks,
        acked_packets: &[AckedPacket],
        lost_packets: &[LostPacket],
    ) {
        if !lost_packets.is_empty() {
            self.burst_tokens = 0;
        }
        self.sender.on_congestion_event(rtt_updated, bytes_in_flight, event_time, acked_packets, lost_packets);
    }

    pub(super) fn on_packet_sent(
        &mut self,
        sent_time: TimeTicks,
        bytes_in_flight: u64,
        packet_number: u64,
        bytes: u64,
        has_retransmittable_data: bool,
    ) {
        self.sender.on_packet_sent(sent_time, bytes_in_flight, packet_number, bytes, has_retransmittable_data);
        if !has_retransmittable_data {
            return;
        }

        // quic_pacing_remove_non_initial_burst is disabled in Chromium.
        if bytes_in_flight == 0 && !self.sender.in_recovery() {
            self.burst_tokens =
                min_bytes(self.initial_burst_size as u64, self.sender.get_congestion_window() / DEFAULT_TCP_MSS)
                    as u32;
        }
        if self.burst_tokens > 0 {
            self.burst_tokens -= 1;
            self.ideal_next_packet_send_time = TimeTicks::default();
            self.pacing_limited = false;
            return;
        }

        let delay = self.pacing_rate(bytes_in_flight + bytes).transfer_time(bytes);
        if !self.pacing_limited || self.lumpy_tokens == 0 {
            self.lumpy_tokens = max_bytes(
                1,
                min_bytes(
                    LUMPY_PACING_SIZE,
                    (self.sender.get_congestion_window() as f64 * LUMPY_PACING_CWND_FRACTION / DEFAULT_TCP_MSS as f64)
                        as u64,
                ),
            ) as u32;
            if self.sender.bandwidth_estimate() < bandwidth_from_k_bits_per_second(LUMPY_PACING_MIN_BANDWIDTH_KBPS) {
                self.lumpy_tokens = 1;
            }
            if bytes_in_flight + bytes >= self.sender.get_congestion_window() {
                self.lumpy_tokens = 1;
            }
        }
        self.lumpy_tokens -= 1;
        if self.pacing_limited {
            self.ideal_next_packet_send_time = self.ideal_next_packet_send_time + delay;
        } else {
            self.ideal_next_packet_send_time = later(self.ideal_next_packet_send_time + delay, sent_time + delay);
        }
        self.pacing_limited = self.sender.can_send(bytes_in_flight + bytes);
    }

    pub(super) fn on_application_limited(&mut self) {
        self.pacing_limited = false;
    }

    pub(super) fn set_burst_tokens(&mut self, burst_tokens: u32) {
        self.initial_burst_size = burst_tokens;
        self.burst_tokens =
            min_bytes(self.initial_burst_size as u64, self.sender.get_congestion_window() / DEFAULT_TCP_MSS) as u32;
    }

    pub(super) fn time_until_send(&self, now: TimeTicks, bytes_in_flight: u64) -> TimeDelta {
        if !self.sender.can_send(bytes_in_flight) {
            return INFINITE_DURATION;
        }
        if self.burst_tokens > 0 || bytes_in_flight == 0 || self.lumpy_tokens > 0 {
            return TimeDelta::ZERO;
        }
        if self.ideal_next_packet_send_time > now + ALARM_GRANULARITY {
            return self.ideal_next_packet_send_time - now;
        }
        TimeDelta::ZERO
    }

    pub(super) fn pacing_rate(&self, bytes_in_flight: u64) -> Bandwidth {
        let rate = self.sender.pacing_rate(bytes_in_flight);
        if self.max_pacing_rate != Bandwidth(0) && self.max_pacing_rate < rate {
            return self.max_pacing_rate;
        }
        rate
    }
}
