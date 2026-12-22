// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/congestion_control/tcp_cubic_sender_bytes.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::internal::base::TimeTicks;

pub(super) const MAX_BURST_BYTES: u64 = 3 * DEFAULT_TCP_MSS;
pub(super) const MIN_CONGESTION_WINDOW: u64 = 2 * DEFAULT_TCP_MSS;
pub(super) const MAX_CONGESTION_WINDOW: u64 = 2000 * DEFAULT_TCP_MSS;

/// GetDefaultCongestionControlType selects kCubicBytes for Chromium's
/// external flags. MIN4, SSLR and NPRR are server-only options.
pub(super) struct TcpCubicSenderBytes {
    pub(super) hybrid_slow_start: HybridSlowStart,
    pub(super) prr: PrrSender,
    pub(super) rtt_stats: Rc<RefCell<RttStats>>,
    pub(super) stats: Rc<QuicConnectionStats>,
    pub(super) largest_sent_packet_number: u64,
    pub(super) largest_acked_packet_number: u64,
    pub(super) largest_sent_at_last_cutback: u64,
    pub(super) last_cutback_exited_slow_start: bool,
    pub(super) cubic: CubicBytes,
    pub(super) window: u64,
    pub(super) threshold: u64,
}

impl TcpCubicSenderBytes {
    pub(super) fn new(rtt: Rc<RefCell<RttStats>>, stats: Rc<QuicConnectionStats>) -> TcpCubicSenderBytes {
        TcpCubicSenderBytes {
            stats,
            rtt_stats: rtt,
            largest_sent_packet_number: NO_PACKET_NUMBER,
            largest_acked_packet_number: NO_PACKET_NUMBER,
            largest_sent_at_last_cutback: NO_PACKET_NUMBER,
            last_cutback_exited_slow_start: false,
            hybrid_slow_start: HybridSlowStart::new(),
            prr: PrrSender::default(),
            cubic: CubicBytes::new(),
            window: INITIAL_CONGESTION_WINDOW * DEFAULT_TCP_MSS,
            threshold: MAX_CONGESTION_WINDOW,
        }
    }

    pub(super) fn on_congestion_event(
        &mut self,
        rtt_updated: bool,
        prior_in_flight: u64,
        event_time: TimeTicks,
        acked_packets: &[AckedPacket],
        lost_packets: &[LostPacket],
    ) {
        if rtt_updated && self.in_slow_start() {
            let (latest, minimum) = {
                let rtt = self.rtt_stats.borrow();
                (rtt.latest, rtt.minimum)
            };
            let window = self.get_congestion_window() / DEFAULT_TCP_MSS;
            if self.hybrid_slow_start.should_exit_slow_start(latest, minimum, window) {
                self.exit_slow_start();
            }
        }

        for lost_packet in lost_packets {
            self.on_packet_lost(lost_packet.number, lost_packet.bytes as u64, prior_in_flight);
        }
        for acked_packet in acked_packets {
            self.on_packet_acked(acked_packet.number, acked_packet.bytes as u64, prior_in_flight, event_time);
        }
    }

    pub(super) fn on_packet_acked(
        &mut self,
        acked_packet_number: u64,
        acked_bytes: u64,
        prior_in_flight: u64,
        event_time: TimeTicks,
    ) {
        update_max_packet_number(&mut self.largest_acked_packet_number, acked_packet_number);
        if self.in_recovery() {
            self.prr.on_packet_acked(acked_bytes);
            return;
        }

        self.maybe_increase_cwnd(acked_packet_number, acked_bytes, prior_in_flight, event_time);
        if self.in_slow_start() {
            self.hybrid_slow_start.on_packet_acked(acked_packet_number);
        }
    }

    pub(super) fn on_packet_sent(
        &mut self,
        _: TimeTicks,
        _: u64,
        packet_number: u64,
        bytes: u64,
        is_retransmittable: bool,
    ) {
        if self.in_slow_start() {
            self.stats.slowstart_packets_sent.add(1);
        }
        if !is_retransmittable {
            return;
        }
        if self.in_recovery() {
            self.prr.on_packet_sent(bytes);
        }

        self.largest_sent_packet_number = packet_number;
        self.hybrid_slow_start.on_packet_sent(packet_number);
    }

    pub(super) fn can_send(&self, bytes_in_flight: u64) -> bool {
        if self.in_recovery() {
            return self.prr.can_send(self.get_congestion_window(), bytes_in_flight, self.get_slow_start_threshold());
        }
        if self.get_congestion_window() > bytes_in_flight {
            return true;
        }
        false
    }

    pub(super) fn pacing_rate(&self, _: u64) -> Bandwidth {
        let srtt = self.rtt_stats.borrow().smoothed_or_initial_rtt();
        let rate = bandwidth_from_bytes_and_time_delta(self.get_congestion_window(), srtt);
        if self.in_slow_start() {
            return rate.times(2.0);
        }
        rate.times(1.25)
    }

    pub(super) fn bandwidth_estimate(&self) -> Bandwidth {
        let srtt = self.rtt_stats.borrow().smoothed;
        if srtt.is_zero() {
            return Bandwidth(0);
        }
        bandwidth_from_bytes_and_time_delta(self.get_congestion_window(), srtt)
    }

    pub(super) fn in_slow_start(&self) -> bool {
        self.get_congestion_window() < self.get_slow_start_threshold()
    }

    pub(super) fn is_cwnd_limited(&self, bytes_in_flight: u64) -> bool {
        let congestion_window = self.get_congestion_window();
        if bytes_in_flight >= congestion_window {
            return true;
        }
        let available_bytes = congestion_window - bytes_in_flight;
        let slow_start_limited = self.in_slow_start() && bytes_in_flight > congestion_window / 2;
        slow_start_limited || available_bytes <= MAX_BURST_BYTES
    }

    pub(super) fn in_recovery(&self) -> bool {
        self.largest_acked_packet_number != NO_PACKET_NUMBER
            && self.largest_sent_at_last_cutback != NO_PACKET_NUMBER
            && self.largest_acked_packet_number <= self.largest_sent_at_last_cutback
    }

    pub(super) fn exit_slow_start(&mut self) {
        self.threshold = self.window;
    }

    pub(super) fn on_packet_lost(&mut self, packet_number: u64, lost_bytes: u64, prior_in_flight: u64) {
        if self.largest_sent_at_last_cutback != NO_PACKET_NUMBER && packet_number <= self.largest_sent_at_last_cutback
        {
            if self.last_cutback_exited_slow_start {
                self.stats.slowstart_packets_lost.add(1);
                self.stats.slowstart_bytes_lost.add(lost_bytes);
            }
            return;
        }

        self.stats.tcp_loss_events.add(1);
        self.last_cutback_exited_slow_start = self.in_slow_start();
        if self.in_slow_start() {
            self.stats.slowstart_packets_lost.add(1);
        }

        self.prr.on_packet_lost(prior_in_flight);
        self.window = self.cubic.congestion_window_after_packet_loss(self.window);
        if self.window < MIN_CONGESTION_WINDOW {
            self.window = MIN_CONGESTION_WINDOW;
        }
        self.threshold = self.window;
        self.largest_sent_at_last_cutback = self.largest_sent_packet_number;
    }

    pub(super) fn get_congestion_window(&self) -> u64 {
        self.window
    }

    pub(super) fn get_slow_start_threshold(&self) -> u64 {
        self.threshold
    }

    pub(super) fn maybe_increase_cwnd(
        &mut self,
        _: u64,
        acked_bytes: u64,
        prior_in_flight: u64,
        event_time: TimeTicks,
    ) {
        if !self.is_cwnd_limited(prior_in_flight) {
            self.cubic.on_application_limited();
            return;
        }
        if self.window >= MAX_CONGESTION_WINDOW {
            return;
        }

        if self.in_slow_start() {
            self.window += DEFAULT_TCP_MSS;
            return;
        }

        let minimum = self.rtt_stats.borrow().minimum;
        self.window = min_bytes(
            MAX_CONGESTION_WINDOW,
            self.cubic.congestion_window_after_ack(acked_bytes, self.window, minimum, event_time),
        );
    }
}
