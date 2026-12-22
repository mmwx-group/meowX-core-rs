// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/congestion_control/general_loss_algorithm.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

pub(super) const DEFAULT_LOSS_DELAY_SHIFT: i32 = 2;

pub(super) fn detection_response_time(rtt: TimeDelta, send_time: TimeTicks, detection_time: TimeTicks) -> f32 {
    if detection_time <= send_time || rtt.is_zero() {
        return 1.0;
    }
    let send_to_detection_us = (detection_time - send_time).in_microseconds() as f32;
    send_to_detection_us / rtt.in_microseconds() as f32
}

pub(super) fn get_max_rtt(rtt_stats: &RttStats) -> TimeDelta {
    max_delta(ALARM_GRANULARITY, max_delta(rtt_stats.previous, rtt_stats.latest))
}

/// The ORIG client retains GeneralLossAlgorithm's default time threshold
/// and adaptive packet threshold. It sends neither ILD0..4 nor RUNT.
pub(super) struct GeneralLossAlgorithm {
    /// UberLossAlgorithm::reorder_happened of the parent.
    pub(super) parent: Option<Rc<Cell<bool>>>,
    pub(super) loss_detection_timeout: TimeTicks,
    pub(super) reordering_shift: i32,
    pub(super) reordering_threshold: u64,
    pub(super) use_adaptive_reordering_threshold: bool,
    pub(super) use_adaptive_time_threshold: bool,
    pub(super) use_packet_threshold_for_runt_packets: bool,
    pub(super) least_in_flight: u64,
    pub(super) packet_number_space: PacketNumberSpace,
}

impl GeneralLossAlgorithm {
    pub(super) fn new() -> GeneralLossAlgorithm {
        GeneralLossAlgorithm {
            parent: None,
            loss_detection_timeout: TimeTicks::default(),
            reordering_shift: DEFAULT_LOSS_DELAY_SHIFT,
            reordering_threshold: DEFAULT_PACKET_REORDERING_THRESHOLD,
            use_adaptive_reordering_threshold: true,
            use_adaptive_time_threshold: false,
            use_packet_threshold_for_runt_packets: true,
            least_in_flight: FIRST_SENDING_PACKET_NUMBER,
            packet_number_space: PacketNumberSpace::SpaceCount,
        }
    }

    pub(super) fn detect_losses(
        &mut self,
        unacked_packets: &UnackedPacketMap,
        now: TimeTicks,
        rtt_stats: &RttStats,
        largest_newly_acked: u64,
        packets_acked: &[AckedPacket],
        packets_lost: &mut Vec<LostPacket>,
    ) -> LossDetectionStats {
        let mut detection_stats = LossDetectionStats::default();

        self.loss_detection_timeout = TimeTicks::default();
        if !packets_acked.is_empty()
            && self.least_in_flight != NO_PACKET_NUMBER
            && packets_acked[0].number == self.least_in_flight
        {
            if packets_acked[packets_acked.len() - 1].number == largest_newly_acked
                && self.least_in_flight + packets_acked.len() as u64 - 1 == largest_newly_acked
            {
                self.least_in_flight = largest_newly_acked + 1;
                return detection_stats;
            }
            for acked in packets_acked {
                if acked.number != self.least_in_flight {
                    break;
                }
                self.least_in_flight += 1;
            }
        }

        let max_rtt = get_max_rtt(rtt_stats);
        let mut packet_number = unacked_packets.least.get();
        if self.least_in_flight != NO_PACKET_NUMBER
            && self.least_in_flight >= packet_number
            && self.least_in_flight <= unacked_packets.largest_sent.get().wrapping_add(1)
        {
            packet_number = self.least_in_flight;
        }
        self.least_in_flight = NO_PACKET_NUMBER;
        let packets = unacked_packets.packets.borrow();
        let first = packet_number - unacked_packets.least.get();
        for (i, packet_number) in (first..packets.size() as u64).zip(packet_number..=largest_newly_acked) {
            let info = packets.at(i as usize);
            if get_packet_number_space(info.level) != self.packet_number_space {
                continue;
            }
            if !info.in_flight {
                continue;
            }

            if largest_newly_acked != packet_number {
                if let Some(reorder_happened) = &self.parent {
                    reorder_happened.set(true);
                }
            }
            if largest_newly_acked - packet_number > detection_stats.sent_packets_max_sequence_reordering {
                detection_stats.sent_packets_max_sequence_reordering = largest_newly_acked - packet_number;
            }

            let skip_packet_threshold_detection = !self.use_packet_threshold_for_runt_packets
                && info.bytes > unacked_packets.get_transmission_info(largest_newly_acked).bytes;
            if !skip_packet_threshold_detection && largest_newly_acked - packet_number >= self.reordering_threshold {
                packets_lost.push(LostPacket { number: packet_number, bytes: info.bytes });
                detection_stats.total_loss_detection_response_time +=
                    detection_response_time(max_rtt, info.sent, now);
                continue;
            }

            let loss_delay = max_rtt + microseconds(max_rtt.in_microseconds() >> self.reordering_shift);
            let when_lost = info.sent + loss_delay;
            if now < when_lost {
                if now >= info.sent + max_rtt + microseconds(max_rtt.in_microseconds() >> (self.reordering_shift + 1))
                {
                    detection_stats.sent_packets_num_borderline_time_reorderings += 1;
                }
                self.loss_detection_timeout = when_lost;
                if self.least_in_flight == NO_PACKET_NUMBER {
                    self.least_in_flight = packet_number;
                }
                break;
            }
            packets_lost.push(LostPacket { number: packet_number, bytes: info.bytes });
            detection_stats.total_loss_detection_response_time += detection_response_time(max_rtt, info.sent, now);
        }
        if self.least_in_flight == NO_PACKET_NUMBER {
            self.least_in_flight = largest_newly_acked + 1;
        }
        detection_stats
    }

    pub(super) fn get_loss_timeout(&self) -> TimeTicks {
        self.loss_detection_timeout
    }

    pub(super) fn spurious_loss_detected(
        &mut self,
        unacked_packets: &UnackedPacketMap,
        rtt: &RttStats,
        ack_receive_time: TimeTicks,
        packet_number: u64,
        previous_largest_acked: u64,
    ) {
        if self.use_adaptive_time_threshold && self.reordering_shift > 0 {
            let time_needed = ack_receive_time - unacked_packets.get_transmission_info(packet_number).sent;
            let max_rtt = max_delta(rtt.previous, rtt.latest);
            while max_rtt + microseconds(max_rtt.in_microseconds() >> self.reordering_shift) < time_needed
                && self.reordering_shift > 0
            {
                self.reordering_shift -= 1;
            }
        }
        if self.use_adaptive_reordering_threshold {
            self.reordering_threshold = max_bytes(
                self.reordering_threshold,
                previous_largest_acked.wrapping_sub(packet_number).wrapping_add(1),
            );
        }
    }

    pub(super) fn initialize(&mut self, space: PacketNumberSpace, parent: Option<Rc<Cell<bool>>>) {
        self.parent = parent;
        if self.packet_number_space < PacketNumberSpace::SpaceCount {
            return;
        }
        self.packet_number_space = space;
    }

    pub(super) fn reset(&mut self) {
        self.loss_detection_timeout = TimeTicks::default();
        self.least_in_flight = NO_PACKET_NUMBER;
    }
}
