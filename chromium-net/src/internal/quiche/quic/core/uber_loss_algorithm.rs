// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/congestion_control/uber_loss_algorithm.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::internal::base::TimeTicks;

pub(super) struct UberLossAlgorithm {
    pub(super) general_loss_algorithms: [GeneralLossAlgorithm; SPACE_COUNT],
    pub(super) min_rtt_available: bool,
    /// The general algorithms report reordering to their parent; they share
    /// this flag instead of pointing back at it.
    pub(super) reorder_happened: Rc<Cell<bool>>,
}

impl UberLossAlgorithm {
    pub(super) fn new() -> UberLossAlgorithm {
        let reorder_happened = Rc::new(Cell::new(false));
        UberLossAlgorithm {
            general_loss_algorithms: PacketNumberSpace::ALL.map(|space| {
                let mut general = GeneralLossAlgorithm::new();
                general.initialize(space, Some(reorder_happened.clone()));
                general
            }),
            min_rtt_available: false,
            reorder_happened,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn detect_losses(
        &mut self,
        unacked_packets: &UnackedPacketMap,
        now: TimeTicks,
        rtt_stats: &RttStats,
        _: u64,
        packets_acked: &[AckedPacket],
        packets_lost: &mut Vec<LostPacket>,
    ) -> LossDetectionStats {
        let mut overall_stats = LossDetectionStats::default();

        for i in PacketNumberSpace::ALL {
            let largest_acked = unacked_packets.get_largest_acked_of_packet_number_space(i);
            if largest_acked == NO_PACKET_NUMBER || unacked_packets.least.get() > largest_acked {
                continue;
            }
            let stats = self.general_loss_algorithms[i.idx()].detect_losses(
                unacked_packets,
                now,
                rtt_stats,
                largest_acked,
                packets_acked,
                packets_lost,
            );
            overall_stats.sent_packets_max_sequence_reordering = max_bytes(
                overall_stats.sent_packets_max_sequence_reordering,
                stats.sent_packets_max_sequence_reordering,
            );
            overall_stats.sent_packets_num_borderline_time_reorderings +=
                stats.sent_packets_num_borderline_time_reorderings;
            overall_stats.total_loss_detection_response_time += stats.total_loss_detection_response_time;
        }
        overall_stats
    }

    pub(super) fn get_loss_timeout(&self) -> TimeTicks {
        let mut loss_timeout = TimeTicks::default();
        for general in &self.general_loss_algorithms {
            let timeout = general.get_loss_timeout();
            if loss_timeout.is_null() {
                loss_timeout = timeout;
                continue;
            }
            if !timeout.is_null() {
                loss_timeout = earlier(loss_timeout, timeout);
            }
        }
        loss_timeout
    }

    /// The client installs no LossDetectionTuner. MaybeStartTuning returns
    /// immediately once the signal has been recorded.
    pub(super) fn on_min_rtt_available(&mut self) {
        self.min_rtt_available = true;
    }

    pub(super) fn spurious_loss_detected(
        &mut self,
        unacked_packets: &UnackedPacketMap,
        rtt: &RttStats,
        ack_receive_time: TimeTicks,
        packet_number: u64,
        previous_largest_acked: u64,
    ) {
        let space = unacked_packets.get_packet_number_space(packet_number);
        self.general_loss_algorithms[space.idx()].spurious_loss_detected(
            unacked_packets,
            rtt,
            ack_receive_time,
            packet_number,
            previous_largest_acked,
        );
    }

    pub(super) fn reset_loss_detection(&mut self, space: PacketNumberSpace) {
        if space >= PacketNumberSpace::SpaceCount {
            return;
        }
        self.general_loss_algorithms[space.idx()].reset();
    }
}
