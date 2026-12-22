// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/frames/quic_ack_frame.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::TimeDelta;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct PacketNumberQueue(pub(super) IntervalSet);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct EcnCounts {
    pub(super) ect0: u64,
    pub(super) ect1: u64,
    pub(super) ce: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct AckFrame {
    pub(super) largest_acked: u64,
    pub(super) ack_delay_time: TimeDelta,
    pub(super) packets: PacketNumberQueue,
    pub(super) ecn_counters: Option<EcnCounts>,
}

pub(super) fn largest_acked(frame: &AckFrame) -> u64 {
    frame.largest_acked
}

pub(super) fn is_awaiting_packet(frame: &AckFrame, packet_number: u64, peer_least_packet_awaiting_ack: u64) -> bool {
    (peer_least_packet_awaiting_ack == NO_PACKET_NUMBER || packet_number >= peer_least_packet_awaiting_ack)
        && !frame.packets.contains(packet_number)
}

impl PacketNumberQueue {
    pub(super) fn add(&mut self, packet_number: u64) {
        if packet_number == NO_PACKET_NUMBER {
            return;
        }
        self.0.add_optimized_for_append(packet_number, packet_number + 1);
    }

    pub(super) fn add_range(&mut self, lower: u64, higher: u64) {
        if lower == NO_PACKET_NUMBER || higher == NO_PACKET_NUMBER || lower >= higher {
            return;
        }
        self.0.add_optimized_for_append(lower, higher);
    }

    pub(super) fn remove_up_to(&mut self, higher: u64) -> bool {
        if higher == NO_PACKET_NUMBER || self.empty() {
            return false;
        }
        self.0.trim_less_than(higher)
    }

    pub(super) fn remove_smallest_interval(&mut self) {
        self.0.pop_front();
    }

    pub(super) fn contains(&self, packet_number: u64) -> bool {
        if packet_number == NO_PACKET_NUMBER {
            return false;
        }
        self.0.contains(packet_number)
    }

    pub(super) fn empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(super) fn min(&self) -> u64 {
        self.0[0].lo
    }
    pub(super) fn max(&self) -> u64 {
        self.0[self.0.len() - 1].hi - 1
    }
    pub(super) fn num_intervals(&self) -> usize {
        self.0.len()
    }
    pub(super) fn last_interval_length(&self) -> u64 {
        self.0[self.0.len() - 1].length()
    }
}
