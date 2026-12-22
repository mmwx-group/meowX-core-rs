// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_received_packet_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

/// QuicConnection's constructor.
pub(super) const MAX_ACK_RANGES: usize = 255;
pub(super) const MAX_PACKETS_AFTER_NEW_MISSING: u64 = 4;
pub(super) const ACK_DECIMATION_DELAY: f64 = 0.25;
pub(super) const ACK_REORDERING_THRESHOLD: u64 = 1;

/// One manager per packet number space. The connected UDP socket supplies
/// no ECN metadata. The client does not negotiate ACK_FREQUENCY or IMMEDIATE_ACK.
#[derive(Clone, Debug)]
pub(super) struct ReceivedPacketManager {
    pub(super) peer_least_awaiting: u64,
    pub(super) frame: AckFrame,
    pub(super) updated: bool,
    pub(super) max_ack_ranges: usize,
    pub(super) time_largest_observed: TimeTicks,
    pub(super) least_received: u64,
    pub(super) stats: Rc<QuicConnectionStats>,
    pub(super) num_retransmittable_packets_received_since_last_ack_sent: u64,
    pub(super) frequency: u64,
    pub(super) local_max_ack_delay: TimeDelta,
    pub(super) ack_timeout: TimeTicks,
    pub(super) was_last_packet_missing: bool,
    pub(super) last_sent_largest_acked: u64,
}

impl ReceivedPacketManager {
    pub(super) fn new(stats: Rc<QuicConnectionStats>) -> ReceivedPacketManager {
        ReceivedPacketManager {
            stats,
            peer_least_awaiting: NO_PACKET_NUMBER,
            frame: AckFrame { largest_acked: NO_PACKET_NUMBER, ..Default::default() },
            updated: false,
            max_ack_ranges: 0,
            time_largest_observed: TimeTicks::default(),
            least_received: NO_PACKET_NUMBER,
            num_retransmittable_packets_received_since_last_ack_sent: 0,
            frequency: DEFAULT_RETRANSMITTABLE_PACKETS_BEFORE_ACK,
            local_max_ack_delay: DEFAULT_DELAYED_ACK_TIME,
            ack_timeout: TimeTicks::default(),
            was_last_packet_missing: false,
            last_sent_largest_acked: NO_PACKET_NUMBER,
        }
    }

    pub(super) fn record_packet_received(&mut self, header: &PacketHeader, receipt_time: TimeTicks) {
        let packet_number = header.packet_number;
        self.was_last_packet_missing = self.is_missing(packet_number);
        self.updated = true;

        if largest_acked(&self.frame) != NO_PACKET_NUMBER && largest_acked(&self.frame) > packet_number {
            self.stats.packets_reordered.add(1);
            self.stats.max_sequence_reordering.set(max_bytes(
                self.stats.max_sequence_reordering.get(),
                largest_acked(&self.frame) - packet_number,
            ));
            let reordering_time_us = (receipt_time - self.time_largest_observed).in_microseconds();
            if reordering_time_us > self.stats.max_time_reordering_us.get() {
                self.stats.max_time_reordering_us.set(reordering_time_us);
            }
        }
        if largest_acked(&self.frame) == NO_PACKET_NUMBER || packet_number > largest_acked(&self.frame) {
            self.frame.largest_acked = packet_number;
            self.time_largest_observed = receipt_time;
        }
        self.frame.packets.add(packet_number);
        self.maybe_trim_ack_ranges();

        if self.least_received != NO_PACKET_NUMBER {
            self.least_received = min_bytes(self.least_received, packet_number);
        } else {
            self.least_received = packet_number;
        }
    }

    pub(super) fn maybe_trim_ack_ranges(&mut self) {
        while self.max_ack_ranges > 0 && self.frame.packets.num_intervals() > self.max_ack_ranges {
            self.frame.packets.remove_smallest_interval();
        }
    }

    pub(super) fn is_missing(&self, packet_number: u64) -> bool {
        largest_acked(&self.frame) != NO_PACKET_NUMBER
            && packet_number < largest_acked(&self.frame)
            && !self.frame.packets.contains(packet_number)
    }

    pub(super) fn is_awaiting_packet(&self, packet_number: u64) -> bool {
        is_awaiting_packet(&self.frame, packet_number, self.peer_least_awaiting)
    }

    /// The returned frame is a snapshot of the ACK frame, where C++ and Go
    /// refer to the live one until the packet is serialized.
    pub(super) fn get_updated_ack_frame(&mut self, approximate_now: TimeTicks) -> QuicFrame<'static> {
        if self.time_largest_observed.is_null() {
            self.frame.ack_delay_time = INFINITE_DURATION;
        } else if approximate_now < self.time_largest_observed {
            self.frame.ack_delay_time = TimeDelta::ZERO;
        } else {
            self.frame.ack_delay_time = approximate_now - self.time_largest_observed;
        }
        self.maybe_trim_ack_ranges();
        QuicFrame { typ: F_ACK, ack: Some(Box::new(self.frame.clone())), ..Default::default() }
    }

    pub(super) fn dont_wait_for_packets_before(&mut self, least_unacked: u64) {
        if least_unacked == NO_PACKET_NUMBER {
            return;
        }
        if self.peer_least_awaiting == NO_PACKET_NUMBER || least_unacked > self.peer_least_awaiting {
            self.peer_least_awaiting = least_unacked;
            let packets_updated = self.frame.packets.remove_up_to(least_unacked);
            if packets_updated {
                self.updated = true;
            }
        }
    }

    pub(super) fn get_max_ack_delay(&self, last_received_packet_number: u64, rtt_stats: &RttStats) -> TimeDelta {
        if last_received_packet_number < self.peer_first_sending_packet_number() + MIN_RECEIVED_BEFORE_ACK_DECIMATION
        {
            return self.local_max_ack_delay;
        }
        let ack_delay = min_delta(self.local_max_ack_delay, scale_delta(rtt_stats.minimum, ACK_DECIMATION_DELAY));
        max_delta(ack_delay, ALARM_GRANULARITY)
    }

    pub(super) fn maybe_enable_ack_decimation(&mut self, last_received_packet_number: u64) {
        if last_received_packet_number < self.peer_first_sending_packet_number() + MIN_RECEIVED_BEFORE_ACK_DECIMATION
        {
            return;
        }
        self.frequency = MAX_RETRANSMITTABLE_PACKETS_BEFORE_ACK;
    }

    pub(super) fn maybe_update_ack_timeout(
        &mut self,
        should_last_packet_instigate_acks: bool,
        last_received_packet_number: u64,
        mut last_packet_receipt_time: TimeTicks,
        now: TimeTicks,
        rtt_stats: &RttStats,
    ) {
        if !self.updated {
            return;
        }
        if self.was_last_packet_missing
            && self.last_sent_largest_acked != NO_PACKET_NUMBER
            && self.last_sent_largest_acked >= ACK_REORDERING_THRESHOLD
            && last_received_packet_number <= self.last_sent_largest_acked - ACK_REORDERING_THRESHOLD
        {
            self.ack_timeout = now;
            return;
        }
        if !should_last_packet_instigate_acks {
            return;
        }

        self.num_retransmittable_packets_received_since_last_ack_sent += 1;
        self.maybe_enable_ack_decimation(last_received_packet_number);
        if self.num_retransmittable_packets_received_since_last_ack_sent >= self.frequency {
            self.ack_timeout = now;
            return;
        }
        if self.has_new_missing_packets() {
            self.ack_timeout = now;
            return;
        }

        if now < last_packet_receipt_time {
            last_packet_receipt_time = now;
        }
        let updated_ack_time =
            later(now, last_packet_receipt_time + self.get_max_ack_delay(last_received_packet_number, rtt_stats));
        if self.ack_timeout.is_null() || self.ack_timeout > updated_ack_time {
            self.ack_timeout = updated_ack_time;
        }
    }

    pub(super) fn reset_ack_states(&mut self) {
        self.updated = false;
        self.ack_timeout = TimeTicks::default();
        self.num_retransmittable_packets_received_since_last_ack_sent = 0;
        self.last_sent_largest_acked = largest_acked(&self.frame);
    }

    pub(super) fn has_missing_packets(&self) -> bool {
        if self.frame.packets.empty() {
            return false;
        }
        if self.frame.packets.num_intervals() > 1 {
            return true;
        }
        self.peer_least_awaiting != NO_PACKET_NUMBER && self.frame.packets.min() > self.peer_least_awaiting
    }

    pub(super) fn has_new_missing_packets(&self) -> bool {
        self.has_missing_packets() && self.frame.packets.last_interval_length() <= MAX_PACKETS_AFTER_NEW_MISSING
    }

    pub(super) fn get_largest_observed(&self) -> u64 {
        largest_acked(&self.frame)
    }

    pub(super) fn peer_first_sending_packet_number(&self) -> u64 {
        if self.least_received == NO_PACKET_NUMBER {
            return FIRST_SENDING_PACKET_NUMBER;
        }
        self.least_received
    }

    pub(super) fn is_ack_frame_empty(&self) -> bool {
        self.frame.packets.empty()
    }
}
