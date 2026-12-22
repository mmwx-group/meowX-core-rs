// Copyright 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/uber_received_packet_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::TimeTicks;

pub(super) struct UberReceivedPacketManager {
    pub(super) received_packet_managers: [ReceivedPacketManager; SPACE_COUNT],
    pub(super) supports_multiple_packet_number_spaces: bool,
}

impl UberReceivedPacketManager {
    pub(super) fn new(stats: Rc<QuicConnectionStats>) -> UberReceivedPacketManager {
        UberReceivedPacketManager {
            received_packet_managers: std::array::from_fn(|_| ReceivedPacketManager::new(stats.clone())),
            supports_multiple_packet_number_spaces: false,
        }
    }

    /// The manager of a space, or the first one before the spaces are enabled.
    fn manager(&self, space: PacketNumberSpace) -> &ReceivedPacketManager {
        if !self.supports_multiple_packet_number_spaces {
            return &self.received_packet_managers[0];
        }
        &self.received_packet_managers[space.idx()]
    }

    fn manager_mut(&mut self, space: PacketNumberSpace) -> &mut ReceivedPacketManager {
        if !self.supports_multiple_packet_number_spaces {
            return &mut self.received_packet_managers[0];
        }
        &mut self.received_packet_managers[space.idx()]
    }

    pub(super) fn is_awaiting_packet(&self, decrypted_level: EncryptionLevel, packet_number: u64) -> bool {
        self.manager(get_packet_number_space(decrypted_level)).is_awaiting_packet(packet_number)
    }

    pub(super) fn get_updated_ack_frame(
        &mut self,
        space: PacketNumberSpace,
        approximate_now: TimeTicks,
    ) -> QuicFrame<'static> {
        self.manager_mut(space).get_updated_ack_frame(approximate_now)
    }

    pub(super) fn record_packet_received(
        &mut self,
        decrypted_level: EncryptionLevel,
        header: &PacketHeader,
        receipt_time: TimeTicks,
    ) {
        self.manager_mut(get_packet_number_space(decrypted_level)).record_packet_received(header, receipt_time);
    }

    pub(super) fn dont_wait_for_packets_before(&mut self, decrypted_level: EncryptionLevel, least_unacked: u64) {
        self.manager_mut(get_packet_number_space(decrypted_level)).dont_wait_for_packets_before(least_unacked);
    }

    pub(super) fn maybe_update_ack_timeout(
        &mut self,
        should_last_packet_instigate_acks: bool,
        decrypted_level: EncryptionLevel,
        last_received_packet_number: u64,
        last_packet_receipt_time: TimeTicks,
        now: TimeTicks,
        rtt: &RttStats,
    ) {
        self.manager_mut(get_packet_number_space(decrypted_level)).maybe_update_ack_timeout(
            should_last_packet_instigate_acks,
            last_received_packet_number,
            last_packet_receipt_time,
            now,
            rtt,
        );
    }

    pub(super) fn reset_ack_states(&mut self, level: EncryptionLevel) {
        self.manager_mut(get_packet_number_space(level)).reset_ack_states();
        if self.supports_multiple_packet_number_spaces && level == EncryptionLevel::Initial {
            self.received_packet_managers[PacketNumberSpace::InitialData.idx()].local_max_ack_delay =
                ALARM_GRANULARITY;
        }
    }

    pub(super) fn enable_multiple_packet_number_spaces_support(&mut self) {
        if self.supports_multiple_packet_number_spaces {
            return;
        }
        if self.received_packet_managers[0].get_largest_observed() != NO_PACKET_NUMBER {
            return;
        }
        // The client also applies the short delay to its first Initial ACK.
        self.received_packet_managers[PacketNumberSpace::InitialData.idx()].local_max_ack_delay = ALARM_GRANULARITY;
        self.received_packet_managers[PacketNumberSpace::HandshakeData.idx()].local_max_ack_delay = ALARM_GRANULARITY;
        self.supports_multiple_packet_number_spaces = true;
    }

    pub(super) fn get_ack_timeout(&self, space: PacketNumberSpace) -> TimeTicks {
        self.manager(space).ack_timeout
    }

    pub(super) fn get_earliest_ack_timeout(&self) -> TimeTicks {
        let mut ack_timeout = TimeTicks::default();
        for m in &self.received_packet_managers {
            let timeout = m.ack_timeout;
            if ack_timeout.is_null() {
                ack_timeout = timeout;
                continue;
            }
            if !timeout.is_null() {
                ack_timeout = earlier(ack_timeout, timeout);
            }
        }
        ack_timeout
    }

    pub(super) fn is_ack_frame_empty(&self, space: PacketNumberSpace) -> bool {
        self.manager(space).is_ack_frame_empty()
    }

    pub(super) fn set_max_ack_ranges(&mut self, max_ack_ranges: usize) {
        for m in &mut self.received_packet_managers {
            m.max_ack_ranges = max_ack_ranges;
        }
    }
}
