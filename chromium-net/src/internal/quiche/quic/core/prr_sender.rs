// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/congestion_control/prr_sender.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// PRR uses kMaxSegmentSize, equal to kDefaultTCPMSS in quic_constants.h.
#[derive(Clone, Debug, Default)]
pub(super) struct PrrSender {
    pub(super) bytes_sent_since_loss: u64,
    pub(super) bytes_delivered_since_loss: u64,
    pub(super) ack_count_since_loss: u64,
    pub(super) bytes_in_flight_before_loss: u64,
}

impl PrrSender {
    pub(super) fn on_packet_sent(&mut self, sent_bytes: u64) {
        self.bytes_sent_since_loss += sent_bytes;
    }

    pub(super) fn on_packet_lost(&mut self, prior_in_flight: u64) {
        self.bytes_sent_since_loss = 0;
        self.bytes_in_flight_before_loss = prior_in_flight;
        self.bytes_delivered_since_loss = 0;
        self.ack_count_since_loss = 0;
    }

    pub(super) fn on_packet_acked(&mut self, acked_bytes: u64) {
        self.bytes_delivered_since_loss += acked_bytes;
        self.ack_count_since_loss += 1;
    }

    pub(super) fn can_send(&self, congestion_window: u64, bytes_in_flight: u64, slow_start_threshold: u64) -> bool {
        if self.bytes_sent_since_loss == 0 || bytes_in_flight < DEFAULT_TCP_MSS {
            return true;
        }

        // PRR-SSRB when the available window exceeds the data in flight.
        if congestion_window > bytes_in_flight {
            if self.bytes_delivered_since_loss + self.ack_count_since_loss * DEFAULT_TCP_MSS
                <= self.bytes_sent_since_loss
            {
                return false;
            }
            return true;
        }

        if self.bytes_delivered_since_loss.wrapping_mul(slow_start_threshold)
            > self.bytes_sent_since_loss.wrapping_mul(self.bytes_in_flight_before_loss)
        {
            return true;
        }
        false
    }
}
