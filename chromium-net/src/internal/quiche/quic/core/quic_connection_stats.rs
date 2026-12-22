// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_connection_stats.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Cell;

use super::*;
use crate::internal::base::TimeTicks;

/// The client keeps connection counters on the session's sequence. The
/// packet manager and congestion controller update this same object, so it is
/// shared through an Rc and every counter is a Cell.
#[derive(Debug, Default)]
pub(super) struct QuicConnectionStats {
    pub(super) bytes_sent: Cell<u64>,
    pub(super) packets_sent: Cell<u64>,
    pub(super) packets_discarded: Cell<u64>,
    pub(super) bytes_received: Cell<u64>,
    pub(super) packets_received: Cell<u64>,
    pub(super) packets_processed: Cell<u64>,
    pub(super) stream_bytes_received: Cell<u64>,
    pub(super) bytes_retransmitted: Cell<u64>,
    pub(super) packets_retransmitted: Cell<u64>,
    pub(super) bytes_spuriously_retransmitted: Cell<u64>,
    pub(super) packets_spuriously_retransmitted: Cell<u64>,
    pub(super) packets_lost: Cell<u64>,
    pub(super) packet_spuriously_detected_lost: Cell<u64>,
    pub(super) total_loss_detection_response_time: Cell<f32>,
    pub(super) slowstart_packets_sent: Cell<u64>,
    pub(super) slowstart_packets_lost: Cell<u64>,
    pub(super) slowstart_bytes_lost: Cell<u64>,
    pub(super) packets_dropped: Cell<u64>,
    pub(super) undecryptable_packets_received_before_handshake_complete: Cell<u64>,
    pub(super) crypto_retransmit_count: Cell<u32>,
    pub(super) loss_timeout_count: Cell<u32>,
    pub(super) pto_count: Cell<u32>,
    pub(super) min_rttus: Cell<i64>,
    pub(super) srtt_us: Cell<i64>,
    pub(super) egress_mtu: Cell<u64>,
    pub(super) max_egress_mtu: Cell<u64>,
    pub(super) ingress_mtu: Cell<u64>,
    pub(super) estimated_bandwidth: Cell<Bandwidth>,
    pub(super) packets_reordered: Cell<u64>,
    pub(super) max_sequence_reordering: Cell<u64>,
    pub(super) max_time_reordering_us: Cell<i64>,
    pub(super) sent_packets_max_sequence_reordering: Cell<u64>,
    pub(super) sent_packets_num_borderline_time_reorderings: Cell<u64>,
    pub(super) tcp_loss_events: Cell<u32>,
    pub(super) start: Cell<TimeTicks>,
    pub(super) handshake_completion_time: Cell<TimeTicks>,
    pub(super) blocked_frames_received: Cell<u32>,
    pub(super) blocked_frames_sent: Cell<u32>,
    pub(super) num_connectivity_probing_received: Cell<u32>,
    pub(super) num_path_response_received: Cell<u32>,
    pub(super) num_client_probing_attempts: Cell<u32>,
    pub(super) num_stateless_resets_on_alternate_path: Cell<u32>,
    pub(super) server_preferred_address_validated: Cell<bool>,
    pub(super) retry_packet_processed: Cell<bool>,
    pub(super) num_coalesced_packets_received: Cell<u64>,
    pub(super) num_coalesced_packets_processed: Cell<u64>,
    pub(super) first_decrypted_packet: Cell<u64>,
    pub(super) max_consecutive_rto_with_forward_progress: Cell<u32>,
    pub(super) key_update_count: Cell<u32>,
    pub(super) num_failed_authentication_packets_received: Cell<u64>,
    pub(super) num_ack_frames_sent_with_ecn: Cell<u64>,
    pub(super) ping_frames_sent: Cell<u32>,
    pub(super) num_retire_connection_id_sent: Cell<u32>,
    pub(super) num_path_degrading: Cell<u32>,
    pub(super) num_forward_progress_after_path_degrading: Cell<u32>,
    pub(super) num_total_pending_streams: Cell<u32>,
    pub(super) application_data_acked: Cell<u64>,
}
