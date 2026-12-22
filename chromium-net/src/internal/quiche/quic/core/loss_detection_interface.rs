// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/congestion_control/loss_detection_interface.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// LossDetectionInterface::DetectionStats describes one DetectLosses call.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct LossDetectionStats {
    pub(super) sent_packets_max_sequence_reordering: u64,
    pub(super) sent_packets_num_borderline_time_reorderings: u64,
    pub(super) total_loss_detection_response_time: f32,
}
