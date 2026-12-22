// Copyright (c) 2016 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_transmission_info.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::TimeTicks;

/// Frames are immutable, owned descriptors. A connected client UDP
/// endpoint does not supply or send ECN marks.
#[derive(Clone, Debug)]
pub(super) struct TransmissionInfo {
    pub(super) frames: Vec<FrameRecord>,
    pub(super) sent: TimeTicks,
    pub(super) bytes: u16,
    pub(super) level: EncryptionLevel,
    pub(super) transmission_type: TransmissionType,
    pub(super) in_flight: bool,
    pub(super) state: SentPacketState,
    pub(super) has_crypto_handshake: bool,
    pub(super) has_ack_frequency: bool,
    pub(super) first_sent_after_loss: u64,
    pub(super) largest_acked: u64,
}

impl Default for TransmissionInfo {
    fn default() -> TransmissionInfo {
        TransmissionInfo::new(
            EncryptionLevel::Initial,
            TransmissionType::NotRetransmission,
            TimeTicks::default(),
            0,
            false,
            false,
        )
    }
}

impl TransmissionInfo {
    pub(super) fn new(
        level: EncryptionLevel,
        typ: TransmissionType,
        sent_time: TimeTicks,
        bytes_sent: u16,
        has_crypto_handshake: bool,
        has_ack_frequency: bool,
    ) -> TransmissionInfo {
        TransmissionInfo {
            frames: Vec::new(),
            sent: sent_time,
            bytes: bytes_sent,
            level,
            transmission_type: typ,
            in_flight: false,
            state: SentPacketState::Outstanding,
            has_crypto_handshake,
            has_ack_frequency,
            first_sent_after_loss: NO_PACKET_NUMBER,
            largest_acked: NO_PACKET_NUMBER,
        }
    }
}
