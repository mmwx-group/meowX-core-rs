// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_types.{cc,h} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::TimeTicks;

pub(super) const STATELESS_RESET_TOKEN_LENGTH: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i8)]
pub(super) enum TransmissionType {
    #[default]
    NotRetransmission = 0,
    HandshakeRetransmission,
    AllZeroRTTRetransmission,
    LossRetransmission,
    PtoRetransmission,
    PathRetransmission,
    AllInitialRetransmission,
}

pub(super) fn is_ietf_ack_frame(frame_type: u64) -> bool {
    matches!(frame_type, F_ACK | F_ACK_ECN | F_ACK_RECEIVE_TIMESTAMPS | F_ACK_RECEIVE_TIMESTAMPS_ECN)
}

pub(super) const IETF_STREAM_FRAME_TYPE_MASK: u64 = 0xfffffffffffffff8;

pub(super) fn is_ietf_stream_frame(frame_type: u64) -> bool {
    frame_type & IETF_STREAM_FRAME_TYPE_MASK == F_STREAM
}

/// levelCount in Go is both a value and an array length.
pub(super) const LEVEL_COUNT: usize = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i8)]
pub enum EncryptionLevel {
    #[default]
    Initial = 0,
    Handshake,
    EarlyData,
    Application,
    LevelCount,
}

impl EncryptionLevel {
    pub(super) const ALL: [EncryptionLevel; LEVEL_COUNT] =
        [EncryptionLevel::Initial, EncryptionLevel::Handshake, EncryptionLevel::EarlyData, EncryptionLevel::Application];
    pub(super) const fn idx(self) -> usize {
        self as usize
    }
}

pub(super) fn encryption_level_is_valid(level: EncryptionLevel) -> bool {
    level < EncryptionLevel::LevelCount
}

impl std::fmt::Display for EncryptionLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            EncryptionLevel::Initial => "ENCRYPTION_INITIAL",
            EncryptionLevel::Handshake => "ENCRYPTION_HANDSHAKE",
            EncryptionLevel::EarlyData => "ENCRYPTION_ZERO_RTT",
            EncryptionLevel::Application => "ENCRYPTION_FORWARD_SECURE",
            EncryptionLevel::LevelCount => "Unknown(4)",
        })
    }
}

pub(super) const NO_RETRANSMITTABLE_DATA: bool = false;
pub(super) const HAS_RETRANSMITTABLE_DATA: bool = true;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(super) enum SentPacketState {
    #[default]
    Outstanding = 0,
    NeverSent,
    PacketAcked,
    Unackable,
    Neutered,
    HandshakeRetransmitted,
    PacketLost,
    PtoRetransmitted,
    NotContributingRTT,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum PacketHeaderFormat {
    #[default]
    IetfLongHeaderPacket = 0,
    IetfShortHeaderPacket,
    GoogleQuicQ043Packet,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum QuicLongHeaderType {
    #[default]
    VersionNegotiation = 0,
    InitialPacket,
    ZeroRTTProtected,
    HandshakePacket,
    RetryPacket,
    InvalidPacketType,
}

pub(super) const FLAG_KEY_PHASE_BIT: u8 = 1 << 2;
pub(super) const FLAG_SPIN_BIT: u8 = 1 << 5;
pub(super) const FLAG_FIXED_BIT: u8 = 1 << 6;
pub(super) const FLAG_LONG_HEADER: u8 = 1 << 7;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum StreamType {
    #[default]
    Bidirectional = 0,
    WriteUnidirectional,
    ReadUnidirectional,
}

/// spaceCount in Go is both a value and an array length.
pub(super) const SPACE_COUNT: usize = 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(super) enum PacketNumberSpace {
    #[default]
    InitialData = 0,
    HandshakeData,
    ApplicationData,
    SpaceCount,
}

impl PacketNumberSpace {
    pub(super) const ALL: [PacketNumberSpace; SPACE_COUNT] =
        [PacketNumberSpace::InitialData, PacketNumberSpace::HandshakeData, PacketNumberSpace::ApplicationData];
    pub(super) const fn idx(self) -> usize {
        self as usize
    }
}

pub(super) const MAX_STREAM_COUNT: u32 = (MAX_QUIC_STREAM_COUNT >> 2) + 1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum SerializedPacketFate {
    #[default]
    DiscardPacket = 0,
    CoalescePacket,
    BufferPacket,
    SendToWriter,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub(super) enum WriteStreamDataResult {
    #[default]
    WriteSuccess = 0,
    StreamMissing,
    WriteFailed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AckedPacket {
    pub(super) number: u64,
    pub(super) bytes: u16,
    pub(super) spurious_loss: bool,
    pub(super) receive_timestamp: TimeTicks,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct LostPacket {
    pub(super) number: u64,
    pub(super) bytes: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub(super) enum HandshakeState {
    #[default]
    HandshakeStart = 0,
    HandshakeProcessed,
    HandshakeComplete,
    HandshakeConfirmed,
}
