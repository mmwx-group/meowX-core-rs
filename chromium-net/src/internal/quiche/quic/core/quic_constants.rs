// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_constants.{cc,h} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::base::TimeDelta;
use crate::internal::quiche::common;

pub(super) const NUM_MILLIS_PER_SECOND: i64 = 1000;
pub(super) const NUM_MICROS_PER_MILLI: i64 = 1000;
pub(super) const NUM_MICROS_PER_SECOND: i64 = NUM_MICROS_PER_MILLI * NUM_MILLIS_PER_SECOND;
pub(super) const U_FLOAT16_EXPONENT_BITS: u16 = 5;
pub(super) const U_FLOAT16_MAX_EXPONENT: u16 = (1 << U_FLOAT16_EXPONENT_BITS) - 2;
pub(super) const U_FLOAT16_MANTISSA_BITS: u16 = 16 - U_FLOAT16_EXPONENT_BITS;
pub(super) const U_FLOAT16_MANTISSA_EFFECTIVE_BITS: u16 = U_FLOAT16_MANTISSA_BITS + 1;
pub(super) const U_FLOAT16_MAX_VALUE: u64 = ((1 << U_FLOAT16_MANTISSA_EFFECTIVE_BITS) - 1) << U_FLOAT16_MAX_EXPONENT;
pub(super) const MAX_VAR_INT: u64 = common::VAR_INT62_MAX_VALUE;

pub(super) const DEFAULT_MAX_PACKET_SIZE: u64 = 1250;
pub(super) const MAX_V6_PACKET_SIZE: usize = 1452;
pub(super) const MAX_V4_PACKET_SIZE: usize = 1472;
pub(super) const MAX_INCOMING_PACKET_SIZE: usize = MAX_V4_PACKET_SIZE;
pub(super) const MAX_OUTGOING_PACKET_SIZE: usize = MAX_V6_PACKET_SIZE;
pub(super) const MAX_ACCEPTED_DATAGRAM_FRAME_SIZE: u64 = 65536;
pub(super) const DEFAULT_MAX_PACKET_SIZE_TRANSPORT_PARAM: u64 = 65527;
pub(super) const DEFAULT_TCP_MSS: u64 = 1460;
pub(super) const MIN_PACKET_SIZE_FOR_VERSION_NEGOTIATION: usize = 1200;
pub(super) const INITIAL_CONGESTION_WINDOW: u64 = 32;
pub(super) const MAX_INITIAL_CONGESTION_WINDOW: u64 = 200;
pub(super) const MIN_INITIAL_CONGESTION_WINDOW: u64 = 10;
pub(super) const MINIMUM_FLOW_CONTROL_SEND_WINDOW: u64 = 16 * 1024;
pub(super) const STREAM_RECEIVE_WINDOW_LIMIT: u64 = 64 * 1024 * 1024;
pub(super) const SESSION_RECEIVE_WINDOW_LIMIT: u64 = 128 * 1024 * 1024;
pub(super) const DEFAULT_MAX_STREAMS_PER_CONNECTION: u32 = 100;
pub(super) const QUIC_VERSION_SIZE: usize = 4;
pub(super) const MIN_NUM_OF_ACTIVE_CONNECTION_IDS: u64 = 2;
pub(super) const RETRY_INTEGRITY_TAG_LENGTH: usize = 16;
pub(super) const DEFAULT_UNACKED_PACKETS_INITIAL_CAPACITY: usize = 64;
pub(super) const DEFAULT_PEER_DELAYED_ACK_TIME: TimeDelta = TimeDelta::from_milliseconds(25);
pub(super) const DEFAULT_MIN_ACK_DELAY_TIME: TimeDelta = TimeDelta::from_milliseconds(5);
pub(super) const DEFAULT_ACK_DELAY_EXPONENT: u32 = 3;
pub(super) const INITIAL_IDLE_TIMEOUT: TimeDelta = TimeDelta::from_seconds(5);
pub(super) const MAXIMUM_IDLE_TIMEOUT: TimeDelta = TimeDelta::from_minutes(10);
pub(super) const MAX_TIME_FOR_CRYPTO_HANDSHAKE: TimeDelta = TimeDelta::from_seconds(10);
pub(super) const DEFAULT_MAX_UNDECRYPTABLE_PACKETS: usize = 10;
pub(super) const PING_TIMEOUT: TimeDelta = TimeDelta::from_seconds(15);
pub(super) const MIN_RETRANSMISSION_TIME: TimeDelta = TimeDelta::from_milliseconds(200);
pub(super) const MAX_PACKET_GAP: u64 = 5000;
pub(super) const MAX_CONNECTION_ID_SEQUENCE_INTERVALS: usize = 20;
pub(super) const MAX_NUM_RANDOM_PADDING_BYTES: u64 = 256;
pub(super) const STREAM_SEND_BUFFER_SLICE_SIZE: usize = 4 * 1024;
pub(super) const MAX_STREAM_LENGTH: u64 = MAX_VAR_INT;
pub(super) const MAX_QUIC_STREAM_ID: u32 = 0xffffffff;
pub(super) const MAX_QUIC_STREAM_COUNT: u32 = 0xffffffff;
pub(super) const PACKET_HEADER_TYPE_SIZE: usize = 1;
pub(super) const CONNECTION_ID_LENGTH_SIZE: usize = 1;
pub(super) const MAX_NEW_TOKEN_TOKEN_LENGTH: u64 = 0xffff;
pub(super) const INITIAL_RTT: TimeDelta = TimeDelta::from_milliseconds(100);
pub(super) const DEFAULT_PACKET_REORDERING_THRESHOLD: u64 = 3;
pub(super) const DEFAULT_IETF_LOSS_DELAY_SHIFT: i32 = 3;
pub(super) const DEFAULT_RETRANSMITTABLE_PACKETS_BEFORE_ACK: u64 = 2;
pub(super) const MAX_RETRANSMITTABLE_PACKETS_BEFORE_ACK: u64 = 10;
pub(super) const MIN_RECEIVED_BEFORE_ACK_DECIMATION: u64 = 100;
pub(super) const MAX_CONSECUTIVE_NON_RETRANSMITTABLE_PACKETS: usize = 19;
pub(super) const ALARM_GRANULARITY: TimeDelta = TimeDelta::from_milliseconds(1);
pub(super) const MAX_NUM_CONNECTION_IDS_IN_USE: usize = 10;
pub(super) const MAX_RANDOM_INITIAL_PACKET_NUMBER: u64 = 0x7fffffff;
pub(super) const FIRST_SENDING_PACKET_NUMBER: u64 = 1;
/// GetDefaultDelayedAckTimeMs uses min(flag default 25, minRetransmissionTime / 2).
pub(super) const DEFAULT_DELAYED_ACK_TIME: TimeDelta = TimeDelta::from_milliseconds(25);
