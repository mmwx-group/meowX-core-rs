// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/frames/quic_frame.{cc,h} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::borrow::Cow;
use std::rc::Rc;

use super::*;
use crate::internal::base::TimeDelta;

/// QuicFrame uses inline fields for stream and generic control frames.
/// Received STREAM, CRYPTO and DATAGRAM data borrow the packet until the visitor
/// returns. NEW_TOKEN, PATH_CHALLENGE and PATH_RESPONSE own their data.
/// Outgoing STREAM and CRYPTO frames carry an offset and length until
/// the framer asks the session to write their bytes into the packet.
/// offset also holds window limits and final offsets. value
/// holds an application error, a sequence number or a padding length.
/// MAX_STREAMS and STREAMS_BLOCKED retain the direction in the wire type.
///
/// Frames that outlive a received packet are `QuicFrame<'static>`. Clone is
/// CopyQuicFrame: ACK, NEW_CONNECTION_ID and ACK_FREQUENCY are deep copies.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct QuicFrame<'a> {
    pub(super) typ: u64,
    pub(super) id: u32,
    pub(super) stream_count: u32,
    pub(super) offset: u64,
    pub(super) value: u64,
    pub(super) fin: bool,
    pub(super) level: EncryptionLevel,
    pub(super) data_length: u16,
    pub(super) reset_code: ResetErrorCode,
    pub(super) data: Cow<'a, [u8]>,
    pub(super) ack: Option<Box<AckFrame>>,
    pub(super) close: Option<Rc<ConnectionError>>,
    pub(super) new_id: Option<Box<NewConnectionIDFrame>>,
    pub(super) frequency: Option<Box<AckFrequencyFrame>>,
    pub(super) control_id: u32,
}

/// frames/quic_new_connection_id_frame.h. The enclosing QuicFrame carries
/// control_frame_id for the frame types that the client can send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct NewConnectionIDFrame {
    pub(super) connection_id: ConnectionID,
    pub(super) sequence_number: u64,
    pub(super) stateless_reset_token: [u8; STATELESS_RESET_TOKEN_LENGTH],
    pub(super) retire_prior_to: u64,
}

/// frames/quic_ack_frequency_frame.h.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct AckFrequencyFrame {
    pub(super) sequence_number: u64,
    pub(super) ack_eliciting_threshold: u64,
    pub(super) requested_max_ack_delay: TimeDelta,
    pub(super) reordering_threshold: u64,
}

impl<'a> QuicFrame<'a> {
    /// record retains just the fields needed by the session notifier after a
    /// successful write. STREAM and CRYPTO data remain in their send buffers.
    pub(super) fn record(&self) -> FrameRecord {
        FrameRecord {
            typ: self.typ,
            id: self.id,
            offset: self.offset,
            length: self.data_length as u64,
            control_id: self.control_id,
            fin: self.fin,
        }
    }

    pub(super) fn reset_stream_error(&self) -> ResetStreamError {
        ResetStreamError { internal: self.reset_code, ietf_application_code: self.value }
    }
}
