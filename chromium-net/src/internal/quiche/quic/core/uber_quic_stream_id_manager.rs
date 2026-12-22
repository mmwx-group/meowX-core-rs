// Copyright (c) 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/uber_quic_stream_id_manager.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Weak;

use super::*;

/// The proxy always uses IETF stream IDs from the client's perspective.
pub(super) struct UberQuicStreamIDManager {
    pub(super) bidirectional: StreamIDManager,
    pub(super) unidirectional: StreamIDManager,
}

impl UberQuicStreamIDManager {
    pub(super) fn new(
        delegate: Weak<dyn StreamIDManagerDelegate>,
        max_open_outgoing_bidirectional_streams: u32,
        max_open_outgoing_unidirectional_streams: u32,
        max_open_incoming_bidirectional_streams: u32,
        max_open_incoming_unidirectional_streams: u32,
    ) -> UberQuicStreamIDManager {
        UberQuicStreamIDManager {
            bidirectional: StreamIDManager::new(
                delegate.clone(),
                false,
                max_open_outgoing_bidirectional_streams,
                max_open_incoming_bidirectional_streams,
            ),
            unidirectional: StreamIDManager::new(
                delegate,
                true,
                max_open_outgoing_unidirectional_streams,
                max_open_incoming_unidirectional_streams,
            ),
        }
    }

    fn manager(&self, id: u32) -> &StreamIDManager {
        if is_bidirectional_stream_id(id) {
            return &self.bidirectional;
        }
        &self.unidirectional
    }

    pub(super) fn maybe_allow_new_outgoing_bidirectional_streams(&self, max_open_streams: u32) -> bool {
        self.bidirectional.maybe_allow_new_outgoing_streams(max_open_streams)
    }

    pub(super) fn maybe_allow_new_outgoing_unidirectional_streams(&self, max_open_streams: u32) -> bool {
        self.unidirectional.maybe_allow_new_outgoing_streams(max_open_streams)
    }

    pub(super) fn set_max_open_incoming_bidirectional_streams(&self, max_open_streams: u32) {
        self.bidirectional.set_max_open_incoming_streams(max_open_streams);
    }

    pub(super) fn set_max_open_incoming_unidirectional_streams(&self, max_open_streams: u32) {
        self.unidirectional.set_max_open_incoming_streams(max_open_streams);
    }

    pub(super) fn can_open_next_outgoing_bidirectional_stream(&self) -> bool {
        self.bidirectional.can_open_next_outgoing_stream()
    }

    pub(super) fn can_open_next_outgoing_unidirectional_stream(&self) -> bool {
        self.unidirectional.can_open_next_outgoing_stream()
    }

    pub(super) fn get_next_outgoing_bidirectional_stream_id(&self) -> u32 {
        self.bidirectional.get_next_outgoing_stream_id()
    }

    pub(super) fn get_next_outgoing_unidirectional_stream_id(&self) -> u32 {
        self.unidirectional.get_next_outgoing_stream_id()
    }

    pub(super) fn maybe_increase_largest_peer_stream_id(&self, id: u32) -> Result<(), String> {
        self.manager(id).maybe_increase_largest_peer_stream_id(id)
    }

    pub(super) fn on_stream_closed(&self, id: u32) {
        self.manager(id).on_stream_closed(id);
    }

    pub(super) fn on_streams_blocked_frame(&self, frame: &QuicFrame<'_>) -> Result<(), String> {
        if frame.typ == F_STREAMS_BLOCKED_UNIDIRECTIONAL {
            return self.unidirectional.on_streams_blocked_frame(frame);
        }
        self.bidirectional.on_streams_blocked_frame(frame)
    }

    pub(super) fn is_available_stream(&self, id: u32) -> bool {
        self.manager(id).is_available_stream(id)
    }

    pub(super) fn maybe_send_max_streams_frame(&self) {
        self.unidirectional.maybe_send_max_streams_frame();
        self.bidirectional.maybe_send_max_streams_frame();
    }

    pub(super) fn max_outgoing_bidirectional_streams(&self) -> u32 {
        self.bidirectional.outgoing_max_streams.get()
    }

    pub(super) fn max_outgoing_unidirectional_streams(&self) -> u32 {
        self.unidirectional.outgoing_max_streams.get()
    }

    pub(super) fn outgoing_bidirectional_stream_count(&self) -> u32 {
        self.bidirectional.outgoing_stream_count.get()
    }

    pub(super) fn outgoing_unidirectional_stream_count(&self) -> u32 {
        self.unidirectional.outgoing_stream_count.get()
    }
}
