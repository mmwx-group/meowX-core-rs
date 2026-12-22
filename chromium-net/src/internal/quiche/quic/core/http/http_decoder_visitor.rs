// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/http_decoder.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// A false return pauses decoding at that callback. Payload views borrow the
/// input buffer. The stream sequencer keeps unread DATA alive until consumed.
pub trait Visitor {
    fn on_error(&self, decoder: &Decoder);
    fn on_max_push_id_frame(&self) -> bool;
    fn on_go_away_frame(&self, frame: GoAwayFrame) -> bool;
    fn on_settings_frame_start(&self, header_length: u64) -> bool;
    fn on_settings_frame(&self, frame: SettingsFrame) -> bool;
    fn on_data_frame_start(&self, header_length: u64, payload_length: u64) -> bool;
    fn on_data_frame_payload(&self, payload: &[u8]) -> bool;
    fn on_data_frame_end(&self) -> bool;
    fn on_headers_frame_start(&self, header_length: u64, payload_length: u64) -> bool;
    fn on_headers_frame_payload(&self, payload: &[u8]) -> bool;
    fn on_headers_frame_end(&self) -> bool;
    fn on_priority_update_frame_start(&self, header_length: u64) -> bool;
    fn on_priority_update_frame(&self, frame: PriorityUpdateFrame) -> bool;
    fn on_origin_frame_start(&self, header_length: u64) -> bool;
    fn on_origin_frame(&self, frame: OriginFrame) -> bool;
    fn on_accept_ch_frame_start(&self, header_length: u64) -> bool;
    fn on_accept_ch_frame(&self, frame: AcceptCHFrame) -> bool;
    fn on_web_transport_stream_frame_type(&self, header_length: u64, session_id: u64);
    fn on_metadata_frame_start(&self, header_length: u64, payload_length: u64) -> bool;
    fn on_metadata_frame_payload(&self, payload: &[u8]) -> bool;
    fn on_metadata_frame_end(&self) -> bool;
    fn on_unknown_frame_start(&self, frame_type: FrameType, header_length: u64, payload_length: u64) -> bool;
    fn on_unknown_frame_payload(&self, payload: &[u8]) -> bool;
    fn on_unknown_frame_end(&self) -> bool;
}
