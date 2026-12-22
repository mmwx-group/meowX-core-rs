// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/http2_frame_decoder_listener.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// FrameDecoderListener receives views into the current DecodeBuffer. Clients
/// retaining payload data after the callback must first copy it.
///
/// The decoder does not store its listener: it is passed to
/// `FrameDecoder::decode_frame` and is only used for that call.
pub trait FrameDecoderListener {
    fn on_frame_header(&mut self, header: FrameHeader) -> bool;
    fn on_data_start(&mut self, header: FrameHeader);
    fn on_data_payload(&mut self, data: &[u8]);
    fn on_data_end(&mut self);
    fn on_headers_start(&mut self, header: FrameHeader);
    fn on_headers_priority(&mut self, priority: PriorityFields);
    fn on_hpack_fragment(&mut self, data: &[u8]);
    fn on_headers_end(&mut self);
    fn on_priority_frame(&mut self, header: FrameHeader, priority: PriorityFields);
    fn on_continuation_start(&mut self, header: FrameHeader);
    fn on_continuation_end(&mut self);
    fn on_pad_length(&mut self, trailing_length: usize);
    fn on_padding(&mut self, padding: &[u8]);
    fn on_rst_stream(&mut self, header: FrameHeader, error_code: ErrorCode);
    fn on_settings_start(&mut self, header: FrameHeader);
    fn on_setting(&mut self, setting_fields: SettingFields);
    fn on_settings_end(&mut self);
    fn on_settings_ack(&mut self, header: FrameHeader);
    fn on_push_promise_start(
        &mut self,
        header: FrameHeader,
        promise: PushPromiseFields,
        total_padding_length: usize,
    );
    fn on_push_promise_end(&mut self);
    fn on_ping(&mut self, header: FrameHeader, ping: PingFields);
    fn on_ping_ack(&mut self, header: FrameHeader, ping: PingFields);
    fn on_go_away_start(&mut self, header: FrameHeader, goaway: GoAwayFields);
    fn on_go_away_opaque_data(&mut self, data: &[u8]);
    fn on_go_away_end(&mut self);
    fn on_window_update(&mut self, header: FrameHeader, increment: u32);
    fn on_alt_svc_start(&mut self, header: FrameHeader, origin_length: usize, value_length: usize);
    fn on_alt_svc_origin_data(&mut self, data: &[u8]);
    fn on_alt_svc_value_data(&mut self, data: &[u8]);
    fn on_alt_svc_end(&mut self);
    fn on_priority_update_start(
        &mut self,
        header: FrameHeader,
        priority_update: PriorityUpdateFields,
    );
    fn on_priority_update_payload(&mut self, data: &[u8]);
    fn on_priority_update_end(&mut self);
    fn on_unknown_start(&mut self, header: FrameHeader);
    fn on_unknown_payload(&mut self, data: &[u8]);
    fn on_unknown_end(&mut self);
    fn on_padding_too_long(&mut self, header: FrameHeader, missing_length: usize);
    fn on_frame_size_error(&mut self, header: FrameHeader);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoOpListener;

impl FrameDecoderListener for NoOpListener {
    fn on_frame_header(&mut self, _: FrameHeader) -> bool {
        true
    }
    fn on_data_start(&mut self, _: FrameHeader) {}
    fn on_data_payload(&mut self, _: &[u8]) {}
    fn on_data_end(&mut self) {}
    fn on_headers_start(&mut self, _: FrameHeader) {}
    fn on_headers_priority(&mut self, _: PriorityFields) {}
    fn on_hpack_fragment(&mut self, _: &[u8]) {}
    fn on_headers_end(&mut self) {}
    fn on_priority_frame(&mut self, _: FrameHeader, _: PriorityFields) {}
    fn on_continuation_start(&mut self, _: FrameHeader) {}
    fn on_continuation_end(&mut self) {}
    fn on_pad_length(&mut self, _: usize) {}
    fn on_padding(&mut self, _: &[u8]) {}
    fn on_rst_stream(&mut self, _: FrameHeader, _: ErrorCode) {}
    fn on_settings_start(&mut self, _: FrameHeader) {}
    fn on_setting(&mut self, _: SettingFields) {}
    fn on_settings_end(&mut self) {}
    fn on_settings_ack(&mut self, _: FrameHeader) {}
    fn on_push_promise_start(&mut self, _: FrameHeader, _: PushPromiseFields, _: usize) {}
    fn on_push_promise_end(&mut self) {}
    fn on_ping(&mut self, _: FrameHeader, _: PingFields) {}
    fn on_ping_ack(&mut self, _: FrameHeader, _: PingFields) {}
    fn on_go_away_start(&mut self, _: FrameHeader, _: GoAwayFields) {}
    fn on_go_away_opaque_data(&mut self, _: &[u8]) {}
    fn on_go_away_end(&mut self) {}
    fn on_window_update(&mut self, _: FrameHeader, _: u32) {}
    fn on_alt_svc_start(&mut self, _: FrameHeader, _: usize, _: usize) {}
    fn on_alt_svc_origin_data(&mut self, _: &[u8]) {}
    fn on_alt_svc_value_data(&mut self, _: &[u8]) {}
    fn on_alt_svc_end(&mut self) {}
    fn on_priority_update_start(&mut self, _: FrameHeader, _: PriorityUpdateFields) {}
    fn on_priority_update_payload(&mut self, _: &[u8]) {}
    fn on_priority_update_end(&mut self) {}
    fn on_unknown_start(&mut self, _: FrameHeader) {}
    fn on_unknown_payload(&mut self, _: &[u8]) {}
    fn on_unknown_end(&mut self) {}
    fn on_padding_too_long(&mut self, _: FrameHeader, _: usize) {}
    fn on_frame_size_error(&mut self, _: FrameHeader) {}
}
