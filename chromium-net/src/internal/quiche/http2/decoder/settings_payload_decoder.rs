// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/settings_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Default)]
pub(super) struct SettingsPayloadDecoder {
    pub(super) setting_fields: SettingFields,
}

impl SettingsPayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let frame_header = state.frame_header;
        let total_length = frame_header.payload_length as usize;
        if frame_header.is_ack() {
            if total_length == 0 {
                listener.on_settings_ack(frame_header);
                return DecodeStatus::DecodeDone;
            }
            state.initialize_remainders();
            return state.report_frame_size_error(listener);
        }
        state.initialize_remainders();
        listener.on_settings_start(frame_header);
        self.start_decoding_settings(state, db, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let status =
            state.resume_decoding_structure_in_payload(&mut self.setting_fields, db, listener);
        if status == DecodeStatus::DecodeDone {
            listener.on_setting(self.setting_fields);
            return self.start_decoding_settings(state, db, listener);
        }
        status
    }

    pub(super) fn start_decoding_settings(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        while state.remaining_payload > 0 {
            let status =
                state.start_decoding_structure_in_payload(&mut self.setting_fields, db, listener);
            if status == DecodeStatus::DecodeDone {
                listener.on_setting(self.setting_fields);
                continue;
            }
            return status;
        }
        listener.on_settings_end();
        DecodeStatus::DecodeDone
    }
}
