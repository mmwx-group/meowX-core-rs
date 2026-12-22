// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/rst_stream_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Default)]
pub(super) struct RstStreamPayloadDecoder {
    pub(super) rst_stream_fields: RstStreamFields,
}

impl RstStreamPayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        state.initialize_remainders();
        let status =
            state.start_decoding_structure_in_payload(&mut self.rst_stream_fields, db, listener);
        self.handle_status(state, status, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let status =
            state.resume_decoding_structure_in_payload(&mut self.rst_stream_fields, db, listener);
        self.handle_status(state, status, listener)
    }

    pub(super) fn handle_status(
        &mut self,
        state: &mut FrameDecoderState,
        status: DecodeStatus,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        if status == DecodeStatus::DecodeDone {
            if state.remaining_payload == 0 {
                listener.on_rst_stream(state.frame_header, self.rst_stream_fields.error_code);
                return DecodeStatus::DecodeDone;
            }
            return state.report_frame_size_error(listener);
        }
        status
    }
}
