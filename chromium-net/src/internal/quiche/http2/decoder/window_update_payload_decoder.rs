// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/window_update_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Default)]
pub(super) struct WindowUpdatePayloadDecoder {
    pub(super) window_update_fields: WindowUpdateFields,
}

impl WindowUpdatePayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let frame_header = state.frame_header;
        let total_length = frame_header.payload_length as usize;
        if db.remaining() == self.window_update_fields.encoded_size()
            && total_length == self.window_update_fields.encoded_size()
        {
            self.window_update_fields.do_decode(db);
            listener.on_window_update(
                frame_header,
                self.window_update_fields.window_size_increment,
            );
            return DecodeStatus::DecodeDone;
        }
        state.initialize_remainders();
        let status =
            state.start_decoding_structure_in_payload(&mut self.window_update_fields, db, listener);
        self.handle_status(state, status, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let status = state.resume_decoding_structure_in_payload(
            &mut self.window_update_fields,
            db,
            listener,
        );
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
                listener.on_window_update(
                    state.frame_header,
                    self.window_update_fields.window_size_increment,
                );
                return DecodeStatus::DecodeDone;
            }
            return state.report_frame_size_error(listener);
        }
        status
    }
}
