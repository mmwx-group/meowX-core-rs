// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/continuation_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Default)]
pub(super) struct ContinuationPayloadDecoder;

impl ContinuationPayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let frame_header = state.frame_header;
        state.initialize_remainders();
        listener.on_continuation_start(frame_header);
        self.resume_decoding_payload(state, db, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let avail = db.remaining();
        if avail > 0 {
            listener.on_hpack_fragment(db.cursor());
            db.advance_cursor(avail);
            state.consume_payload(avail);
        }
        if state.remaining_payload == 0 {
            listener.on_continuation_end();
            return DecodeStatus::DecodeDone;
        }
        DecodeStatus::DecodeInProgress
    }
}
