// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/ping_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Default)]
pub(super) struct PingPayloadDecoder {
    pub(super) ping_fields: PingFields,
}

impl PingPayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let frame_header = state.frame_header;
        let total_length = frame_header.payload_length as usize;
        const OPAQUE_SIZE: usize = 8;
        if db.remaining() == OPAQUE_SIZE && total_length == OPAQUE_SIZE {
            let mut ping = PingFields::default();
            ping.0.copy_from_slice(&db.cursor()[..OPAQUE_SIZE]);
            if frame_header.is_ack() {
                listener.on_ping_ack(frame_header, ping);
            } else {
                listener.on_ping(frame_header, ping);
            }
            db.advance_cursor(OPAQUE_SIZE);
            return DecodeStatus::DecodeDone;
        }
        state.initialize_remainders();
        let status = state.start_decoding_structure_in_payload(&mut self.ping_fields, db, listener);
        self.handle_status(state, status, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let status =
            state.resume_decoding_structure_in_payload(&mut self.ping_fields, db, listener);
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
                let frame_header = state.frame_header;
                if frame_header.is_ack() {
                    listener.on_ping_ack(frame_header, self.ping_fields);
                } else {
                    listener.on_ping(frame_header, self.ping_fields);
                }
                return DecodeStatus::DecodeDone;
            }
            return state.report_frame_size_error(listener);
        }
        status
    }
}
