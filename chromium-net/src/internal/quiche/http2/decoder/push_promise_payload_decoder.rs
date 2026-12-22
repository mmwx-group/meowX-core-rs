// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/push_promise_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum PushPromisePayloadState {
    #[default]
    PushPromiseReadPadLength,
    PushPromiseStartDecodingPushPromiseFields,
    PushPromiseReadPayload,
    PushPromiseSkipPadding,
    PushPromiseResumeDecodingPushPromiseFields,
}

#[derive(Default)]
pub(super) struct PushPromisePayloadDecoder {
    pub(super) payload_state: PushPromisePayloadState,
    pub(super) push_promise_fields: PushPromiseFields,
}

impl PushPromisePayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let frame_header = state.frame_header;
        if !frame_header.is_padded() {
            self.payload_state = PushPromisePayloadState::PushPromiseStartDecodingPushPromiseFields;
        } else {
            self.payload_state = PushPromisePayloadState::PushPromiseReadPadLength;
        }
        state.initialize_remainders();
        self.resume_decoding_payload(state, db, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        use PushPromisePayloadState::*;
        // `case` is the switch label being executed. Falling through to the
        // next label of the C++ switch moves `case` without touching
        // payload_state; `continue` in the C++ loop re-reads payload_state.
        let mut case = self.payload_state;
        loop {
            match case {
                PushPromiseReadPadLength => {
                    // The pad length is part of the subsequent OnPushPromiseStart.
                    let status = state.read_pad_length(db, false, listener);
                    if status != DecodeStatus::DecodeDone {
                        self.payload_state = PushPromiseReadPadLength;
                        return status;
                    }
                    case = PushPromiseStartDecodingPushPromiseFields;
                }
                PushPromiseStartDecodingPushPromiseFields => {
                    let status = state.start_decoding_structure_in_payload(
                        &mut self.push_promise_fields,
                        db,
                        listener,
                    );
                    if status != DecodeStatus::DecodeDone {
                        self.payload_state = PushPromiseResumeDecodingPushPromiseFields;
                        return status;
                    }
                    self.report_push_promise(state, listener);
                    case = PushPromiseReadPayload;
                }
                PushPromiseReadPayload => {
                    // Report the fragment even when its length is zero.
                    let avail = state.available_payload(db);
                    listener.on_hpack_fragment(&db.cursor()[..avail]);
                    db.advance_cursor(avail);
                    state.consume_payload(avail);
                    if state.remaining_payload > 0 {
                        self.payload_state = PushPromiseReadPayload;
                        return DecodeStatus::DecodeInProgress;
                    }
                    case = PushPromiseSkipPadding;
                }
                PushPromiseSkipPadding => {
                    if state.skip_padding(db, listener) {
                        listener.on_push_promise_end();
                        return DecodeStatus::DecodeDone;
                    }
                    self.payload_state = PushPromiseSkipPadding;
                    return DecodeStatus::DecodeInProgress;
                }
                PushPromiseResumeDecodingPushPromiseFields => {
                    let status = state.resume_decoding_structure_in_payload(
                        &mut self.push_promise_fields,
                        db,
                        listener,
                    );
                    if status == DecodeStatus::DecodeDone {
                        self.report_push_promise(state, listener);
                        self.payload_state = PushPromiseReadPayload;
                        case = self.payload_state;
                        continue;
                    }
                    self.payload_state = PushPromiseResumeDecodingPushPromiseFields;
                    return status;
                }
            }
        }
    }

    pub(super) fn report_push_promise(
        &mut self,
        state: &mut FrameDecoderState,
        listener: &mut dyn FrameDecoderListener,
    ) {
        let frame_header = state.frame_header;
        if frame_header.is_padded() {
            listener.on_push_promise_start(
                frame_header,
                self.push_promise_fields,
                1 + state.remaining_padding,
            );
        } else {
            listener.on_push_promise_start(frame_header, self.push_promise_fields, 0);
        }
    }
}
