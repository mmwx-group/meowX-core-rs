// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/altsvc_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum AltSvcPayloadState {
    #[default]
    AltSvcStartDecodingStruct,
    AltSvcMaybeDecodedStruct,
    AltSvcDecodingStrings,
    AltSvcResumeDecodingStruct,
}

#[derive(Default)]
pub(super) struct AltSvcPayloadDecoder {
    pub(super) alt_svc_fields: AltSvcFields,
    pub(super) payload_state: AltSvcPayloadState,
}

impl AltSvcPayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        state.initialize_remainders();
        self.payload_state = AltSvcPayloadState::AltSvcStartDecodingStruct;
        self.resume_decoding_payload(state, db, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        use AltSvcPayloadState::*;
        let frame_header = state.frame_header;
        let mut status = DecodeStatus::DecodeError;
        // `case` is the switch label being executed. Falling through to the
        // next label of the C++ switch moves `case` without touching
        // payload_state; `continue` in the C++ loop re-reads payload_state.
        let mut case = self.payload_state;
        loop {
            match case {
                AltSvcStartDecodingStruct => {
                    status = state.start_decoding_structure_in_payload(
                        &mut self.alt_svc_fields,
                        db,
                        listener,
                    );
                    case = AltSvcMaybeDecodedStruct;
                }
                AltSvcMaybeDecodedStruct => {
                    if status == DecodeStatus::DecodeDone
                        && self.alt_svc_fields.origin_length as usize <= state.remaining_payload
                    {
                        let origin_length = self.alt_svc_fields.origin_length as usize;
                        let value_length = state.remaining_payload - origin_length;
                        listener.on_alt_svc_start(frame_header, origin_length, value_length);
                    } else if status != DecodeStatus::DecodeDone {
                        self.payload_state = AltSvcResumeDecodingStruct;
                        return status;
                    } else {
                        return state.report_frame_size_error(listener);
                    }
                    case = AltSvcDecodingStrings;
                }
                AltSvcDecodingStrings => return self.decode_strings(state, db, listener),
                AltSvcResumeDecodingStruct => {
                    status = state.resume_decoding_structure_in_payload(
                        &mut self.alt_svc_fields,
                        db,
                        listener,
                    );
                    self.payload_state = AltSvcMaybeDecodedStruct;
                    case = self.payload_state;
                }
            }
        }
    }

    pub(super) fn decode_strings(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let origin_length = self.alt_svc_fields.origin_length as usize;
        let value_length = state.frame_header.payload_length as usize
            - origin_length
            - self.alt_svc_fields.encoded_size();
        if state.remaining_payload > value_length {
            let remaining_origin_length = state.remaining_payload - value_length;
            let avail = db.min_length_remaining(remaining_origin_length);
            listener.on_alt_svc_origin_data(&db.cursor()[..avail]);
            db.advance_cursor(avail);
            state.consume_payload(avail);
            if remaining_origin_length > avail {
                self.payload_state = AltSvcPayloadState::AltSvcDecodingStrings;
                return DecodeStatus::DecodeInProgress;
            }
        }
        if db.has_data() {
            let avail = db.remaining();
            listener.on_alt_svc_value_data(db.cursor());
            db.advance_cursor(avail);
            state.consume_payload(avail);
        }
        if state.remaining_payload == 0 {
            listener.on_alt_svc_end();
            return DecodeStatus::DecodeDone;
        }
        self.payload_state = AltSvcPayloadState::AltSvcDecodingStrings;
        DecodeStatus::DecodeInProgress
    }
}
