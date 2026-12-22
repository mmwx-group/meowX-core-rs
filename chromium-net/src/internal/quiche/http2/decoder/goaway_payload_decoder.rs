// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/goaway_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum GoAwayPayloadState {
    #[default]
    GoAwayStartDecodingFixedFields,
    GoAwayHandleFixedFieldsStatus,
    GoAwayReadOpaqueData,
    GoAwayResumeDecodingFixedFields,
}

#[derive(Default)]
pub(super) struct GoAwayPayloadDecoder {
    pub(super) go_away_fields: GoAwayFields,
    pub(super) payload_state: GoAwayPayloadState,
}

impl GoAwayPayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        state.initialize_remainders();
        self.payload_state = GoAwayPayloadState::GoAwayStartDecodingFixedFields;
        self.resume_decoding_payload(state, db, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        use GoAwayPayloadState::*;
        let frame_header = state.frame_header;
        let mut status = DecodeStatus::DecodeError;
        // `case` is the switch label being executed. Falling through to the
        // next label of the C++ switch moves `case` without touching
        // payload_state; `continue` in the C++ loop re-reads payload_state.
        let mut case = self.payload_state;
        loop {
            match case {
                GoAwayStartDecodingFixedFields => {
                    status = state.start_decoding_structure_in_payload(
                        &mut self.go_away_fields,
                        db,
                        listener,
                    );
                    case = GoAwayHandleFixedFieldsStatus;
                }
                GoAwayHandleFixedFieldsStatus => {
                    if status == DecodeStatus::DecodeDone {
                        listener.on_go_away_start(frame_header, self.go_away_fields);
                    } else {
                        self.payload_state = GoAwayResumeDecodingFixedFields;
                        return status;
                    }
                    case = GoAwayReadOpaqueData;
                }
                GoAwayReadOpaqueData => {
                    let avail = db.remaining();
                    if avail > 0 {
                        listener.on_go_away_opaque_data(db.cursor());
                        db.advance_cursor(avail);
                        state.consume_payload(avail);
                    }
                    if state.remaining_payload > 0 {
                        self.payload_state = GoAwayReadOpaqueData;
                        return DecodeStatus::DecodeInProgress;
                    }
                    listener.on_go_away_end();
                    return DecodeStatus::DecodeDone;
                }
                GoAwayResumeDecodingFixedFields => {
                    status = state.resume_decoding_structure_in_payload(
                        &mut self.go_away_fields,
                        db,
                        listener,
                    );
                    self.payload_state = GoAwayHandleFixedFieldsStatus;
                    case = self.payload_state;
                }
            }
        }
    }
}
