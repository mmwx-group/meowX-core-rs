// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/priority_update_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum PriorityUpdatePayloadState {
    #[default]
    PriorityUpdateStartDecodingFixedFields,
    PriorityUpdateResumeDecodingFixedFields,
    PriorityUpdateHandleFixedFieldsStatus,
    PriorityUpdateReadPriorityFieldValue,
}

#[derive(Default)]
pub(super) struct PriorityUpdatePayloadDecoder {
    pub(super) priority_update_fields: PriorityUpdateFields,
    pub(super) payload_state: PriorityUpdatePayloadState,
}

impl PriorityUpdatePayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        state.initialize_remainders();
        self.payload_state = PriorityUpdatePayloadState::PriorityUpdateStartDecodingFixedFields;
        self.resume_decoding_payload(state, db, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        use PriorityUpdatePayloadState::*;
        let frame_header = state.frame_header;
        let mut status = DecodeStatus::DecodeError;
        // `case` is the switch label being executed. Falling through to the
        // next label of the C++ switch moves `case` without touching
        // payload_state; `continue` in the C++ loop re-reads payload_state.
        let mut case = self.payload_state;
        loop {
            match case {
                PriorityUpdateStartDecodingFixedFields => {
                    status = state.start_decoding_structure_in_payload(
                        &mut self.priority_update_fields,
                        db,
                        listener,
                    );
                    case = PriorityUpdateHandleFixedFieldsStatus;
                }
                PriorityUpdateHandleFixedFieldsStatus => {
                    if status == DecodeStatus::DecodeDone {
                        listener
                            .on_priority_update_start(frame_header, self.priority_update_fields);
                    } else {
                        self.payload_state = PriorityUpdateResumeDecodingFixedFields;
                        return status;
                    }
                    case = PriorityUpdateReadPriorityFieldValue;
                }
                PriorityUpdateReadPriorityFieldValue => {
                    let avail = db.remaining();
                    if avail > 0 {
                        listener.on_priority_update_payload(db.cursor());
                        db.advance_cursor(avail);
                        state.consume_payload(avail);
                    }
                    if state.remaining_payload > 0 {
                        self.payload_state = PriorityUpdateReadPriorityFieldValue;
                        return DecodeStatus::DecodeInProgress;
                    }
                    listener.on_priority_update_end();
                    return DecodeStatus::DecodeDone;
                }
                PriorityUpdateResumeDecodingFixedFields => {
                    status = state.resume_decoding_structure_in_payload(
                        &mut self.priority_update_fields,
                        db,
                        listener,
                    );
                    self.payload_state = PriorityUpdateHandleFixedFieldsStatus;
                    case = self.payload_state;
                }
            }
        }
    }
}
