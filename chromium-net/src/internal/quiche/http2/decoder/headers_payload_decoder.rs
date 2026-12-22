// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/headers_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum HeadersPayloadState {
    #[default]
    HeadersReadPadLength,
    HeadersStartDecodingPriorityFields,
    HeadersReadPayload,
    HeadersSkipPadding,
    HeadersResumeDecodingPriorityFields,
}

#[derive(Default)]
pub(super) struct HeadersPayloadDecoder {
    pub(super) payload_state: HeadersPayloadState,
    pub(super) priority_fields: PriorityFields,
}

impl HeadersPayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let frame_header = state.frame_header;
        let total_length = frame_header.payload_length as usize;
        const PAYLOAD_FLAGS: u8 = FLAG_PADDED | FLAG_PRIORITY;
        if !frame_header.has_any_flags(PAYLOAD_FLAGS) {
            if db.remaining() == total_length {
                listener.on_headers_start(frame_header);
                if total_length > 0 {
                    listener.on_hpack_fragment(db.cursor());
                    db.advance_cursor(total_length);
                }
                listener.on_headers_end();
                return DecodeStatus::DecodeDone;
            }
            self.payload_state = HeadersPayloadState::HeadersReadPayload;
        } else if frame_header.is_padded() {
            self.payload_state = HeadersPayloadState::HeadersReadPadLength;
        } else {
            self.payload_state = HeadersPayloadState::HeadersStartDecodingPriorityFields;
        }
        state.initialize_remainders();
        listener.on_headers_start(frame_header);
        self.resume_decoding_payload(state, db, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        use HeadersPayloadState::*;
        let frame_header = state.frame_header;
        // `case` is the switch label being executed. Falling through to the
        // next label of the C++ switch moves `case` without touching
        // payload_state; `continue` in the C++ loop re-reads payload_state.
        let mut case = self.payload_state;
        loop {
            match case {
                HeadersReadPadLength => {
                    let status = state.read_pad_length(db, true, listener);
                    if status != DecodeStatus::DecodeDone {
                        return status;
                    }
                    if !frame_header.has_priority() {
                        self.payload_state = HeadersReadPayload;
                        case = self.payload_state;
                        continue;
                    }
                    case = HeadersStartDecodingPriorityFields;
                }
                HeadersStartDecodingPriorityFields => {
                    let status = state.start_decoding_structure_in_payload(
                        &mut self.priority_fields,
                        db,
                        listener,
                    );
                    if status != DecodeStatus::DecodeDone {
                        self.payload_state = HeadersResumeDecodingPriorityFields;
                        return status;
                    }
                    listener.on_headers_priority(self.priority_fields);
                    case = HeadersReadPayload;
                }
                HeadersReadPayload => {
                    let avail = state.available_payload(db);
                    if avail > 0 {
                        listener.on_hpack_fragment(&db.cursor()[..avail]);
                        db.advance_cursor(avail);
                        state.consume_payload(avail);
                    }
                    if state.remaining_payload > 0 {
                        self.payload_state = HeadersReadPayload;
                        return DecodeStatus::DecodeInProgress;
                    }
                    case = HeadersSkipPadding;
                }
                HeadersSkipPadding => {
                    if state.skip_padding(db, listener) {
                        listener.on_headers_end();
                        return DecodeStatus::DecodeDone;
                    }
                    self.payload_state = HeadersSkipPadding;
                    return DecodeStatus::DecodeInProgress;
                }
                HeadersResumeDecodingPriorityFields => {
                    let status = state.resume_decoding_structure_in_payload(
                        &mut self.priority_fields,
                        db,
                        listener,
                    );
                    if status != DecodeStatus::DecodeDone {
                        return status;
                    }
                    listener.on_headers_priority(self.priority_fields);
                    self.payload_state = HeadersReadPayload;
                    case = self.payload_state;
                }
            }
        }
    }
}
