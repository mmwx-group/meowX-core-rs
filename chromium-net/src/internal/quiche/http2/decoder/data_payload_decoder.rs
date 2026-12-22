// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/payload_decoders/data_payload_decoder.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DataPayloadState {
    #[default]
    DataReadPadLength,
    DataReadPayload,
    DataSkipPadding,
}

#[derive(Default)]
pub(super) struct DataPayloadDecoder {
    pub(super) payload_state: DataPayloadState,
}

impl DataPayloadDecoder {
    pub(super) fn start_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let frame_header = state.frame_header;
        let total_length = frame_header.payload_length as usize;
        if !frame_header.is_padded() {
            if db.remaining() == total_length {
                listener.on_data_start(frame_header);
                if total_length > 0 {
                    listener.on_data_payload(db.cursor());
                    db.advance_cursor(total_length);
                }
                listener.on_data_end();
                return DecodeStatus::DecodeDone;
            }
            self.payload_state = DataPayloadState::DataReadPayload;
        } else {
            self.payload_state = DataPayloadState::DataReadPadLength;
        }
        state.initialize_remainders();
        listener.on_data_start(frame_header);
        self.resume_decoding_payload(state, db, listener)
    }

    pub(super) fn resume_decoding_payload(
        &mut self,
        state: &mut FrameDecoderState,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        use DataPayloadState::*;
        // `case` is the switch label being executed; falling through to the
        // next label of the C++ switch moves `case` without touching payload_state.
        let mut case = self.payload_state;
        loop {
            match case {
                DataReadPadLength => {
                    let status = state.read_pad_length(db, true, listener);
                    if status != DecodeStatus::DecodeDone {
                        return status;
                    }
                    case = DataReadPayload;
                }
                DataReadPayload => {
                    let avail = state.available_payload(db);
                    if avail > 0 {
                        listener.on_data_payload(&db.cursor()[..avail]);
                        db.advance_cursor(avail);
                        state.consume_payload(avail);
                    }
                    if state.remaining_payload > 0 {
                        self.payload_state = DataReadPayload;
                        return DecodeStatus::DecodeInProgress;
                    }
                    case = DataSkipPadding;
                }
                DataSkipPadding => {
                    if state.skip_padding(db, listener) {
                        listener.on_data_end();
                        return DecodeStatus::DecodeDone;
                    }
                    self.payload_state = DataSkipPadding;
                    return DecodeStatus::DecodeInProgress;
                }
            }
        }
    }
}
