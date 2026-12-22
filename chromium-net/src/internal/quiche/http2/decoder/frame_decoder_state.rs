// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/frame_decoder_state.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

//! Incrementally decodes HTTP/2 frame headers and payloads.

use super::*;

/// FrameDecoderState does not hold the listener: every method that reports
/// to it takes the listener of the current DecodeFrame call as an argument.
#[derive(Default)]
pub(super) struct FrameDecoderState {
    pub(super) frame_header: FrameHeader,
    pub(super) remaining_payload: usize,
    pub(super) remaining_padding: usize,
    pub(super) structure_decoder: StructureDecoder,
}

impl FrameDecoderState {
    pub(super) fn start_decoding_structure_in_payload(
        &mut self,
        out: &mut impl Structure,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let status = self
            .structure_decoder
            .start(out, db, &mut self.remaining_payload);
        if status != DecodeStatus::DecodeError {
            return status;
        }
        self.report_frame_size_error(listener)
    }

    pub(super) fn resume_decoding_structure_in_payload(
        &mut self,
        out: &mut impl Structure,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        if self
            .structure_decoder
            .resume(out, db, &mut self.remaining_payload)
        {
            return DecodeStatus::DecodeDone;
        }
        if self.remaining_payload > 0 {
            return DecodeStatus::DecodeInProgress;
        }
        self.report_frame_size_error(listener)
    }

    pub(super) fn initialize_remainders(&mut self) {
        self.remaining_payload = self.frame_header.payload_length as usize;
        self.remaining_padding = 0;
    }

    pub(super) fn remaining_total_payload(&self) -> usize {
        self.remaining_payload + self.remaining_padding
    }

    pub(super) fn available_payload(&self, db: &DecodeBuffer<'_>) -> usize {
        db.min_length_remaining(self.remaining_payload)
    }

    pub(super) fn available_padding(&self, db: &DecodeBuffer<'_>) -> usize {
        db.min_length_remaining(self.remaining_padding)
    }

    pub(super) fn consume_payload(&mut self, amount: usize) {
        self.remaining_payload -= amount;
    }

    pub(super) fn start_decoding_frame_header(&mut self, db: &mut DecodeBuffer<'_>) -> bool {
        self.structure_decoder
            .start_header(&mut self.frame_header, db)
    }

    pub(super) fn resume_decoding_frame_header(&mut self, db: &mut DecodeBuffer<'_>) -> bool {
        self.structure_decoder
            .resume_header(&mut self.frame_header, db)
    }

    pub(super) fn retain_flags(&mut self, valid_flags: u8) {
        self.frame_header.retain_flags(valid_flags);
    }

    pub(super) fn clear_flags(&mut self) {
        self.frame_header.flags = 0;
    }

    pub(super) fn read_pad_length(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        report_pad_length: bool,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        let total_payload = self.frame_header.payload_length as usize;
        if db.has_data() {
            let pad_length = db.decode_uint8() as usize;
            let total_padding = pad_length + 1;
            if total_padding <= total_payload {
                self.remaining_padding = pad_length;
                self.remaining_payload = total_payload - total_padding;
                if report_pad_length {
                    listener.on_pad_length(pad_length);
                }
                return DecodeStatus::DecodeDone;
            }
            let missing_length = total_padding - total_payload;
            self.remaining_payload = total_payload - 1;
            self.remaining_padding = 0;
            listener.on_padding_too_long(self.frame_header, missing_length);
            return DecodeStatus::DecodeError;
        }
        if total_payload == 0 {
            self.remaining_payload = 0;
            self.remaining_padding = 0;
            listener.on_padding_too_long(self.frame_header, 1);
            return DecodeStatus::DecodeError;
        }
        DecodeStatus::DecodeInProgress
    }

    pub(super) fn skip_padding(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        listener: &mut dyn FrameDecoderListener,
    ) -> bool {
        let avail = self.available_padding(db);
        if avail > 0 {
            listener.on_padding(&db.cursor()[..avail]);
            db.advance_cursor(avail);
            self.remaining_padding -= avail;
        }
        self.remaining_padding == 0
    }

    pub(super) fn report_frame_size_error(
        &mut self,
        listener: &mut dyn FrameDecoderListener,
    ) -> DecodeStatus {
        listener.on_frame_size_error(self.frame_header);
        DecodeStatus::DecodeError
    }
}
