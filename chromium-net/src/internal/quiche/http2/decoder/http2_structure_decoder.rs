// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/decoder/http2_structure_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// The fixed-size payload structures Http2StructureDecoder::Start and Resume
/// are instantiated with. The methods forward to the inherent
/// `encoded_size` (http2_structures.rs) and `do_decode`
/// (decode_http2_structures.rs) of each structure.
pub(super) trait Structure {
    fn encoded_size(&self) -> usize;
    fn do_decode(&mut self, b: &mut DecodeBuffer<'_>);
}

macro_rules! impl_structure {
    ($($t:ty),* $(,)?) => {
        $(impl Structure for $t {
            fn encoded_size(&self) -> usize {
                <$t>::encoded_size(self)
            }
            fn do_decode(&mut self, b: &mut DecodeBuffer<'_>) {
                <$t>::do_decode(self, b)
            }
        })*
    };
}

impl_structure!(
    PriorityFields,
    RstStreamFields,
    SettingFields,
    PushPromiseFields,
    PingFields,
    GoAwayFields,
    WindowUpdateFields,
    PriorityUpdateFields,
    AltSvcFields,
);

#[derive(Default)]
pub(super) struct StructureDecoder {
    pub(super) offset: usize,
    pub(super) buffer: [u8; FRAME_HEADER_SIZE],
}

impl StructureDecoder {
    // The two header overloads of Start and Resume use the full DecodeBuffer.
    // A payload structure must also fit within the frame's remaining payload.
    pub(super) fn start_header(
        &mut self,
        out: &mut FrameHeader,
        db: &mut DecodeBuffer<'_>,
    ) -> bool {
        if db.remaining() >= FRAME_HEADER_SIZE {
            out.do_decode(db);
            return true;
        }
        self.incomplete_start(db, FRAME_HEADER_SIZE);
        false
    }

    pub(super) fn resume_header(
        &mut self,
        out: &mut FrameHeader,
        db: &mut DecodeBuffer<'_>,
    ) -> bool {
        if self.resume_filling_buffer(db, FRAME_HEADER_SIZE) {
            let mut buffer_db = DecodeBuffer::new(&self.buffer[..FRAME_HEADER_SIZE]);
            out.do_decode(&mut buffer_db);
            return true;
        }
        false
    }

    pub(super) fn start(
        &mut self,
        out: &mut impl Structure,
        db: &mut DecodeBuffer<'_>,
        remaining_payload: &mut usize,
    ) -> DecodeStatus {
        let encoded_size = out.encoded_size();
        if db.min_length_remaining(*remaining_payload) >= encoded_size {
            out.do_decode(db);
            *remaining_payload -= encoded_size;
            return DecodeStatus::DecodeDone;
        }
        self.incomplete_start_in_payload(db, remaining_payload, encoded_size)
    }

    pub(super) fn resume(
        &mut self,
        out: &mut impl Structure,
        db: &mut DecodeBuffer<'_>,
        remaining_payload: &mut usize,
    ) -> bool {
        let encoded_size = out.encoded_size();
        if self.resume_filling_buffer_in_payload(db, remaining_payload, encoded_size) {
            let mut buffer_db = DecodeBuffer::new(&self.buffer[..encoded_size]);
            out.do_decode(&mut buffer_db);
            return true;
        }
        false
    }

    pub(super) fn incomplete_start(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        target_size: usize,
    ) -> usize {
        if target_size > self.buffer.len() {
            return 0;
        }
        let num_to_copy = db.min_length_remaining(target_size);
        self.buffer[..num_to_copy].copy_from_slice(&db.cursor()[..num_to_copy]);
        self.offset = num_to_copy;
        db.advance_cursor(num_to_copy);
        num_to_copy
    }

    pub(super) fn incomplete_start_in_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        remaining_payload: &mut usize,
        mut target_size: usize,
    ) -> DecodeStatus {
        if *remaining_payload < target_size {
            target_size = *remaining_payload;
        }
        *remaining_payload -= self.incomplete_start(db, target_size);
        if *remaining_payload > 0 && db.empty() {
            return DecodeStatus::DecodeInProgress;
        }
        DecodeStatus::DecodeError
    }

    pub(super) fn resume_filling_buffer(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        target_size: usize,
    ) -> bool {
        if target_size < self.offset {
            return false;
        }
        let needed = target_size - self.offset;
        let num_to_copy = db.min_length_remaining(needed);
        self.buffer[self.offset..self.offset + num_to_copy]
            .copy_from_slice(&db.cursor()[..num_to_copy]);
        db.advance_cursor(num_to_copy);
        self.offset += num_to_copy;
        needed == num_to_copy
    }

    pub(super) fn resume_filling_buffer_in_payload(
        &mut self,
        db: &mut DecodeBuffer<'_>,
        remaining_payload: &mut usize,
        target_size: usize,
    ) -> bool {
        if target_size < self.offset {
            return false;
        }
        let needed = target_size - self.offset;
        let mut limit = needed;
        if *remaining_payload < limit {
            limit = *remaining_payload;
        }
        let num_to_copy = db.min_length_remaining(limit);
        self.buffer[self.offset..self.offset + num_to_copy]
            .copy_from_slice(&db.cursor()[..num_to_copy]);
        db.advance_cursor(num_to_copy);
        self.offset += num_to_copy;
        *remaining_payload -= num_to_copy;
        needed == num_to_copy
    }
}
