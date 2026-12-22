// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/varint/hpack_varint_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

// The Go package aliases these two types of the decoder package; the other
// files of this module see them through `use super::*`.
pub use crate::internal::quiche::http2::decoder::{DecodeBuffer, DecodeStatus};

#[derive(Clone, Copy, Debug, Default)]
pub struct HpackVarintDecoder {
    pub(super) value: u64,
    pub(super) offset: u8,
}

impl HpackVarintDecoder {
    fn mark_done(&mut self) {
        self.offset = u8::MAX;
    }

    /// |prefix_value| is the first byte of the encoded varint.
    /// |prefix_length| is number of bits in the first byte that are used for
    /// encoding the integer. |db| is the rest of the buffer, that is, not
    /// including the first byte.
    pub fn start(
        &mut self,
        prefix_value: u8,
        prefix_length: u8,
        db: &mut DecodeBuffer,
    ) -> DecodeStatus {
        let prefix_mask = ((1u32 << prefix_length) - 1) as u8;
        self.value = (prefix_value & prefix_mask) as u64;
        if self.value < prefix_mask as u64 {
            self.mark_done();
            return DecodeStatus::DecodeDone;
        }
        self.offset = 0;
        self.resume(db)
    }

    /// The caller has already determined that the encoding requires multiple
    /// bytes, i.e. that the 3 to 8 low-order bits (the number determined by
    /// |prefix_length|) of the first byte are all 1. |db| is the rest of the
    /// buffer, that is, not including the first byte.
    pub fn start_extended(&mut self, prefix_length: u8, db: &mut DecodeBuffer) -> DecodeStatus {
        self.value = (1u64 << prefix_length) - 1;
        self.offset = 0;
        self.resume(db)
    }

    /// Resume decoding a variable length integer after an earlier
    /// call to start or start_extended returned DecodeInProgress.
    pub fn resume(&mut self, db: &mut DecodeBuffer) -> DecodeStatus {
        // There can be at most 10 continuation bytes. Offset is zero for the
        // first one and increases by 7 for each subsequent one.
        const MAX_OFFSET: u8 = 63;
        // Process most extension bytes without the need for overflow checking.
        while self.offset < MAX_OFFSET {
            if db.empty() {
                return DecodeStatus::DecodeInProgress;
            }
            let b = db.decode_uint8();
            let mut summand = (b & 0x7f) as u64;
            // Shifting a 7 bit value to the left by at most 56 places can never
            // overflow on uint64_t.
            summand <<= self.offset;
            // At this point,
            // |value| is at most (2^prefix_length - 1) + (2^49 - 1), and
            // |summand| is at most 255 << 56 (which is smaller than 2^63),
            // so adding them can never overflow on uint64_t.
            self.value += summand;
            // Decoding ends if continuation flag is not set.
            if b & 0x80 == 0 {
                self.mark_done();
                return DecodeStatus::DecodeDone;
            }
            self.offset += 7;
        }
        if db.empty() {
            return DecodeStatus::DecodeInProgress;
        }
        let b = db.decode_uint8();
        // No more extension bytes are allowed after this.
        if b & 0x80 == 0 {
            let mut summand = (b & 0x7f) as u64;
            // Check for overflow in left shift.
            if summand <= u64::MAX >> self.offset {
                summand <<= self.offset;
                // Check for overflow in addition.
                if self.value <= u64::MAX - summand {
                    self.value += summand;
                    self.mark_done();
                    return DecodeStatus::DecodeDone;
                }
            }
        }
        // Signal error if value is too large or there are too many extension bytes.
        self.mark_done();
        DecodeStatus::DecodeError
    }

    pub fn value(&self) -> u64 {
        self.value
    }

    /// This supports optimizations for the case of a varint with zero extension
    /// bytes, where the handling of the prefix is done by the caller.
    pub fn set_value(&mut self, value: u64) {
        self.mark_done();
        self.value = value;
    }
}
