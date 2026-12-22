// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_string_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum StringDecoderState {
    #[default]
    StartDecodingLength,
    DecodingString,
    ResumeDecodingLength,
}

/// Decodes a single string in an HPACK header entry. The high order bit of
/// the first byte of the length is the H (Huffman) bit indicating whether
/// the value is Huffman encoded, and the remainder of the byte is the first
/// 7 bits of an HPACK varint.
///
/// Call start() to begin decoding; if it returns DecodeInProgress, then call
/// resume() when more input is available, repeating until DecodeInProgress is
/// not returned. If DecodeDone or DecodeError is returned, then resume() must
/// not be called until start() has been called to start decoding a new string.
#[derive(Debug, Default)]
pub struct HpackStringDecoder {
    pub(super) length_decoder: HpackVarintDecoder,
    /// These fields are initialized just to keep ASAN happy about reading
    /// them from DebugString().
    pub(super) remaining: u64,
    pub(super) state: StringDecoderState,
    pub(super) huffman_encoded: bool,
}

impl HpackStringDecoder {
    pub fn start(
        &mut self,
        db: &mut DecodeBuffer,
        cb: &mut dyn HpackStringDecoderListener,
    ) -> DecodeStatus {
        // Fast decode path is used if the string is under 127 bytes and the
        // entire length of the string is in the decode buffer. More than 83% of
        // string lengths are encoded in just one byte.
        if db.has_data() && db.cursor()[0] & 0x7f != 0x7f {
            // The string is short.
            let h_and_prefix = db.decode_uint8();
            let length = (h_and_prefix & 0x7f) as usize;
            let huffman_encoded = h_and_prefix & 0x80 == 0x80;
            cb.on_string_start(huffman_encoded, length as u64);
            if length <= db.remaining() {
                // Yeah, we've got the whole thing in the decode buffer.
                // Ideally this will be the common case. Note that we don't
                // update any of the member variables in this path.
                cb.on_string_data(&db.cursor()[..length]);
                db.advance_cursor(length);
                cb.on_string_end();
                return DecodeStatus::DecodeDone;
            }
            // Not all in the buffer.
            self.huffman_encoded = huffman_encoded;
            self.remaining = length as u64;
            // Call resume to decode the string body, which is only partially
            // in the decode buffer (or not at all).
            self.state = StringDecoderState::DecodingString;
            return self.resume(db, cb);
        }
        // Call resume to decode the string length, which is either not in
        // the decode buffer, or spans multiple bytes.
        self.state = StringDecoderState::StartDecodingLength;
        self.resume(db, cb)
    }

    pub fn resume(
        &mut self,
        db: &mut DecodeBuffer,
        cb: &mut dyn HpackStringDecoderListener,
    ) -> DecodeStatus {
        let mut status = DecodeStatus::DecodeDone;
        loop {
            match self.state {
                StringDecoderState::StartDecodingLength => {
                    if !self.start_decoding_length(db, cb, &mut status) {
                        // The length is split across decode buffers.
                        return status;
                    }
                    // We've finished decoding the length, which spanned one or more
                    // bytes. Approximately 17% of strings have a length that is greater
                    // than 126 bytes, and thus the length is encoded in more than one
                    // byte, and so doesn't get the benefit of the optimization in
                    // start() for single byte lengths. But, we still expect that most
                    // of such strings will be contained entirely in a single decode
                    // buffer, and hence this fall through skips another trip through the
                    // switch above and more importantly skips setting the state_ variable
                    // again in those cases where we don't need it.
                    return self.decode_string(db, cb);
                }
                StringDecoderState::DecodingString => {
                    return self.decode_string(db, cb);
                }
                StringDecoderState::ResumeDecodingLength => {
                    if !self.resume_decoding_length(db, cb, &mut status) {
                        return status;
                    }
                }
            }
        }
    }

    /// Returns true if the length is fully decoded and the listener wants the
    /// decoding to continue, false otherwise; status is set to the status from
    /// the varint decoder.
    /// If the length is not fully decoded, case state_ is set appropriately
    /// for the next call to resume.
    fn start_decoding_length(
        &mut self,
        db: &mut DecodeBuffer,
        cb: &mut dyn HpackStringDecoderListener,
        status: &mut DecodeStatus,
    ) -> bool {
        if db.empty() {
            *status = DecodeStatus::DecodeInProgress;
            self.state = StringDecoderState::StartDecodingLength;
            return false;
        }
        let h_and_prefix = db.decode_uint8();
        self.huffman_encoded = h_and_prefix & 0x80 == 0x80;
        *status = self.length_decoder.start(h_and_prefix, 7, db);
        if *status == DecodeStatus::DecodeDone {
            return self.on_string_start(cb, status);
        }
        // Set the state to cover the DecodeStatus::DecodeInProgress case.
        // Won't be needed if the status is DecodeStatus::DecodeError.
        self.state = StringDecoderState::ResumeDecodingLength;
        false
    }

    /// Returns true if the length is fully decoded and the listener wants the
    /// decoding to continue, false otherwise; status is set to the status from
    /// the varint decoder; state_ is updated when fully decoded.
    /// If the length is not fully decoded, case state_ is set appropriately
    /// for the next call to resume.
    fn resume_decoding_length(
        &mut self,
        db: &mut DecodeBuffer,
        cb: &mut dyn HpackStringDecoderListener,
        status: &mut DecodeStatus,
    ) -> bool {
        *status = self.length_decoder.resume(db);
        if *status == DecodeStatus::DecodeDone {
            self.state = StringDecoderState::DecodingString;
            return self.on_string_start(cb, status);
        }
        false
    }

    /// Returns true if the listener wants the decoding to continue, and
    /// false otherwise, in which case status set.
    fn on_string_start(
        &mut self,
        cb: &mut dyn HpackStringDecoderListener,
        status: &mut DecodeStatus,
    ) -> bool {
        if self.length_decoder.value() > u32::MAX as u64 {
            // Upper layer decoder is even more strict about the string length. But
            // for simplicity, and to avoid the possibility of integer overflow on
            // 32-bit platforms, strings with lengths greater than 2^32 are rejected.
            *status = DecodeStatus::DecodeError;
            return false;
        }
        self.remaining = self.length_decoder.value();
        // Make callback so consumer knows what is coming.
        cb.on_string_start(self.huffman_encoded, self.remaining);
        true
    }

    /// Passes the available portion of the string to the listener, and signals
    /// the end of the string when it is reached. Returns DecodeDone or
    /// DecodeInProgress as appropriate.
    fn decode_string(
        &mut self,
        db: &mut DecodeBuffer,
        cb: &mut dyn HpackStringDecoderListener,
    ) -> DecodeStatus {
        let mut n = db.remaining() as u64;
        if n > self.remaining {
            n = self.remaining;
        }
        if n > 0 {
            cb.on_string_data(&db.cursor()[..n as usize]);
            db.advance_cursor(n as usize);
            self.remaining -= n;
        }
        if self.remaining == 0 {
            cb.on_string_end();
            return DecodeStatus::DecodeDone;
        }
        self.state = StringDecoderState::DecodingString;
        DecodeStatus::DecodeInProgress
    }
}
