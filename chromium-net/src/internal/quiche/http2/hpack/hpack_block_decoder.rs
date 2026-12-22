// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_block_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// HpackBlockDecoder decodes an entire HPACK block (or the available portion
/// thereof in the DecodeBuffer) into entries, but doesn't include HPACK static
/// or dynamic table support, so table indices remain indices at this level.
/// Reports the entries to an HpackEntryDecoderListener.
#[derive(Debug)]
pub struct HpackBlockDecoder {
    pub(super) entry_decoder: HpackEntryDecoder,
    /// Is the decoding process between entries (i.e. would the next byte be the
    /// first byte of a new HPACK entry)?
    pub(super) before_entry: bool,
}

impl HpackBlockDecoder {
    pub(super) fn new() -> HpackBlockDecoder {
        HpackBlockDecoder {
            entry_decoder: HpackEntryDecoder::default(),
            before_entry: true,
        }
    }

    /// Return error code after decoding error occurred in HpackEntryDecoder.
    pub(super) fn error_code(&self) -> HpackDecodingError {
        self.entry_decoder.err
    }

    /// Prepares the decoder to start decoding a new HPACK block.
    pub fn reset(&mut self) {
        self.before_entry = true;
    }

    /// Decode the fragment of the HPACK block contained in the decode buffer.
    pub fn decode(
        &mut self,
        db: &mut DecodeBuffer,
        listener: &mut dyn HpackEntryDecoderListener,
    ) -> DecodeStatus {
        if !self.before_entry {
            let status = self.entry_decoder.resume(db, listener);
            match status {
                DecodeStatus::DecodeDone => self.before_entry = true,
                DecodeStatus::DecodeInProgress => return DecodeStatus::DecodeInProgress,
                DecodeStatus::DecodeError => return DecodeStatus::DecodeError,
            }
        }
        while db.has_data() {
            let status = self.entry_decoder.start(db, listener);
            match status {
                DecodeStatus::DecodeDone => continue,
                DecodeStatus::DecodeInProgress => {
                    self.before_entry = false;
                    return DecodeStatus::DecodeInProgress;
                }
                DecodeStatus::DecodeError => return DecodeStatus::DecodeError,
            }
        }
        DecodeStatus::DecodeDone
    }
}
