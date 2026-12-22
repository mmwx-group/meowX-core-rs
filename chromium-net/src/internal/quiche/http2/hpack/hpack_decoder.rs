// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// Decodes HPACK blocks, calls an HpackDecoderListener with the decoded header
/// entries. Also notifies the listener of errors and of the boundaries of the
/// HPACK blocks.
///
/// C++ and Go wire the three members to each other and to the listener when
/// the decoder is constructed. In Rust the listener is passed to the three
/// block-level calls, and decode_fragment builds the chain block decoder ->
/// whole entry buffer -> decoder state -> listener for the duration of the call.
#[derive(Debug)]
pub struct HpackDecoder {
    /// The decompressor state, as defined by HPACK (i.e. the static and dynamic
    /// tables).
    pub(super) decoder_state: HpackDecoderState,

    /// Assembles the various parts of a header entry into whole entries.
    pub(super) entry_buffer: HpackWholeEntryBuffer,

    /// The decoder of HPACK blocks into entry parts, passed to entry_buffer.
    pub(super) block_decoder: HpackBlockDecoder,

    /// Error code if an error has occurred, HpackDecodingError::Ok otherwise.
    pub(super) err: HpackDecodingError,
}

impl HpackDecoder {
    /// max_string_size specifies the maximum size of an on-the-wire string (name
    /// or value, plain or Huffman encoded) that will be accepted. See sections
    /// 5.1 and 5.2 of RFC 7541. This is a defense against OOM attacks; HTTP/2
    /// allows a decoder to enforce any limit of the size of the header lists
    /// that it is willing to decode, including less than the MAX_HEADER_LIST_SIZE
    /// setting, a setting that is initially unlimited. For example, we might
    /// choose to send a MAX_HEADER_LIST_SIZE of 64KB, and to use that same value
    /// as the upper bound for individual strings.
    pub fn new(max_string_size: u64) -> HpackDecoder {
        HpackDecoder {
            decoder_state: HpackDecoderState::new(),
            entry_buffer: HpackWholeEntryBuffer::new(max_string_size),
            block_decoder: HpackBlockDecoder::new(),
            err: HpackDecodingError::Ok,
        }
    }

    pub fn set_max_string_size_bytes(&mut self, size: u64) {
        self.entry_buffer.set_max_string_size_bytes(size);
    }

    /// apply_header_table_size_setting notifies this object that this endpoint
    /// has received a SETTINGS ACK frame acknowledging an earlier SETTINGS frame
    /// from this endpoint specifying a new value for SETTINGS_HEADER_TABLE_SIZE
    /// (the maximum size of the dynamic table that this endpoint will use to
    /// decode HPACK blocks).
    /// Because a SETTINGS frame can contain SETTINGS_HEADER_TABLE_SIZE values,
    /// the caller must keep track of those multiple changes, and make
    /// corresponding calls to this method. In particular, a call must be made
    /// with the lowest value acknowledged by the peer, and a call must be made
    /// with the final value acknowledged, in that order; additional calls may
    /// be made if additional values were sent. These calls must be made between
    /// decoding the SETTINGS ACK, and before the next HPACK block is decoded.
    pub fn apply_header_table_size_setting(&mut self, size: u32) {
        self.decoder_state.apply_header_table_size_setting(size);
    }

    /// Returns the most recently applied value of SETTINGS_HEADER_TABLE_SIZE.
    pub fn get_current_header_table_size_setting(&self) -> u64 {
        self.decoder_state.get_current_header_table_size_setting()
    }

    pub fn get_dynamic_table_size(&self) -> u64 {
        self.decoder_state.get_dynamic_table_size()
    }

    /// Error code if an error has occurred, HpackDecodingError::Ok otherwise.
    pub fn error_code(&self) -> HpackDecodingError {
        self.err
    }

    /// Prepares the decoder for decoding a new HPACK block, and announces this to
    /// its listener. Returns true if OK to continue with decoding, false if an
    /// error has been detected, which for start_decoding_block means the error was
    /// detected while decoding a previous HPACK block.
    pub fn start_decoding_block(&mut self, listener: &mut dyn HpackDecoderListener) -> bool {
        if self.detect_error() {
            return false;
        }
        // TODO(jamessynge): Eliminate Reset(), which shouldn't be necessary
        // if there are no errors, and shouldn't be necessary with errors if
        // we never resume decoding after an error has been detected.
        self.block_decoder.reset();
        self.decoder_state.on_header_block_start(listener);
        true
    }

    /// Decodes a fragment (some or all of the remainder) of an HPACK block,
    /// reporting header entries (name & value pairs) that it completely decodes
    /// in the process to the listener. Returns true successfully decoded, false if
    /// an error has been detected, either during decoding of the fragment, or
    /// prior to this call.
    pub fn decode_fragment(
        &mut self,
        db: &mut DecodeBuffer,
        listener: &mut dyn HpackDecoderListener,
    ) -> bool {
        if self.detect_error() {
            return false;
        }
        // Decode contents of db as an HPACK block fragment, forwards the decoded
        // entries to entry_buffer, which in turn forwards them to decode_state,
        // which finally forwards them to the HpackDecoderListener.
        let status = {
            let HpackDecoder {
                decoder_state,
                entry_buffer,
                block_decoder,
                ..
            } = self;
            let mut state_listener = HpackDecoderStateListener {
                state: decoder_state,
                listener: &mut *listener,
            };
            let mut buffer_listener = HpackWholeEntryBufferListener {
                buffer: entry_buffer,
                listener: &mut state_listener,
            };
            block_decoder.decode(db, &mut buffer_listener)
        };
        if status == DecodeStatus::DecodeError {
            self.report_error(self.block_decoder.error_code(), listener);
            return false;
        } else if self.detect_error() {
            return false;
        }
        // Should be positioned between entries iff decoding is complete.
        if !self.block_decoder.before_entry {
            self.entry_buffer.buffer_strings_if_unbuffered();
        }
        true
    }

    /// Completes the process of decoding an HPACK block: if the HPACK block was
    /// properly terminated, announces the end of the header list to the listener
    /// and returns true; else returns false.
    pub fn end_decoding_block(&mut self, listener: &mut dyn HpackDecoderListener) -> bool {
        if self.detect_error() {
            return false;
        }
        if !self.block_decoder.before_entry {
            // The HPACK block ended in the middle of an entry.
            self.report_error(HpackDecodingError::TruncatedBlock, listener);
            return false;
        }
        self.decoder_state.on_header_block_end(listener);
        if self.detect_error() {
            // HpackDecoderState will have reported the error.
            return false;
        }
        true
    }

    /// If no error has been detected so far, query |decoder_state| for errors and
    /// set |err| if necessary. Returns true if an error has ever been
    /// detected.
    pub fn detect_error(&mut self) -> bool {
        if self.err != HpackDecodingError::Ok {
            return true;
        }
        if self.decoder_state.err != HpackDecodingError::Ok {
            self.err = self.decoder_state.err;
        }
        self.err != HpackDecodingError::Ok
    }

    /// Reports an error to the listener IF this is the first error detected.
    fn report_error(&mut self, err: HpackDecodingError, listener: &mut dyn HpackDecoderListener) {
        if self.err == HpackDecodingError::Ok {
            self.err = err;
            listener.on_header_error_detected(err.error());
        }
    }
}
