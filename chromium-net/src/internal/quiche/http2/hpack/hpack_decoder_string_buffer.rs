// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_decoder_string_buffer.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum StringBufferState {
    #[default]
    StringReset,
    StringCollecting,
    StringComplete,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum StringBufferBacking {
    #[default]
    BackingReset,
    BackingUnbuffered,
    BackingBuffered,
}

/// HpackDecoderStringBuffer helps an HPACK decoder to avoid copies of a string
/// literal (name or value) except when necessary (e.g. when split across two
/// or more HPACK block fragments).
#[derive(Debug, Default)]
pub struct HpackDecoderStringBuffer {
    /// Storage for the string being buffered, if buffering is necessary
    /// (e.g. if Huffman encoded, buffer is storage for the decoded string).
    pub(super) buffer: Vec<u8>,

    /// C++ and Go keep a view here: of the transport buffer when the backing is
    /// unbuffered, of |buffer| when it is buffered. A Rust field cannot hold a
    /// view of the caller's fragment once the call returns, so this holds a
    /// copy of the unbuffered string; a buffered string is read from |buffer|.
    pub(super) value: Vec<u8>,

    /// The decoder to use for Huffman encoded strings.
    pub(super) decoder: HpackHuffmanDecoder,

    /// Count of bytes not yet passed to on_data.
    pub(super) remaining_len: u64,

    /// Is the HPACK string Huffman encoded?
    pub(super) is_huffman_encoded: bool,

    /// State of the string decoding process.
    pub(super) state: StringBufferState,

    /// Where is the string stored?
    pub(super) backing: StringBufferBacking,
}

impl HpackDecoderStringBuffer {
    pub fn reset(&mut self) {
        self.state = StringBufferState::StringReset;
        self.value.clear(); // Drop the copy of any unbuffered string.
    }

    // Note that for Huffman encoded strings the length of the string after
    // decoding may be larger (expected), the same or even smaller; the latter
    // are unlikely, but possible if the encoder makes odd choices.
    pub fn on_start(&mut self, huffman_encoded: bool, mut length: u64) {
        self.remaining_len = length;
        self.is_huffman_encoded = huffman_encoded;
        self.state = StringBufferState::StringCollecting;
        if huffman_encoded {
            // We don't set, clear or use value for buffered strings until on_end.
            self.decoder.reset();
            self.buffer.clear();
            self.backing = StringBufferBacking::BackingBuffered;
            // Reserve space in buffer for the uncompressed string, assuming the
            // maximum expansion. The shortest Huffman codes in the RFC are 5 bits
            // long, which then expand to 8 bits during decoding (i.e. each code is
            // for one plain text octet, aka byte), so the maximum size is 60%
            // longer than the encoded size.
            length = length * 8 / 5;
            if (self.buffer.capacity() as u64) < length {
                self.buffer = Vec::with_capacity(length as usize);
            }
        } else {
            // Assume for now that we won't need to use buffer, so don't reserve
            // space in it.
            self.backing = StringBufferBacking::BackingReset;
            // on_data is not called for empty (zero length) strings, so make sure
            // that value is cleared.
            self.value.clear();
        }
    }

    pub fn on_data(&mut self, data: &[u8]) -> bool {
        self.remaining_len -= data.len() as u64;
        if self.is_huffman_encoded {
            return self.decoder.decode(data, &mut self.buffer);
        }
        if self.backing == StringBufferBacking::BackingReset {
            // This is the first call to on_data. If data contains the entire
            // string, don't copy the string. If we later find that the HPACK
            // entry is split across input buffers, then we'll copy the string
            // into buffer. (Here the copy is made right away, into value; see the
            // note on the field.)
            if self.remaining_len == 0 {
                self.value.clear();
                self.value.extend_from_slice(data);
                self.backing = StringBufferBacking::BackingUnbuffered;
                return true;
            }
            // We need to buffer the string because it is split across input
            // buffers. Reserve space in buffer for the entire string.
            self.backing = StringBufferBacking::BackingBuffered;
            let length = self.remaining_len + data.len() as u64;
            if (self.buffer.capacity() as u64) < length {
                self.buffer = Vec::with_capacity(length as usize);
            }
            self.buffer.clear();
            self.buffer.extend_from_slice(data);
            return true;
        }
        // This is not the first call to on_data for this string, so it should
        // be buffered.
        self.buffer.extend_from_slice(data);
        true
    }

    pub fn on_end(&mut self) -> bool {
        if self.is_huffman_encoded {
            // Did the Huffman encoding of the string end properly?
            if !self.decoder.input_properly_terminated() {
                return false; // No, it didn't.
            }
        }
        // C++ and Go point value at buffer here when the string is buffered;
        // see the note on the field.
        self.state = StringBufferState::StringComplete;
        true
    }

    pub fn buffer_string_if_unbuffered(&mut self) {
        if self.state != StringBufferState::StringReset
            && self.backing == StringBufferBacking::BackingUnbuffered
        {
            self.buffer.clear();
            self.buffer.extend_from_slice(&self.value);
            // value is the view of buffer from here on.
            self.value.clear();
            self.backing = StringBufferBacking::BackingBuffered;
        }
    }

    pub fn is_buffered(&self) -> bool {
        self.state != StringBufferState::StringReset
            && self.backing == StringBufferBacking::BackingBuffered
    }

    /// Returns the completely collected string, taking it out of this object.
    pub fn release_string(&mut self) -> Vec<u8> {
        if self.state == StringBufferState::StringComplete {
            self.state = StringBufferState::StringReset;
            if self.backing == StringBufferBacking::BackingBuffered {
                self.value.clear();
                return std::mem::take(&mut self.buffer);
            }
            return std::mem::take(&mut self.value);
        }
        Vec::new()
    }
}
