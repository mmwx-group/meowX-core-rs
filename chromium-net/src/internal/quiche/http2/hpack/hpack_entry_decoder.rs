// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/hpack/decoder/hpack_entry_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// Converts calls from HpackStringDecoder when decoding a header name into the
/// appropriate HpackEntryDecoderListener::on_name* calls.
pub(super) struct NameDecoderListener<'a> {
    pub(super) listener: &'a mut dyn HpackEntryDecoderListener,
}

impl HpackStringDecoderListener for NameDecoderListener<'_> {
    fn on_string_start(&mut self, huffman_encoded: bool, length: u64) -> bool {
        self.listener.on_name_start(huffman_encoded, length);
        true
    }

    fn on_string_data(&mut self, data: &[u8]) {
        self.listener.on_name_data(data);
    }

    fn on_string_end(&mut self) {
        self.listener.on_name_end();
    }
}

/// Converts calls from HpackStringDecoder when decoding a header value into
/// the appropriate HpackEntryDecoderListener::on_value* calls.
pub(super) struct ValueDecoderListener<'a> {
    pub(super) listener: &'a mut dyn HpackEntryDecoderListener,
}

impl HpackStringDecoderListener for ValueDecoderListener<'_> {
    fn on_string_start(&mut self, huffman_encoded: bool, length: u64) -> bool {
        self.listener.on_value_start(huffman_encoded, length);
        true
    }

    fn on_string_data(&mut self, data: &[u8]) {
        self.listener.on_value_data(data);
    }

    fn on_string_end(&mut self) {
        self.listener.on_value_end();
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum EntryDecoderState {
    /// Have started decoding the type/varint, but didn't finish on the previous
    /// attempt. Next state is ResumeDecodingType or DecodedType.
    #[default]
    ResumeDecodingType,

    /// Have just finished decoding the type/varint. Final state if the type is
    /// IndexedHeader or DynamicTableSizeUpdate. Otherwise, the next state is
    /// StartDecodingName (if the varint is 0), else StartDecodingValue.
    DecodedType,

    /// Ready to start decoding the literal name of a header entry. Next state
    /// is ResumeDecodingName (if the name is split across decode buffers),
    /// else StartDecodingValue.
    StartDecodingName,

    /// Resume decoding the literal name of a header that is split across decode
    /// buffers.
    ResumeDecodingName,

    /// Ready to start decoding the literal value of a header entry. Final state
    /// if the value string is entirely in the decode buffer, else the next state
    /// is ResumeDecodingValue.
    StartDecodingValue,

    /// Resume decoding the literal value of a header that is split across decode
    /// buffers.
    ResumeDecodingValue,
}

/// HpackEntryDecoder decodes a single HPACK entry (i.e. one header or one
/// dynamic table size update), in a resumable fashion. The first call, start(),
/// must provide a non-empty decode buffer. Continue with calls to resume() if
/// start, and any subsequent calls to resume, returns DecodeInProgress.
#[derive(Debug, Default)]
pub struct HpackEntryDecoder {
    pub(super) entry_type_decoder: HpackEntryTypeDecoder,
    pub(super) string_decoder: HpackStringDecoder,
    pub(super) state: EntryDecoderState,
    pub(super) err: HpackDecodingError,
}

impl HpackEntryDecoder {
    /// Only call when the decode buffer has data (i.e. HpackBlockDecoder must
    /// not call until there is data).
    pub fn start(
        &mut self,
        db: &mut DecodeBuffer,
        listener: &mut dyn HpackEntryDecoderListener,
    ) -> DecodeStatus {
        let status = self.entry_type_decoder.start(db);
        match status {
            DecodeStatus::DecodeDone => {
                // The type of the entry and its varint fit into the current decode
                // buffer.
                if self.entry_type_decoder.varint() > u32::MAX as u64 {
                    self.err = HpackDecodingError::IndexVarintError;
                    return DecodeStatus::DecodeError;
                }
                if self.entry_type_decoder.entry_type() == HpackEntryType::IndexedHeader {
                    // The entry consists solely of the entry type and varint.
                    // This is by far the most common case in practice.
                    listener.on_indexed_header(self.entry_type_decoder.varint());
                    return DecodeStatus::DecodeDone;
                }
                self.state = EntryDecoderState::DecodedType;
                self.resume(db, listener)
            }
            DecodeStatus::DecodeInProgress => {
                // Hit the end of the decode buffer before fully decoding
                // the entry type and varint.
                self.state = EntryDecoderState::ResumeDecodingType;
                status
            }
            DecodeStatus::DecodeError => {
                // The varint must have been invalid (too long).
                self.err = HpackDecodingError::IndexVarintError;
                status
            }
        }
    }

    /// Only call resume if the previous call (start or resume) returned
    /// DecodeInProgress; resume is also called from start when it has succeeded
    /// in decoding the entry type and its varint.
    pub fn resume(
        &mut self,
        db: &mut DecodeBuffer,
        listener: &mut dyn HpackEntryDecoderListener,
    ) -> DecodeStatus {
        let mut status;
        loop {
            match self.state {
                EntryDecoderState::ResumeDecodingType => {
                    // entry_type_decoder returned DecodeInProgress when last called.
                    status = self.entry_type_decoder.resume(db);
                    if status == DecodeStatus::DecodeError {
                        self.err = HpackDecodingError::IndexVarintError;
                    }
                    if status != DecodeStatus::DecodeDone {
                        return status;
                    }
                    // Falls through: the next pass handles DecodedType.
                    self.state = EntryDecoderState::DecodedType;
                }
                EntryDecoderState::DecodedType => {
                    // entry_type_decoder returned DecodeDone, now need to decide how
                    // to proceed.
                    if self.entry_type_decoder.varint() > u32::MAX as u64 {
                        self.err = HpackDecodingError::IndexVarintError;
                        return DecodeStatus::DecodeError;
                    }
                    if self.dispatch_on_type(listener) {
                        // All done.
                        return DecodeStatus::DecodeDone;
                    }
                }
                EntryDecoderState::StartDecodingName => {
                    status = self.string_decoder.start(
                        db,
                        &mut NameDecoderListener {
                            listener: &mut *listener,
                        },
                    );
                    if status != DecodeStatus::DecodeDone {
                        // On the assumption that the status is DecodeInProgress,
                        // set state accordingly; unnecessary if status is
                        // DecodeError, but that will only happen if the varint
                        // encoding the name's length is too long.
                        self.state = EntryDecoderState::ResumeDecodingName;
                        if status == DecodeStatus::DecodeError {
                            self.err = HpackDecodingError::NameLengthVarintError;
                        }
                        return status;
                    }
                    // Falls through: the next pass handles StartDecodingValue.
                    self.state = EntryDecoderState::StartDecodingValue;
                }
                EntryDecoderState::StartDecodingValue => {
                    status = self.string_decoder.start(
                        db,
                        &mut ValueDecoderListener {
                            listener: &mut *listener,
                        },
                    );
                    if status == DecodeStatus::DecodeError {
                        self.err = HpackDecodingError::ValueLengthVarintError;
                    }
                    if status == DecodeStatus::DecodeDone {
                        // Done with decoding the literal value, so we've reached the
                        // end of the header entry.
                        return status;
                    }
                    // On the assumption that the status is DecodeInProgress, set
                    // state accordingly; unnecessary if status is DecodeError, but
                    // that will only happen if the varint encoding the value's length
                    // is too long.
                    self.state = EntryDecoderState::ResumeDecodingValue;
                    return status;
                }
                EntryDecoderState::ResumeDecodingName => {
                    // The literal name was split across decode buffers.
                    status = self.string_decoder.resume(
                        db,
                        &mut NameDecoderListener {
                            listener: &mut *listener,
                        },
                    );
                    if status != DecodeStatus::DecodeDone {
                        // On the assumption that the status is DecodeInProgress,
                        // set state accordingly; unnecessary if status is
                        // DecodeError, but that will only happen if the varint
                        // encoding the name's length is too long.
                        self.state = EntryDecoderState::ResumeDecodingName;
                        if status == DecodeStatus::DecodeError {
                            self.err = HpackDecodingError::NameLengthVarintError;
                        }
                        return status;
                    }
                    self.state = EntryDecoderState::StartDecodingValue;
                }
                EntryDecoderState::ResumeDecodingValue => {
                    // The literal value was split across decode buffers.
                    status = self.string_decoder.resume(
                        db,
                        &mut ValueDecoderListener {
                            listener: &mut *listener,
                        },
                    );
                    if status == DecodeStatus::DecodeError {
                        self.err = HpackDecodingError::ValueLengthVarintError;
                    }
                    if status == DecodeStatus::DecodeDone {
                        // Done with decoding the value, therefore the entry as a whole.
                        return status;
                    }
                    // On the assumption that the status is DecodeInProgress, set
                    // state accordingly; unnecessary if status is DecodeError, but
                    // that will only happen if the varint encoding the value's length
                    // is too long.
                    self.state = EntryDecoderState::ResumeDecodingValue;
                    return status;
                }
            }
        }
    }

    /// Implements handling state DecodedType.
    fn dispatch_on_type(&mut self, listener: &mut dyn HpackEntryDecoderListener) -> bool {
        let (entry_type, varint) = (
            self.entry_type_decoder.entry_type(),
            self.entry_type_decoder.varint(),
        );
        match entry_type {
            HpackEntryType::IndexedHeader => {
                // The entry consists solely of the entry type and varint. See:
                // http://httpwg.org/specs/rfc7541.html#indexed.header.representation
                listener.on_indexed_header(varint);
                true
            }
            HpackEntryType::IndexedLiteralHeader
            | HpackEntryType::UnindexedLiteralHeader
            | HpackEntryType::NeverIndexedLiteralHeader => {
                // The entry has a literal value, and if the varint is zero also has a
                // literal name preceding the value. See:
                // http://httpwg.org/specs/rfc7541.html#literal.header.representation
                listener.on_start_literal_header(entry_type, varint);
                if varint == 0 {
                    self.state = EntryDecoderState::StartDecodingName;
                } else {
                    self.state = EntryDecoderState::StartDecodingValue;
                }
                false
            }
            HpackEntryType::DynamicTableSizeUpdate => {
                // The entry consists solely of the entry type and varint. FWIW, I've
                // never seen this type of entry in production (primarily browser
                // traffic) so if you're designing an HPACK successor someday, consider
                // dropping it or giving it a much longer prefix. See:
                // http://httpwg.org/specs/rfc7541.html#encoding.context.update
                listener.on_dynamic_table_size_update(varint);
                true
            }
        }
    }
}
