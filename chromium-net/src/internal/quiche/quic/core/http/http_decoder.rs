// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/http/http_decoder.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Processes HTTP/3 frames, settings and control streams.

use std::cell::{Cell, RefCell};

use super::*;
use crate::internal::quiche::common::DataReader;
use crate::internal::quiche::http2::decoder as http2;

const PAYLOAD_LENGTH_LIMIT: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DecoderState {
    ReadingFrameLength,
    ReadingFrameType,
    BufferOrParsePayload,
    ReadingFramePayload,
    FinishParsing,
    ParsingNoLongerPossible,
    Error,
}

/// A visitor may query the decoder from its callbacks, so the state is in
/// cells and the visitor is an argument of `process_input`.
pub struct Decoder {
    allow_web_transport_stream: Cell<bool>,
    pub(super) state: Cell<DecoderState>,
    current_frame_type: Cell<FrameType>,
    current_length_field_length: Cell<u64>,
    remaining_length_field_length: Cell<u64>,
    current_frame_length: Cell<u64>,
    pub(super) remaining_frame_length: Cell<u64>,
    current_type_field_length: Cell<u64>,
    remaining_type_field_length: Cell<u64>,
    err: Cell<ErrorCode>,
    error_detail: RefCell<String>,
    buffer: RefCell<Vec<u8>>,
    length_buffer: Cell<[u8; 8]>,
    type_buffer: Cell<[u8; 8]>,
    pub(super) enable_origin_frame: Cell<bool>,
    decoded_frame_types: RefCell<Vec<FrameType>>,
}

impl Default for Decoder {
    fn default() -> Decoder {
        Decoder::new()
    }
}

pub fn decode_settings(data: &[u8], frame: &mut SettingsFrame) -> bool {
    let mut reader = DataReader::new(data);
    let mut frame_type = 0;
    if !reader.read_var_int62(&mut frame_type) {
        return false;
    }
    if frame_type != FrameType::SETTINGS.0 {
        return false;
    }
    let mut frame_contents: &[u8] = &[];
    if !reader.read_string_piece_var_int62(&mut frame_contents) {
        return false;
    }
    let mut frame_reader = DataReader::new(frame_contents);
    while !frame_reader.is_done_reading() {
        let mut id = 0;
        if !frame_reader.read_var_int62(&mut id) {
            return false;
        }
        let mut content = 0;
        if !frame_reader.read_var_int62(&mut content) {
            return false;
        }
        if frame.contains_key(&id) {
            return false;
        }
        frame.insert(id, content);
    }
    true
}

/// Clip the QUIC byte count before converting to a native slice length.
fn min_byte_count(remaining: u64, available: usize) -> u64 {
    remaining.min(available as u64)
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder {
            allow_web_transport_stream: Cell::new(false),
            state: Cell::new(DecoderState::ReadingFrameType),
            current_frame_type: Cell::default(),
            current_length_field_length: Cell::new(0),
            remaining_length_field_length: Cell::new(0),
            current_frame_length: Cell::new(0),
            remaining_frame_length: Cell::new(0),
            current_type_field_length: Cell::new(0),
            remaining_type_field_length: Cell::new(0),
            err: Cell::new(NO_ERROR),
            error_detail: RefCell::default(),
            buffer: RefCell::default(),
            length_buffer: Cell::default(),
            type_buffer: Cell::default(),
            enable_origin_frame: Cell::new(true), // enable_h3_origin_frame
            decoded_frame_types: RefCell::default(),
        }
    }

    pub fn error_code(&self) -> ErrorCode {
        self.err.get()
    }
    pub fn error_detail(&self) -> String {
        self.error_detail.borrow().clone()
    }
    pub fn at_frame_boundary(&self) -> bool {
        self.state.get() == DecoderState::ReadingFrameType
    }
    pub fn enable_web_transport_stream_parsing(&self) {
        self.allow_web_transport_stream.set(true);
    }
    pub fn decoded_frame_types(&self) -> Vec<FrameType> {
        self.decoded_frame_types.borrow().clone()
    }

    pub fn process_input(&self, data: &[u8], visitor: &dyn Visitor) -> usize {
        let mut reader = DataReader::new(data);
        let mut continue_processing = true;
        while continue_processing
            && (reader.bytes_remaining() != 0
                || self.state.get() == DecoderState::BufferOrParsePayload
                || self.state.get() == DecoderState::FinishParsing)
        {
            continue_processing = match self.state.get() {
                DecoderState::ReadingFrameType => self.read_frame_type(&mut reader, visitor),
                DecoderState::ReadingFrameLength => self.read_frame_length(&mut reader, visitor),
                DecoderState::BufferOrParsePayload => self.buffer_or_parse_payload(&mut reader, visitor),
                DecoderState::ReadingFramePayload => self.read_frame_payload(&mut reader, visitor),
                DecoderState::FinishParsing => self.finish_parsing(visitor),
                DecoderState::ParsingNoLongerPossible => {
                    self.raise_error(
                        INTERNAL_ERROR,
                        "HttpDecoder called after an indefinite-length frame has been received",
                        visitor,
                    );
                    false
                }
                // Callers must stop after OnError. Never spin on unconsumed input.
                DecoderState::Error => false,
            };
        }
        data.len() - reader.bytes_remaining()
    }

    fn read_frame_type(&self, reader: &mut DataReader<'_>, visitor: &dyn Visitor) -> bool {
        let mut frame_type = 0;
        if self.current_type_field_length.get() == 0 {
            let length = reader.peek_var_int62_length() as u64;
            self.current_type_field_length.set(length);
            if length > reader.bytes_remaining() as u64 {
                self.remaining_type_field_length.set(length);
                self.buffer_frame_type(reader);
                return true;
            }
            reader.read_var_int62(&mut frame_type);
        } else {
            self.buffer_frame_type(reader);
            if self.remaining_type_field_length.get() != 0 {
                return true;
            }
            let type_buffer = self.type_buffer.get();
            let mut type_reader = DataReader::new(&type_buffer[..self.current_type_field_length.get() as usize]);
            type_reader.read_var_int62(&mut frame_type);
        }
        let frame_type = FrameType(frame_type);
        self.current_frame_type.set(frame_type);

        {
            let mut decoded_frame_types = self.decoded_frame_types.borrow_mut();
            if decoded_frame_types.len() < 10 {
                decoded_frame_types.push(frame_type);
            }
        }

        if frame_type.0 == http2::FrameType::PRIORITY.0 as u64
            || frame_type.0 == http2::FrameType::PING.0 as u64
            || frame_type.0 == http2::FrameType::WINDOW_UPDATE.0 as u64
            || frame_type.0 == http2::FrameType::CONTINUATION.0 as u64
        {
            self.raise_error(
                HTTP_RECEIVE_SPDY_FRAME,
                &format!("HTTP/2 frame received in a HTTP/3 connection: {}", frame_type.0),
                visitor,
            );
            return false;
        }
        if frame_type == FrameType::CANCEL_PUSH {
            self.raise_error(HTTP_FRAME_ERROR, "CANCEL_PUSH frame received.", visitor);
            return false;
        }
        if frame_type == FrameType::PUSH_PROMISE {
            self.raise_error(HTTP_FRAME_ERROR, "PUSH_PROMISE frame received.", visitor);
            return false;
        }
        self.state.set(DecoderState::ReadingFrameLength);
        true
    }

    fn read_frame_length(&self, reader: &mut DataReader<'_>, visitor: &dyn Visitor) -> bool {
        let mut frame_length = 0;
        if self.current_length_field_length.get() == 0 {
            let length = reader.peek_var_int62_length() as u64;
            self.current_length_field_length.set(length);
            if length > reader.bytes_remaining() as u64 {
                self.remaining_length_field_length.set(length);
                self.buffer_frame_length(reader);
                return true;
            }
            reader.read_var_int62(&mut frame_length);
        } else {
            self.buffer_frame_length(reader);
            if self.remaining_length_field_length.get() != 0 {
                return true;
            }
            let length_buffer = self.length_buffer.get();
            let mut length_reader = DataReader::new(&length_buffer[..self.current_length_field_length.get() as usize]);
            length_reader.read_var_int62(&mut frame_length);
        }
        self.current_frame_length.set(frame_length);

        let frame_type = self.current_frame_type.get();
        let header_length = self.current_length_field_length.get() + self.current_type_field_length.get();

        if self.allow_web_transport_stream.get() && frame_type == FrameType::WEB_TRANSPORT_STREAM {
            visitor.on_web_transport_stream_frame_type(header_length, frame_length);
            self.state.set(DecoderState::ParsingNoLongerPossible);
            return false;
        }

        if self.is_frame_buffered() && frame_length > max_frame_length(frame_type) {
            self.raise_error(HTTP_FRAME_TOO_LARGE, "Frame is too large.", visitor);
            return false;
        }

        let continue_processing = match frame_type {
            FrameType::DATA => visitor.on_data_frame_start(header_length, frame_length),
            FrameType::HEADERS => visitor.on_headers_frame_start(header_length, frame_length),
            FrameType::CANCEL_PUSH => panic!("CANCEL_PUSH passed read_frame_type"),
            FrameType::SETTINGS => visitor.on_settings_frame_start(header_length),
            FrameType::PUSH_PROMISE => panic!("PUSH_PROMISE passed read_frame_type"),
            FrameType::GO_AWAY | FrameType::MAX_PUSH_ID => true,
            FrameType::PRIORITY_UPDATE_REQUEST_STREAM => visitor.on_priority_update_frame_start(header_length),
            FrameType::ACCEPT_CH => visitor.on_accept_ch_frame_start(header_length),
            FrameType::METADATA => visitor.on_metadata_frame_start(header_length, frame_length),
            FrameType::ORIGIN if self.enable_origin_frame.get() => visitor.on_origin_frame_start(header_length),
            _ => visitor.on_unknown_frame_start(frame_type, header_length, frame_length),
        };

        self.remaining_frame_length.set(frame_length);
        self.state.set(if self.is_frame_buffered() {
            DecoderState::BufferOrParsePayload
        } else if frame_length == 0 {
            DecoderState::FinishParsing
        } else {
            DecoderState::ReadingFramePayload
        });
        continue_processing
    }

    fn is_frame_buffered(&self) -> bool {
        match self.current_frame_type.get() {
            FrameType::SETTINGS
            | FrameType::GO_AWAY
            | FrameType::MAX_PUSH_ID
            | FrameType::PRIORITY_UPDATE_REQUEST_STREAM
            | FrameType::ACCEPT_CH => true,
            FrameType::ORIGIN => self.enable_origin_frame.get(),
            _ => false,
        }
    }

    /// read_frame_type rejects push frames and read_frame_length routes
    /// buffered frames to parse_entire_payload before any streaming callback
    /// can run.
    fn read_frame_payload(&self, reader: &mut DataReader<'_>, visitor: &dyn Visitor) -> bool {
        let frame_type = self.current_frame_type.get();
        let continue_processing = match frame_type {
            FrameType::DATA | FrameType::HEADERS | FrameType::METADATA => {
                let bytes_to_read = min_byte_count(self.remaining_frame_length.get(), reader.bytes_remaining());
                let mut payload: &[u8] = &[];
                reader.read_string_piece(&mut payload, bytes_to_read);
                let continue_processing = match frame_type {
                    FrameType::DATA => visitor.on_data_frame_payload(payload),
                    FrameType::HEADERS => visitor.on_headers_frame_payload(payload),
                    _ => visitor.on_metadata_frame_payload(payload),
                };
                self.remaining_frame_length.set(self.remaining_frame_length.get() - payload.len() as u64);
                continue_processing
            }
            FrameType::CANCEL_PUSH
            | FrameType::SETTINGS
            | FrameType::PUSH_PROMISE
            | FrameType::GO_AWAY
            | FrameType::MAX_PUSH_ID
            | FrameType::PRIORITY_UPDATE_REQUEST_STREAM
            | FrameType::ACCEPT_CH => panic!("non-streaming frame in read_frame_payload"),
            FrameType::ORIGIN if self.enable_origin_frame.get() => panic!("ORIGIN frame in read_frame_payload"),
            _ => self.handle_unknown_frame_payload(reader, visitor),
        };
        if self.remaining_frame_length.get() == 0 {
            self.state.set(DecoderState::FinishParsing);
        }
        continue_processing
    }

    fn finish_parsing(&self, visitor: &dyn Visitor) -> bool {
        let continue_processing = match self.current_frame_type.get() {
            FrameType::DATA => visitor.on_data_frame_end(),
            FrameType::HEADERS => visitor.on_headers_frame_end(),
            FrameType::CANCEL_PUSH
            | FrameType::SETTINGS
            | FrameType::PUSH_PROMISE
            | FrameType::GO_AWAY
            | FrameType::MAX_PUSH_ID
            | FrameType::PRIORITY_UPDATE_REQUEST_STREAM
            | FrameType::ACCEPT_CH => panic!("non-streaming frame in finish_parsing"),
            FrameType::METADATA => visitor.on_metadata_frame_end(),
            FrameType::ORIGIN if self.enable_origin_frame.get() => panic!("ORIGIN frame in finish_parsing"),
            _ => visitor.on_unknown_frame_end(),
        };
        self.reset_for_next_frame();
        continue_processing
    }

    fn reset_for_next_frame(&self) {
        self.current_length_field_length.set(0);
        self.current_type_field_length.set(0);
        self.state.set(DecoderState::ReadingFrameType);
    }

    fn handle_unknown_frame_payload(&self, reader: &mut DataReader<'_>, visitor: &dyn Visitor) -> bool {
        let bytes_to_read = min_byte_count(self.remaining_frame_length.get(), reader.bytes_remaining());
        let mut payload: &[u8] = &[];
        reader.read_string_piece(&mut payload, bytes_to_read);
        self.remaining_frame_length.set(self.remaining_frame_length.get() - payload.len() as u64);
        visitor.on_unknown_frame_payload(payload)
    }

    fn buffer_or_parse_payload(&self, reader: &mut DataReader<'_>, visitor: &dyn Visitor) -> bool {
        let frame_length = self.current_frame_length.get();
        if self.buffer.borrow().is_empty() && reader.bytes_remaining() as u64 >= frame_length {
            self.remaining_frame_length.set(0);
            let mut current_payload_reader = DataReader::new(&reader.peek_remaining_payload()[..frame_length as usize]);
            let continue_processing = self.parse_entire_payload(&mut current_payload_reader, visitor);
            reader.seek(frame_length as usize);
            self.reset_for_next_frame();
            return continue_processing;
        }

        let bytes_to_read = min_byte_count(self.remaining_frame_length.get(), reader.bytes_remaining());
        self.buffer.borrow_mut().extend_from_slice(&reader.peek_remaining_payload()[..bytes_to_read as usize]);
        reader.seek(bytes_to_read as usize);
        self.remaining_frame_length.set(self.remaining_frame_length.get() - bytes_to_read);
        if self.remaining_frame_length.get() > 0 {
            return false;
        }

        let mut buffer = self.buffer.take();
        let continue_processing = self.parse_entire_payload(&mut DataReader::new(&buffer), visitor);
        buffer.clear();
        self.buffer.replace(buffer);
        self.reset_for_next_frame();
        continue_processing
    }

    fn parse_entire_payload(&self, reader: &mut DataReader<'_>, visitor: &dyn Visitor) -> bool {
        let fail = |detail: &str| {
            self.raise_error(HTTP_FRAME_ERROR, detail, visitor);
            false
        };
        match self.current_frame_type.get() {
            FrameType::CANCEL_PUSH => panic!("CANCEL_PUSH passed read_frame_type"),
            FrameType::SETTINGS => {
                let mut frame = SettingsFrame::new();
                if !self.parse_settings_frame(reader, &mut frame, visitor) {
                    return false;
                }
                visitor.on_settings_frame(frame)
            }
            FrameType::GO_AWAY => {
                let mut frame = GoAwayFrame::default();
                if !reader.read_var_int62(&mut frame.id) {
                    return fail("Unable to read GOAWAY ID.");
                }
                if !reader.is_done_reading() {
                    return fail("Superfluous data in GOAWAY frame.");
                }
                visitor.on_go_away_frame(frame)
            }
            FrameType::MAX_PUSH_ID => {
                let mut unused = 0;
                if !reader.read_var_int62(&mut unused) {
                    return fail("Unable to read MAX_PUSH_ID push_id.");
                }
                if !reader.is_done_reading() {
                    return fail("Superfluous data in MAX_PUSH_ID frame.");
                }
                visitor.on_max_push_id_frame()
            }
            FrameType::PRIORITY_UPDATE_REQUEST_STREAM => {
                let mut frame = PriorityUpdateFrame::default();
                if !self.parse_priority_update_frame(reader, &mut frame, visitor) {
                    return false;
                }
                visitor.on_priority_update_frame(frame)
            }
            FrameType::ORIGIN => {
                let mut frame = OriginFrame::default();
                if !self.parse_origin_frame(reader, &mut frame, visitor) {
                    return false;
                }
                visitor.on_origin_frame(frame)
            }
            FrameType::ACCEPT_CH => {
                let mut frame = AcceptCHFrame::default();
                if !self.parse_accept_ch_frame(reader, &mut frame, visitor) {
                    return false;
                }
                visitor.on_accept_ch_frame(frame)
            }
            _ => panic!("non-buffered frame in parse_entire_payload"),
        }
    }

    fn buffer_frame_length(&self, reader: &mut DataReader<'_>) {
        let remaining = self.remaining_length_field_length.get();
        let bytes_to_read = min_byte_count(remaining, reader.bytes_remaining());
        let offset = (self.current_length_field_length.get() - remaining) as usize;
        let mut length_buffer = self.length_buffer.get();
        reader.read_bytes(&mut length_buffer[offset..offset + bytes_to_read as usize]);
        self.length_buffer.set(length_buffer);
        self.remaining_length_field_length.set(remaining - bytes_to_read);
    }

    fn buffer_frame_type(&self, reader: &mut DataReader<'_>) {
        let remaining = self.remaining_type_field_length.get();
        let bytes_to_read = min_byte_count(remaining, reader.bytes_remaining());
        let offset = (self.current_type_field_length.get() - remaining) as usize;
        let mut type_buffer = self.type_buffer.get();
        reader.read_bytes(&mut type_buffer[offset..offset + bytes_to_read as usize]);
        self.type_buffer.set(type_buffer);
        self.remaining_type_field_length.set(remaining - bytes_to_read);
    }

    pub(super) fn raise_error(&self, code: ErrorCode, error_detail: &str, visitor: &dyn Visitor) {
        self.state.set(DecoderState::Error);
        self.err.set(code);
        self.error_detail.replace(error_detail.to_string());
        visitor.on_error(self);
    }

    fn parse_settings_frame(
        &self,
        reader: &mut DataReader<'_>,
        frame: &mut SettingsFrame,
        visitor: &dyn Visitor,
    ) -> bool {
        while !reader.is_done_reading() {
            let mut id = 0;
            if !reader.read_var_int62(&mut id) {
                self.raise_error(HTTP_FRAME_ERROR, "Unable to read setting identifier.", visitor);
                return false;
            }
            let mut content = 0;
            if !reader.read_var_int62(&mut content) {
                self.raise_error(HTTP_FRAME_ERROR, "Unable to read setting value.", visitor);
                return false;
            }
            if frame.contains_key(&id) {
                self.raise_error(HTTP_DUPLICATE_SETTING_IDENTIFIER, "Duplicate setting identifier.", visitor);
                return false;
            }
            frame.insert(id, content);
        }
        true
    }

    fn parse_priority_update_frame(
        &self,
        reader: &mut DataReader<'_>,
        frame: &mut PriorityUpdateFrame,
        visitor: &dyn Visitor,
    ) -> bool {
        if !reader.read_var_int62(&mut frame.prioritized_element_id) {
            self.raise_error(HTTP_FRAME_ERROR, "Unable to read prioritized element id.", visitor);
            return false;
        }
        frame.priority_field_value = reader.read_remaining_payload().to_vec();
        true
    }

    fn parse_origin_frame(&self, reader: &mut DataReader<'_>, frame: &mut OriginFrame, visitor: &dyn Visitor) -> bool {
        while !reader.is_done_reading() {
            let mut origin: &[u8] = &[];
            if !reader.read_string_piece16(&mut origin) {
                self.raise_error(HTTP_FRAME_ERROR, "Unable to read ORIGIN origin.", visitor);
                return false;
            }
            frame.origins.push(origin.to_vec());
        }
        true
    }

    fn parse_accept_ch_frame(
        &self,
        reader: &mut DataReader<'_>,
        frame: &mut AcceptCHFrame,
        visitor: &dyn Visitor,
    ) -> bool {
        while !reader.is_done_reading() {
            let mut origin: &[u8] = &[];
            if !reader.read_string_piece_var_int62(&mut origin) {
                self.raise_error(HTTP_FRAME_ERROR, "Unable to read ACCEPT_CH origin.", visitor);
                return false;
            }
            let mut value: &[u8] = &[];
            if !reader.read_string_piece_var_int62(&mut value) {
                self.raise_error(HTTP_FRAME_ERROR, "Unable to read ACCEPT_CH value.", visitor);
                return false;
            }
            frame.entries.push(AcceptCHPair { origin: origin.to_vec(), value: value.to_vec() });
        }
        true
    }
}

fn max_frame_length(frame_type: FrameType) -> u64 {
    match frame_type {
        FrameType::SETTINGS => PAYLOAD_LENGTH_LIMIT,
        FrameType::GO_AWAY => 8,
        FrameType::MAX_PUSH_ID => 8,
        FrameType::PRIORITY_UPDATE_REQUEST_STREAM => PAYLOAD_LENGTH_LIMIT,
        FrameType::ACCEPT_CH => PAYLOAD_LENGTH_LIMIT,
        FrameType::ORIGIN => PAYLOAD_LENGTH_LIMIT,
        _ => panic!("non-buffered frame in max_frame_length"),
    }
}
