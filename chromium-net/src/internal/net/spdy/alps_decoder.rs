// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/alps_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::quiche::http2::decoder::{ErrorCode, FrameType, SettingsParameter};
use crate::internal::quiche::http2::hpack::HeadersHandlerRef;
use crate::internal::quiche::http2::{
    AlternativeService, DecoderAdapter, ExtensionVisitor, FramerError, FramerVisitor, NoOpVisitor,
    SettingsMap, SpdyState, ACCEPT_CH,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AlpsError {
    #[default]
    AlpsNoError = 0,
    AlpsFramingError = 1,
    AlpsForbiddenFrame = 2,
    AlpsNotOnFrameBoundary = 3,
    AlpsSettingsWithAck = 4,
    AlpsAcceptCHInvalidStream = 5,
    AlpsAcceptCHWithFlags = 6,
    AlpsAcceptCHMalformed = 7,
}

/// One entry of an ACCEPT_CH frame. The peer's bytes, not checked for UTF-8.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptCH {
    pub origin: Vec<u8>,
    pub value: Vec<u8>,
}

pub(super) fn read_uint16_prefixed_string_piece<'a>(
    payload: &mut &'a [u8],
    output: &mut &'a [u8],
) -> bool {
    if payload.len() < 2 {
        return false;
    }
    let length = ((payload[0] as u16) << 8) + payload[1] as u16;
    *payload = &payload[2..];
    if payload.len() < length as usize {
        return false;
    }
    *output = &payload[..length as usize];
    *payload = &payload[length as usize..];
    true
}

/// The C++ and Go decoders install the two parsers as the adapter's
/// visitors. Here they are passed to the adapter for the duration of
/// Decode.
pub struct AlpsDecoder {
    pub(super) settings_parser: SettingsParser,
    pub(super) accept_ch_parser: AcceptCHParser,
    pub(super) decoder_adapter: DecoderAdapter,
}

impl AlpsDecoder {
    pub fn new() -> AlpsDecoder {
        AlpsDecoder {
            settings_parser: SettingsParser::new(),
            accept_ch_parser: AcceptCHParser::default(),
            decoder_adapter: DecoderAdapter::new(),
        }
    }

    pub fn decode(&mut self, data: &[u8]) -> AlpsError {
        self.decoder_adapter.process_input_with_extension(
            data,
            &mut self.settings_parser,
            Some(&mut self.accept_ch_parser),
        );
        if self.decoder_adapter.has_error() {
            return AlpsError::AlpsFramingError;
        }
        if self.settings_parser.forbidden_frame_received {
            return AlpsError::AlpsForbiddenFrame;
        }
        if self.settings_parser.settings_ack_received {
            return AlpsError::AlpsSettingsWithAck;
        }
        if self.decoder_adapter.state() != SpdyState::ReadyForFrame {
            return AlpsError::AlpsNotOnFrameBoundary;
        }
        self.accept_ch_parser.err
    }

    pub fn settings_frame_count(&self) -> i32 {
        self.settings_parser.settings_frame_count
    }

    pub fn settings(&self) -> &SettingsMap {
        self.settings_parser.get_settings()
    }

    pub fn accept_ch(&self) -> &[AcceptCH] {
        self.accept_ch_parser.get_accept_ch()
    }

    pub fn error_bypass(&self) -> AlpsError {
        self.accept_ch_parser.error_bypass
    }
}

impl Default for AlpsDecoder {
    fn default() -> AlpsDecoder {
        AlpsDecoder::new()
    }
}

/// AlpsDecoder::SettingsParser. Go embeds http2.NoOpVisitor; the empty
/// methods below are that visitor's.
#[derive(Default)]
pub(super) struct SettingsParser {
    pub(super) forbidden_frame_received: bool,
    pub(super) settings_ack_received: bool,
    pub(super) settings_frame_count: i32,
    pub(super) settings: SettingsMap,
}

impl SettingsParser {
    pub(super) fn new() -> SettingsParser {
        SettingsParser::default()
    }

    pub(super) fn get_settings(&self) -> &SettingsMap {
        &self.settings
    }
}

impl FramerVisitor for SettingsParser {
    fn on_common_header(&mut self, _: u32, _: usize, frame_type: FrameType, _: u8) {
        if frame_type == FrameType::DATA
            || frame_type == FrameType::HEADERS
            || frame_type == FrameType::PRIORITY
            || frame_type == FrameType::RST_STREAM
            || frame_type == FrameType::PUSH_PROMISE
            || frame_type == FrameType::PING
            || frame_type == FrameType::GO_AWAY
            || frame_type == FrameType::WINDOW_UPDATE
            || frame_type == FrameType::CONTINUATION
        {
            self.forbidden_frame_received = true;
        }
    }

    fn on_settings(&mut self) {
        self.settings_frame_count += 1;
    }

    fn on_setting(&mut self, id: SettingsParameter, value: u32) {
        self.settings.insert(id, value);
    }

    fn on_settings_ack(&mut self) {
        self.settings_ack_received = true;
    }

    fn on_error(&mut self, _: FramerError, _: &str) {}
    fn on_header_frame_start(&mut self, stream_id: u32) -> Option<HeadersHandlerRef> {
        NoOpVisitor.on_header_frame_start(stream_id)
    }
    fn on_header_frame_end(&mut self, _: u32) {}
    fn on_data_frame_header(&mut self, _: u32, _: usize, _: bool) {}
    fn on_stream_frame_data(&mut self, _: u32, _: &[u8]) {}
    fn on_stream_end(&mut self, _: u32) {}
    fn on_stream_padding(&mut self, _: u32, _: usize) {}
    fn on_rst_stream(&mut self, _: u32, _: ErrorCode) {}
    fn on_ping(&mut self, _: u64, _: bool) {}
    fn on_settings_end(&mut self) {}
    fn on_go_away(&mut self, _: u32, _: ErrorCode) {}
    fn on_headers(&mut self, _: u32, _: usize, _: bool, _: i32, _: u32, _: bool, _: bool, _: bool) {
    }
    fn on_window_update(&mut self, _: u32, _: i32) {}
    fn on_push_promise(&mut self, _: u32, _: u32, _: bool) {}
    fn on_continuation(&mut self, _: u32, _: usize, _: bool) {}
    fn on_alt_svc(&mut self, _: u32, _: &[u8], _: &[AlternativeService]) {}
    fn on_priority(&mut self, _: u32, _: u32, _: i32, _: bool) {}
    fn on_priority_update(&mut self, _: u32, _: &[u8]) {}
    fn on_unknown_frame(&mut self, stream_id: u32, frame_type: FrameType) -> bool {
        NoOpVisitor.on_unknown_frame(stream_id, frame_type)
    }
    fn on_unknown_frame_start(&mut self, _: u32, _: usize, _: FrameType, _: u8) {}
    fn on_unknown_frame_payload(&mut self, _: u32, _: &[u8]) {}
}

/// AlpsDecoder::AcceptChParser.
#[derive(Default)]
pub(super) struct AcceptCHParser {
    pub(super) accept_ch: Vec<AcceptCH>,
    pub(super) err: AlpsError,
    pub(super) error_bypass: AlpsError,
}

impl AcceptCHParser {
    pub(super) fn get_accept_ch(&self) -> &[AcceptCH] {
        &self.accept_ch
    }
}

impl ExtensionVisitor for AcceptCHParser {
    fn on_setting(&mut self, _: SettingsParameter, _: u32) {}

    fn on_frame_header(
        &mut self,
        stream_id: u32,
        _: usize,
        frame_type: FrameType,
        flags: u8,
    ) -> bool {
        if self.err != AlpsError::AlpsNoError {
            return false;
        }
        // kAlpsParsing and kAlpsClientHintParsing are enabled in this revision.
        match frame_type {
            ACCEPT_CH => {
                if stream_id != 0 {
                    self.err = AlpsError::AlpsAcceptCHInvalidStream;
                    return false;
                }
                if flags != 0 {
                    self.err = AlpsError::AlpsAcceptCHWithFlags;
                    return false;
                }
                true
            }
            _ => false,
        }
    }

    fn on_frame_payload(&mut self, data: &[u8]) {
        let mut payload = data;
        while !payload.is_empty() {
            let mut origin: &[u8] = &[];
            let mut value: &[u8] = &[];
            if !read_uint16_prefixed_string_piece(&mut payload, &mut origin)
                || !read_uint16_prefixed_string_piece(&mut payload, &mut value)
            {
                self.error_bypass = AlpsError::AlpsAcceptCHMalformed;
                return;
            }
            self.accept_ch.push(AcceptCH {
                origin: origin.to_vec(),
                value: value.to_vec(),
            });
        }
    }
}
