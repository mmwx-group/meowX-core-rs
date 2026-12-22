// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/http2_frame_decoder_adapter.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

//! Encodes and validates HTTP/2 frames using QUICHE wire formats.

use super::*;
use crate::internal::quiche::http2::decoder::{
    DecodeBuffer, DecodeStatus, ErrorCode, FrameDecoder, FrameDecoderListener, FrameHeader,
    FrameType, GoAwayFields, PingFields, PriorityFields, PriorityUpdateFields, PushPromiseFields,
    SettingFields, SettingsParameter, DEFAULT_MAX_FRAME_SIZE, FLAG_END_STREAM, FLAG_PADDED,
};
use crate::internal::quiche::http2::hpack::{HeadersHandlerRef, HpackDecoderAdapter};

pub(super) const HAS_PRIORITY_FIELDS: bool = true;
pub(super) const NOT_HAS_PRIORITY_FIELDS: bool = false;

pub(super) fn is_paddable(frame_type: FrameType) -> bool {
    frame_type == FrameType::DATA
        || frame_type == FrameType::HEADERS
        || frame_type == FrameType::PUSH_PROMISE
}

pub(super) fn to_spdy_frame_type(frame_type: FrameType) -> FrameType {
    parse_frame_type(frame_type.0)
}

pub(super) fn to_spdy_ping_id(ping: PingFields) -> u64 {
    u64::from_be_bytes(ping.0)
}

/// Http2DecoderAdapter. The C++ and Go adapters are their frame decoder's
/// listener and keep pointers to the visitors. Here the frame decoder and
/// the listener's state are two fields that are borrowed separately, and the
/// visitors are passed to each call that can reach them.
pub struct DecoderAdapter {
    pub(super) frame_decoder: FrameDecoder,
    pub(super) state: DecoderAdapterState,
}

/// The adapter's members other than the frame decoder: everything the
/// listener callbacks read or write.
pub(super) struct DecoderAdapterState {
    pub(super) frame_header: FrameHeader,
    pub(super) hpack_first_frame_header: FrameHeader,
    pub(super) has_pad_length: bool,
    pub(super) alt_svc_origin: Vec<u8>,
    pub(super) alt_svc_value: Vec<u8>,
    pub(super) prioritized_stream_id: u32,
    pub(super) priority_field_value: Vec<u8>,

    /// Set where the original calls frame_decoder_.set_listener(&no_op_listener_):
    /// from then on the listener callbacks behave as NoOpListener.
    pub(super) no_op_listener: bool,
    pub(super) hpack_decoder: HpackDecoderAdapter,
    pub(super) expected_frame_type: FrameType,
    pub(super) spdy_state: SpdyState,
    pub(super) spdy_framer_error: FramerError,
    pub(super) max_frame_size: usize,

    pub(super) decoded_frame_header: bool,
    pub(super) has_frame_header: bool,
    pub(super) on_hpack_fragment_called: bool,
    pub(super) latched_probable_http_response: bool,
    pub(super) has_expected_frame_type: bool,
    pub(super) handling_extension_payload: bool,
}

impl DecoderAdapter {
    pub fn new() -> DecoderAdapter {
        // CorruptFrameHeader and the header bookkeeping used only by DCHECKs
        // have no effect in the release build.
        DecoderAdapter {
            frame_decoder: FrameDecoder::new(),
            state: DecoderAdapterState {
                frame_header: FrameHeader::default(),
                hpack_first_frame_header: FrameHeader::default(),
                has_pad_length: false,
                alt_svc_origin: Vec::new(),
                alt_svc_value: Vec::new(),
                prioritized_stream_id: 0,
                priority_field_value: Vec::new(),
                no_op_listener: false,
                hpack_decoder: HpackDecoderAdapter::new(),
                expected_frame_type: FrameType::default(),
                spdy_state: SpdyState::ReadyForFrame,
                spdy_framer_error: FramerError::NoError,
                max_frame_size: DEFAULT_MAX_FRAME_SIZE as usize,
                decoded_frame_header: false,
                has_frame_header: false,
                on_hpack_fragment_called: false,
                latched_probable_http_response: false,
                has_expected_frame_type: false,
                handling_extension_payload: false,
            },
        }
    }

    pub fn hpack_decoder(&mut self) -> &mut HpackDecoderAdapter {
        &mut self.state.hpack_decoder
    }

    /// ProcessInput without an extension visitor.
    pub fn process_input(&mut self, data: &[u8], visitor: &mut dyn FramerVisitor) -> usize {
        self.process_input_with_extension(data, visitor, None)
    }

    /// ProcessInput. `extension` is what set_extension_visitor installed in
    /// the original; pass the same one (or none) for every call.
    pub fn process_input_with_extension(
        &mut self,
        mut data: &[u8],
        visitor: &mut dyn FramerVisitor,
        mut extension: Option<&mut (dyn ExtensionVisitor + '_)>,
    ) -> usize {
        let mut total_processed = 0;
        while !data.is_empty() && self.state.spdy_state != SpdyState::StateError {
            let processed = self.process_input_frame(data, visitor, extension.as_deref_mut());
            data = &data[processed..];
            total_processed += processed;
            if processed == 0 {
                break;
            }
        }
        total_processed
    }

    pub fn state(&self) -> SpdyState {
        self.state.spdy_state
    }

    pub fn framer_error(&self) -> FramerError {
        self.state.spdy_framer_error
    }

    pub fn probable_http_response(&self) -> bool {
        self.state.latched_probable_http_response
    }

    pub fn stop_processing(&mut self, visitor: &mut dyn FramerVisitor) {
        DecoderAdapterListener {
            d: &mut self.state,
            visitor,
            extension: None,
        }
        .set_spdy_error_and_notify(
            FramerError::StopProcessing,
            "Ignoring further events on this connection.",
        );
    }

    pub fn set_max_frame_size(&mut self, max_frame_size: usize) {
        self.state.max_frame_size = max_frame_size;
        self.frame_decoder.set_maximum_payload_size(max_frame_size);
    }

    pub(super) fn process_input_frame(
        &mut self,
        data: &[u8],
        visitor: &mut dyn FramerVisitor,
        mut extension: Option<&mut (dyn ExtensionVisitor + '_)>,
    ) -> usize {
        let mut db = DecodeBuffer::new(data);
        let status = {
            let mut listener = DecoderAdapterListener {
                d: &mut self.state,
                visitor: &mut *visitor,
                extension: extension.as_deref_mut(),
            };
            self.frame_decoder.decode_frame(&mut db, &mut listener)
        };
        if self.state.spdy_state != SpdyState::StateError {
            self.determine_spdy_state(status, visitor, extension);
        } else {
            if self.state.spdy_framer_error == FramerError::InvalidPadding
                && self.state.has_frame_header
                && self.state.frame_type() != FrameType::DATA
            {
                let total = self.remaining_total_payload();
                if total <= self.state.frame_header.payload_length as usize {
                    let avail = db.min_length_remaining(total);
                    db.advance_cursor(avail);
                }
            }
        }
        db.offset()
    }

    pub(super) fn determine_spdy_state(
        &mut self,
        status: DecodeStatus,
        visitor: &mut dyn FramerVisitor,
        extension: Option<&mut (dyn ExtensionVisitor + '_)>,
    ) {
        match status {
            DecodeStatus::DecodeDone => self.state.reset_between_frames(),
            DecodeStatus::DecodeInProgress => {
                if self.state.decoded_frame_header {
                    if self.is_discarding_payload() {
                        self.state.set_spdy_state(SpdyState::IgnoreRemainingPayload);
                    } else if self.state.has_frame_header
                        && self.state.frame_type() == FrameType::DATA
                    {
                        if self.state.is_reading_padding_length() {
                            self.state
                                .set_spdy_state(SpdyState::ReadDataFramePaddingLength);
                        } else if self.is_skipping_padding() {
                            self.state.set_spdy_state(SpdyState::ConsumePadding);
                        } else {
                            self.state.set_spdy_state(SpdyState::ForwardStreamFrame);
                        }
                    } else {
                        self.state.set_spdy_state(SpdyState::ControlFramePayload);
                    }
                } else {
                    self.state.set_spdy_state(SpdyState::ReadingCommonHeader);
                }
            }
            DecodeStatus::DecodeError => {
                if self.is_discarding_payload() {
                    if self.remaining_total_payload() == 0 {
                        let mut tmp = DecodeBuffer::new(&[]);
                        let mut listener = DecoderAdapterListener {
                            d: &mut self.state,
                            visitor,
                            extension,
                        };
                        let decode_status =
                            self.frame_decoder.decode_frame(&mut tmp, &mut listener);
                        if decode_status != DecodeStatus::DecodeDone {
                            listener
                                .set_spdy_error_and_notify(FramerError::InternalFramerError, "");
                        } else if self.state.spdy_framer_error == FramerError::NoError {
                            self.state.reset_between_frames();
                        }
                    } else {
                        self.state.set_spdy_state(SpdyState::IgnoreRemainingPayload);
                    }
                } else {
                    DecoderAdapterListener {
                        d: &mut self.state,
                        visitor,
                        extension,
                    }
                    .set_spdy_error_and_notify(FramerError::InvalidControlFrame, "");
                }
            }
        }
    }

    pub fn has_error(&self) -> bool {
        self.state.has_error()
    }

    pub(super) fn remaining_total_payload(&self) -> usize {
        let mut remaining = self.frame_decoder.remaining_payload();
        if is_paddable(self.state.frame_type()) && self.state.frame_header.is_padded() {
            remaining += self.frame_decoder.remaining_padding();
        }
        remaining
    }

    pub(super) fn is_skipping_padding(&self) -> bool {
        self.state.frame_header.is_padded()
            && self.state.has_pad_length
            && self.frame_decoder.remaining_payload() == 0
            && self.frame_decoder.remaining_padding() > 0
    }

    pub(super) fn is_discarding_payload(&self) -> bool {
        self.state.decoded_frame_header && self.frame_decoder.is_discarding_payload()
    }
}

impl Default for DecoderAdapter {
    fn default() -> DecoderAdapter {
        DecoderAdapter::new()
    }
}

impl DecoderAdapterState {
    pub(super) fn reset_between_frames(&mut self) {
        self.decoded_frame_header = false;
        self.has_frame_header = false;
        self.set_spdy_state(SpdyState::ReadyForFrame);
    }

    pub(super) fn set_spdy_state(&mut self, v: SpdyState) {
        self.spdy_state = v;
    }

    pub(super) fn has_error(&self) -> bool {
        if self.spdy_state == SpdyState::StateError {
            true
        } else {
            false
        }
    }

    pub(super) fn stream_id(&self) -> u32 {
        self.frame_header.stream_id
    }

    pub(super) fn frame_type(&self) -> FrameType {
        self.frame_header.r#type
    }

    pub(super) fn is_reading_padding_length(&self) -> bool {
        self.frame_header.is_padded() && !self.has_pad_length
    }
}

/// The Http2FrameDecoderListener half of the adapter for the duration of one
/// call: the adapter's state plus the visitors of that call. The callbacks
/// never ask the frame decoder anything; what the adapter reads from it
/// (remaining payload and padding, IsDiscardingPayload) is read after
/// DecodeFrame returns, as in the original.
pub(super) struct DecoderAdapterListener<'a, 'v, 'e> {
    pub(super) d: &'a mut DecoderAdapterState,
    pub(super) visitor: &'a mut (dyn FramerVisitor + 'v),
    pub(super) extension: Option<&'a mut (dyn ExtensionVisitor + 'e)>,
}

impl DecoderAdapterListener<'_, '_, '_> {
    pub(super) fn set_spdy_error_and_notify(&mut self, err: FramerError, detailed_error: &str) {
        if self.d.has_error() {
            return;
        }
        self.d.spdy_framer_error = err;
        self.d.set_spdy_state(SpdyState::StateError);
        self.d.no_op_listener = true;
        self.visitor.on_error(err, detailed_error);
    }

    pub(super) fn is_ok_to_start_frame(&mut self, header: FrameHeader) -> bool {
        if self.d.has_error() {
            return false;
        }
        if self.d.has_expected_frame_type && header.r#type != self.d.expected_frame_type {
            self.set_spdy_error_and_notify(FramerError::UnexpectedFrame, "");
            return false;
        }
        true
    }

    pub(super) fn has_required_stream_id(&mut self, stream_id: u32) -> bool {
        if self.d.has_error() {
            return false;
        }
        if stream_id != 0 {
            return true;
        }
        self.set_spdy_error_and_notify(FramerError::InvalidStreamID, "");
        false
    }

    pub(super) fn has_required_frame_stream_id(&mut self, header: FrameHeader) -> bool {
        self.has_required_stream_id(header.stream_id)
    }

    pub(super) fn has_required_stream_id_zero(&mut self, stream_id: u32) -> bool {
        if self.d.has_error() {
            return false;
        }
        if stream_id == 0 {
            return true;
        }
        self.set_spdy_error_and_notify(FramerError::InvalidStreamID, "");
        false
    }

    pub(super) fn has_required_frame_stream_id_zero(&mut self, header: FrameHeader) -> bool {
        self.has_required_stream_id_zero(header.stream_id)
    }

    pub(super) fn common_start_hpack_block(&mut self) {
        if !self.d.frame_header.is_end_headers() {
            self.d.hpack_first_frame_header = self.d.frame_header;
        }
        self.d.on_hpack_fragment_called = false;
        let handler: Option<HeadersHandlerRef> =
            self.visitor.on_header_frame_start(self.d.stream_id());
        let Some(handler) = handler else {
            self.set_spdy_error_and_notify(FramerError::InternalFramerError, "");
            return;
        };
        self.d
            .hpack_decoder
            .handle_control_frame_headers_start(Some(handler));
    }

    pub(super) fn maybe_announce_empty_first_hpack_fragment(&mut self) {
        if !self.d.on_hpack_fragment_called {
            self.do_on_hpack_fragment(&[]);
        }
    }

    pub(super) fn common_hpack_fragment_end(&mut self) {
        if self.d.has_error() {
            return;
        }
        self.maybe_announce_empty_first_hpack_fragment();
        if self.d.frame_header.is_end_headers() {
            self.d.has_expected_frame_type = false;
            if self.d.hpack_decoder.handle_control_frame_headers_complete() {
                self.visitor.on_header_frame_end(self.d.stream_id());
            } else {
                let err =
                    hpack_decoding_error_to_spdy_framer_error(self.d.hpack_decoder.error_code());
                self.set_spdy_error_and_notify(err, "");
                return;
            }
            let mut first = self.d.frame_header;
            if self.d.frame_type() == FrameType::CONTINUATION {
                first = self.d.hpack_first_frame_header;
            }
            if first.r#type == FrameType::HEADERS && first.is_end_stream() {
                self.visitor.on_stream_end(first.stream_id);
            }
        } else {
            self.d.has_expected_frame_type = true;
            self.d.expected_frame_type = FrameType::CONTINUATION;
        }
    }

    /// The body of OnHpackFragment, which the adapter also calls on itself
    /// (MaybeAnnounceEmptyFirstHpackFragment) rather than through the frame
    /// decoder's listener pointer.
    pub(super) fn do_on_hpack_fragment(&mut self, data: &[u8]) {
        self.d.on_hpack_fragment_called = true;
        if !self.d.hpack_decoder.handle_control_frame_headers_data(data) {
            let err = hpack_decoding_error_to_spdy_framer_error(self.d.hpack_decoder.error_code());
            self.set_spdy_error_and_notify(err, "");
            return;
        }
    }
}

// Every callback first checks `no_op_listener`: once the adapter has
// reported an error the frame decoder's listener is the NoOpListener.
impl FrameDecoderListener for DecoderAdapterListener<'_, '_, '_> {
    fn on_frame_header(&mut self, header: FrameHeader) -> bool {
        if self.d.no_op_listener {
            return true;
        }
        self.d.decoded_frame_header = true;
        if !self.d.latched_probable_http_response {
            self.d.latched_probable_http_response = header.is_probable_http_response();
        }
        let raw_frame_type = header.r#type;
        self.visitor.on_common_header(
            header.stream_id,
            header.payload_length as usize,
            raw_frame_type,
            header.flags,
        );
        if self.d.has_expected_frame_type && header.r#type != self.d.expected_frame_type {
            self.set_spdy_error_and_notify(FramerError::UnexpectedFrame, "");
            return false;
        }

        if !header.r#type.supported() {
            if self.extension.is_some() {
                return true;
            }
            let valid_stream = self
                .visitor
                .on_unknown_frame(header.stream_id, raw_frame_type);
            if !valid_stream {
                self.set_spdy_error_and_notify(FramerError::InvalidControlFrame, "");
                return false;
            }
            return true;
        }

        let frame_type = to_spdy_frame_type(header.r#type);
        if !is_valid_http2_frame_stream_id(header.stream_id, frame_type) {
            self.set_spdy_error_and_notify(FramerError::InvalidStreamID, "");
            return false;
        }
        if self.d.has_expected_frame_type && header.r#type != self.d.expected_frame_type {
            self.set_spdy_error_and_notify(FramerError::UnexpectedFrame, "");
            return false;
        }
        if !self.d.has_expected_frame_type && header.r#type == FrameType::CONTINUATION {
            self.set_spdy_error_and_notify(FramerError::UnexpectedFrame, "");
            return false;
        }
        if header.r#type == FrameType::DATA {
            let valid_flags = FLAG_PADDED | FLAG_END_STREAM;
            if header.has_any_flags(!valid_flags) {
                self.set_spdy_error_and_notify(FramerError::InvalidDataFrameFlags, "");
                return false;
            }
        }
        true
    }

    fn on_data_start(&mut self, header: FrameHeader) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id(header) {
            self.d.frame_header = header;
            self.d.has_frame_header = true;
            self.visitor.on_data_frame_header(
                header.stream_id,
                header.payload_length as usize,
                header.is_end_stream(),
            );
        }
    }

    fn on_data_payload(&mut self, data: &[u8]) {
        if self.d.no_op_listener {
            return;
        }
        self.visitor
            .on_stream_frame_data(self.d.frame_header.stream_id, data);
    }

    fn on_data_end(&mut self) {
        if self.d.no_op_listener {
            return;
        }
        if self.d.frame_header.is_end_stream() {
            self.visitor.on_stream_end(self.d.frame_header.stream_id);
        }
        self.d.has_pad_length = false;
    }

    fn on_headers_start(&mut self, header: FrameHeader) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id(header) {
            self.d.frame_header = header;
            self.d.has_frame_header = true;
            if header.has_priority() {
                return;
            }
            self.visitor.on_headers(
                header.stream_id,
                header.payload_length as usize,
                NOT_HAS_PRIORITY_FIELDS,
                0,
                0,
                false,
                header.is_end_stream(),
                header.is_end_headers(),
            );
            self.common_start_hpack_block();
        }
    }

    fn on_headers_priority(&mut self, priority: PriorityFields) {
        if self.d.no_op_listener {
            return;
        }
        // The original returns here when no visitor is installed; a visitor
        // is always passed in.
        self.visitor.on_headers(
            self.d.frame_header.stream_id,
            self.d.frame_header.payload_length as usize,
            HAS_PRIORITY_FIELDS,
            priority.weight as i32,
            priority.stream_dependency,
            priority.is_exclusive,
            self.d.frame_header.is_end_stream(),
            self.d.frame_header.is_end_headers(),
        );
        self.common_start_hpack_block();
    }

    fn on_hpack_fragment(&mut self, data: &[u8]) {
        if self.d.no_op_listener {
            return;
        }
        self.do_on_hpack_fragment(data);
    }

    fn on_headers_end(&mut self) {
        if self.d.no_op_listener {
            return;
        }
        self.common_hpack_fragment_end();
        self.d.has_pad_length = false;
    }

    fn on_priority_frame(&mut self, header: FrameHeader, priority: PriorityFields) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id(header) {
            self.visitor.on_priority(
                header.stream_id,
                priority.stream_dependency,
                priority.weight as i32,
                priority.is_exclusive,
            );
        }
    }

    fn on_continuation_start(&mut self, header: FrameHeader) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id(header) {
            if header.stream_id != self.d.hpack_first_frame_header.stream_id {
                self.set_spdy_error_and_notify(FramerError::UnexpectedFrame, "");
                return;
            }
            self.d.frame_header = header;
            self.d.has_frame_header = true;
            self.visitor.on_continuation(
                header.stream_id,
                header.payload_length as usize,
                header.is_end_headers(),
            );
        }
    }

    fn on_continuation_end(&mut self) {
        if self.d.no_op_listener {
            return;
        }
        self.common_hpack_fragment_end();
    }

    fn on_pad_length(&mut self, trailing_length: usize) {
        if self.d.no_op_listener {
            return;
        }
        self.d.has_pad_length = true;
        if self.d.frame_header.r#type == FrameType::DATA {
            self.visitor
                .on_stream_pad_length(self.d.stream_id(), trailing_length);
        }
    }

    fn on_padding(&mut self, padding: &[u8]) {
        if self.d.no_op_listener {
            return;
        }
        if self.d.frame_header.r#type == FrameType::DATA {
            self.visitor
                .on_stream_padding(self.d.stream_id(), padding.len());
        } else {
            self.maybe_announce_empty_first_hpack_fragment();
        }
    }

    fn on_rst_stream(&mut self, header: FrameHeader, http2_error_code: ErrorCode) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id(header) {
            let error_code = parse_error_code(http2_error_code);
            self.visitor.on_rst_stream(header.stream_id, error_code);
        }
    }

    fn on_settings_start(&mut self, header: FrameHeader) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id_zero(header) {
            self.d.frame_header = header;
            self.d.has_frame_header = true;
            self.visitor.on_settings();
        }
    }

    fn on_setting(&mut self, setting_fields: SettingFields) {
        if self.d.no_op_listener {
            return;
        }
        let parameter = setting_fields.parameter;
        self.visitor.on_setting(parameter, setting_fields.value);
        let mut known_id = KnownSettingsID::default();
        if let Some(extension) = self.extension.as_deref_mut() {
            if !parse_settings_id(parameter, &mut known_id) {
                extension.on_setting(parameter, setting_fields.value);
            }
        }
    }

    fn on_settings_end(&mut self) {
        if self.d.no_op_listener {
            return;
        }
        self.visitor.on_settings_end();
    }

    fn on_settings_ack(&mut self, header: FrameHeader) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id_zero(header) {
            self.visitor.on_settings_ack();
        }
    }

    fn on_push_promise_start(&mut self, header: FrameHeader, promise: PushPromiseFields, _: usize) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id(header) {
            if promise.promised_stream_id == 0 {
                self.set_spdy_error_and_notify(FramerError::InvalidControlFrame, "");
                return;
            }
            self.d.frame_header = header;
            self.d.has_frame_header = true;
            self.visitor.on_push_promise(
                header.stream_id,
                promise.promised_stream_id,
                header.is_end_headers(),
            );
            self.common_start_hpack_block();
        }
    }

    fn on_push_promise_end(&mut self) {
        if self.d.no_op_listener {
            return;
        }
        self.common_hpack_fragment_end();
        self.d.has_pad_length = false;
    }

    fn on_ping(&mut self, header: FrameHeader, ping: PingFields) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id_zero(header) {
            self.visitor.on_ping(to_spdy_ping_id(ping), false);
        }
    }

    fn on_ping_ack(&mut self, header: FrameHeader, ping: PingFields) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id_zero(header) {
            self.visitor.on_ping(to_spdy_ping_id(ping), true);
        }
    }

    fn on_go_away_start(&mut self, header: FrameHeader, go_away: GoAwayFields) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) && self.has_required_frame_stream_id_zero(header) {
            self.d.frame_header = header;
            self.d.has_frame_header = true;
            let error_code = parse_error_code(go_away.error_code);
            self.visitor.on_go_away(go_away.last_stream_id, error_code);
        }
    }

    fn on_go_away_opaque_data(&mut self, data: &[u8]) {
        if self.d.no_op_listener {
            return;
        }
        self.visitor.on_go_away_frame_data(data);
    }

    fn on_go_away_end(&mut self) {
        if self.d.no_op_listener {
            return;
        }
        self.visitor.on_go_away_frame_data(&[]);
    }

    fn on_window_update(&mut self, header: FrameHeader, increment: u32) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) {
            self.visitor
                .on_window_update(header.stream_id, increment as i32);
        }
    }

    fn on_alt_svc_start(&mut self, header: FrameHeader, _: usize, _: usize) {
        if self.d.no_op_listener {
            return;
        }
        if !self.is_ok_to_start_frame(header) {
            return;
        }
        self.d.frame_header = header;
        self.d.has_frame_header = true;
        self.d.alt_svc_origin.clear();
        self.d.alt_svc_value.clear();
    }

    fn on_alt_svc_origin_data(&mut self, data: &[u8]) {
        if self.d.no_op_listener {
            return;
        }
        self.d.alt_svc_origin.extend_from_slice(data);
    }

    fn on_alt_svc_value_data(&mut self, data: &[u8]) {
        if self.d.no_op_listener {
            return;
        }
        self.d.alt_svc_value.extend_from_slice(data);
    }

    fn on_alt_svc_end(&mut self) {
        if self.d.no_op_listener {
            return;
        }
        let (alt_svc_vector, ok) = parse_alt_svc_header_field_value(&self.d.alt_svc_value);
        if !ok {
            self.set_spdy_error_and_notify(FramerError::InvalidControlFrame, "");
            return;
        }
        self.visitor.on_alt_svc(
            self.d.frame_header.stream_id,
            &self.d.alt_svc_origin,
            &alt_svc_vector,
        );
        self.d.alt_svc_origin = Vec::new();
        self.d.alt_svc_value = Vec::new();
    }

    fn on_priority_update_start(
        &mut self,
        header: FrameHeader,
        priority_update: PriorityUpdateFields,
    ) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header)
            && self.has_required_frame_stream_id_zero(header)
            && self.has_required_stream_id(priority_update.prioritized_stream_id)
        {
            self.d.frame_header = header;
            self.d.has_frame_header = true;
            self.d.prioritized_stream_id = priority_update.prioritized_stream_id;
        }
    }

    fn on_priority_update_payload(&mut self, data: &[u8]) {
        if self.d.no_op_listener {
            return;
        }
        self.d.priority_field_value.extend_from_slice(data);
    }

    fn on_priority_update_end(&mut self) {
        if self.d.no_op_listener {
            return;
        }
        self.visitor
            .on_priority_update(self.d.prioritized_stream_id, &self.d.priority_field_value);
        self.d.priority_field_value.clear();
    }

    fn on_unknown_start(&mut self, header: FrameHeader) {
        if self.d.no_op_listener {
            return;
        }
        if self.is_ok_to_start_frame(header) {
            self.d.frame_header = header;
            self.d.has_frame_header = true;
            if let Some(extension) = self.extension.as_deref_mut() {
                self.d.handling_extension_payload = extension.on_frame_header(
                    header.stream_id,
                    header.payload_length as usize,
                    header.r#type,
                    header.flags,
                );
            }
            self.visitor.on_unknown_frame_start(
                header.stream_id,
                header.payload_length as usize,
                header.r#type,
                header.flags,
            );
        }
    }

    fn on_unknown_payload(&mut self, data: &[u8]) {
        if self.d.no_op_listener {
            return;
        }
        if self.d.handling_extension_payload {
            // handling_extension_payload is only set by an extension visitor;
            // the same one is expected on every call.
            if let Some(extension) = self.extension.as_deref_mut() {
                extension.on_frame_payload(data);
            }
        }
        self.visitor
            .on_unknown_frame_payload(self.d.frame_header.stream_id, data);
    }

    fn on_unknown_end(&mut self) {
        if self.d.no_op_listener {
            return;
        }
        self.d.handling_extension_payload = false;
    }

    fn on_padding_too_long(&mut self, header: FrameHeader, _: usize) {
        if self.d.no_op_listener {
            return;
        }
        if header.r#type == FrameType::DATA {
            if header.payload_length == 0 {
                self.set_spdy_error_and_notify(FramerError::InvalidDataFrameFlags, "");
                return;
            }
            self.visitor.on_stream_padding(header.stream_id, 1);
        }
        self.set_spdy_error_and_notify(FramerError::InvalidPadding, "");
    }

    fn on_frame_size_error(&mut self, header: FrameHeader) {
        if self.d.no_op_listener {
            return;
        }
        if header.payload_length as usize > self.d.max_frame_size {
            if header.r#type == FrameType::DATA {
                self.set_spdy_error_and_notify(FramerError::OversizedPayload, "");
            } else {
                self.set_spdy_error_and_notify(FramerError::ControlPayloadTooLarge, "");
            }
            return;
        }
        if header.r#type == FrameType::GO_AWAY || header.r#type == FrameType::ALT_SVC {
            self.set_spdy_error_and_notify(FramerError::InvalidControlFrame, "");
        } else {
            self.set_spdy_error_and_notify(FramerError::InvalidControlFrameSize, "");
        }
    }
}

/// SpdyFramerVisitorInterface. The methods with a body are the defaults of
/// the C++ interface (the Go baseline's framerVisitorDefaults).
pub trait FramerVisitor {
    fn on_error(&mut self, err: FramerError, detail: &str);
    fn on_common_header(&mut self, _id: u32, _n: usize, _kind: FrameType, _flags: u8) {}
    fn on_data_frame_header(&mut self, id: u32, n: usize, fin: bool);
    fn on_stream_frame_data(&mut self, id: u32, data: &[u8]);
    fn on_stream_end(&mut self, id: u32);
    fn on_stream_pad_length(&mut self, _id: u32, _n: usize) {}
    fn on_stream_padding(&mut self, id: u32, n: usize);
    /// Returns the handler that receives this header block; it is kept by
    /// the HPACK decoder until the block ends, which may be several
    /// ProcessInput calls later. `None` is an internal framer error.
    fn on_header_frame_start(&mut self, id: u32) -> Option<HeadersHandlerRef>;
    fn on_header_frame_end(&mut self, id: u32);
    fn on_rst_stream(&mut self, id: u32, code: ErrorCode);
    fn on_settings(&mut self) {}
    fn on_setting(&mut self, sid: SettingsParameter, value: u32);
    fn on_settings_ack(&mut self);
    fn on_settings_end(&mut self);
    fn on_ping(&mut self, ping: u64, ack: bool);
    fn on_go_away(&mut self, id: u32, code: ErrorCode);
    #[allow(clippy::too_many_arguments)]
    fn on_headers(
        &mut self,
        id: u32,
        n: usize,
        pri: bool,
        weight: i32,
        parent: u32,
        exc: bool,
        fin: bool,
        end: bool,
    );
    fn on_window_update(&mut self, id: u32, delta: i32);
    fn on_go_away_frame_data(&mut self, _data: &[u8]) -> bool {
        true
    }
    fn on_push_promise(&mut self, id: u32, pid: u32, end: bool);
    fn on_continuation(&mut self, id: u32, n: usize, end: bool);
    fn on_alt_svc(&mut self, id: u32, origin: &[u8], services: &[AlternativeService]);
    fn on_priority(&mut self, id: u32, parent: u32, weight: i32, exc: bool);
    fn on_priority_update(&mut self, id: u32, text: &[u8]);
    fn on_unknown_frame(&mut self, id: u32, kind: FrameType) -> bool;
    fn on_unknown_frame_start(&mut self, id: u32, n: usize, kind: FrameType, flags: u8);
    fn on_unknown_frame_payload(&mut self, id: u32, payload: &[u8]);
}

/// ExtensionVisitorInterface.
pub trait ExtensionVisitor {
    fn on_setting(&mut self, id: SettingsParameter, value: u32);
    fn on_frame_header(&mut self, id: u32, n: usize, kind: FrameType, flags: u8) -> bool;
    fn on_frame_payload(&mut self, data: &[u8]);
}
