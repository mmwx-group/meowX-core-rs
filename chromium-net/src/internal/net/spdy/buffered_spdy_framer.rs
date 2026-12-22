// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/buffered_spdy_framer.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

//! Adapts QUICHE HTTP/2 framing to Chromium session events.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::internal::base::TimeTicks;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, SettingsParameter, FLAG_END_STREAM,
};
use crate::internal::quiche::http2::hpack::HeadersHandlerRef;
use crate::internal::quiche::http2::{
    AlternativeService, CompressionOption, DataIR, DecoderAdapter, FrameIR, Framer, FramerError,
    FramerVisitor, PingIR, PriorityIR, RstStreamIR, SettingsIR, SettingsMap, SpdyState,
    WindowUpdateIR,
};

/// BufferedSpdyFramerVisitorInterface. The session implements it on a handle
/// to itself (`&mut dyn` is only what process_input borrows); the callbacks
/// may call any create_* / serialize_frame / update_header_encoder_table_size
/// method of the framer that is delivering them.
pub trait BufferedFramerVisitor {
    fn on_error(&mut self, spdy_framer_error: FramerError);
    fn on_stream_error(&mut self, stream_id: u32, description: &str);
    #[allow(clippy::too_many_arguments)]
    fn on_headers(
        &mut self,
        stream_id: u32,
        has_priority: bool,
        weight: i32,
        parent_stream_id: u32,
        exclusive: bool,
        fin: bool,
        headers: HttpHeaderBlock,
        recv_first_byte_time: TimeTicks,
    );
    fn on_data_frame_header(&mut self, stream_id: u32, length: usize, fin: bool);
    /// `data` is never empty.
    fn on_stream_frame_data(&mut self, stream_id: u32, data: &[u8]);
    fn on_stream_end(&mut self, stream_id: u32);
    fn on_stream_padding(&mut self, stream_id: u32, len: usize);
    fn on_settings(&mut self);
    fn on_setting(&mut self, id: SettingsParameter, value: u32);
    fn on_settings_ack(&mut self);
    fn on_settings_end(&mut self);
    fn on_ping(&mut self, unique_id: u64, is_ack: bool);
    fn on_rst_stream(&mut self, stream_id: u32, error_code: ErrorCode);
    fn on_go_away(
        &mut self,
        last_accepted_stream_id: u32,
        error_code: ErrorCode,
        debug_data: &[u8],
    );
    fn on_window_update(&mut self, stream_id: u32, delta_window_size: i32);
    fn on_push_promise(
        &mut self,
        stream_id: u32,
        promised_stream_id: u32,
        headers: HttpHeaderBlock,
    );
    fn on_alt_svc(&mut self, stream_id: u32, origin: &[u8], services: &[AlternativeService]);
    fn on_unknown_frame(&mut self, stream_id: u32, frame_type: FrameType) -> bool;
}

/// BufferedSpdyFramer::TimeFunc. Tests substitute their own clock.
pub type TimeFunc = Rc<dyn Fn() -> TimeTicks>;

/// GOAWAY frame debug data is only buffered up to this many bytes.
pub(super) const GO_AWAY_DEBUG_DATA_MAX_SIZE: usize = 1024;

#[derive(Clone, Copy, Default)]
pub(super) struct ControlFrameFields {
    pub(super) frame_type: FrameType,
    pub(super) stream_id: u32,
    pub(super) promised_stream_id: u32,
    pub(super) has_priority: bool,
    pub(super) weight: i32,
    pub(super) parent_stream_id: u32,
    pub(super) exclusive: bool,
    pub(super) fin: bool,
    pub(super) recv_first_byte_time: TimeTicks,
}

#[derive(Default)]
pub(super) struct GoAwayFields {
    pub(super) last_accepted_stream_id: u32,
    pub(super) error_code: ErrorCode,
    pub(super) debug_data: Vec<u8>,
}

/// BufferedSpdyFramer. The session owns it and is its visitor, and answers
/// frames (PING, SETTINGS) from inside the callbacks. So the serializer and
/// the deserializer sit in separate cells and every method takes `&self`:
/// process_input keeps only the decoding half borrowed while it runs the
/// visitor.
///
/// From inside a visitor callback do not call the decoding half
/// (process_input, update_header_decoder_table_size, framer_error, state,
/// has_error); that panics.
pub struct BufferedFramer {
    pub(super) spdy_framer: RefCell<Framer>,
    pub(super) deframer: RefCell<DecoderAdapter>,
    pub(super) state: RefCell<BufferedFramerState>,
}

/// The members that the deframer's callbacks read or write.
pub(super) struct BufferedFramerState {
    pub(super) frames_received: i32,
    pub(super) control_frame_fields: ControlFrameFields,
    pub(super) go_away_fields: GoAwayFields,
    /// Shared with the HPACK decoder until the header block ends.
    pub(super) coalescer: Option<Rc<RefCell<HeaderCoalescer>>>,
    pub(super) max_header_list_size: u32,
    pub(super) time_func: TimeFunc,
}

impl BufferedFramer {
    pub fn new(max_header_list_size: u32, time_func: TimeFunc) -> BufferedFramer {
        let mut deframer = DecoderAdapter::new();
        // Do not bother decoding response header payload above the limit.
        deframer
            .hpack_decoder()
            .set_max_decode_buffer_size_bytes(max_header_list_size as u64);
        BufferedFramer {
            spdy_framer: RefCell::new(Framer::new(CompressionOption::EnableCompression)),
            deframer: RefCell::new(deframer),
            state: RefCell::new(BufferedFramerState {
                frames_received: 0,
                control_frame_fields: ControlFrameFields::default(),
                go_away_fields: GoAwayFields::default(),
                coalescer: None,
                max_header_list_size,
                time_func,
            }),
        }
    }

    /// Pass the same visitor (Go: SetVisitor) for every call. Returns the
    /// number of bytes processed.
    pub fn process_input(&self, data: &[u8], visitor: &mut dyn BufferedFramerVisitor) -> usize {
        let mut state = self.state.borrow_mut();
        let mut listener = BufferedFramerListener {
            b: &mut state,
            visitor,
        };
        self.deframer
            .borrow_mut()
            .process_input(data, &mut listener)
    }

    pub fn update_header_decoder_table_size(&self, value: u32) {
        self.deframer
            .borrow_mut()
            .hpack_decoder()
            .apply_header_table_size_setting(value);
    }

    pub fn framer_error(&self) -> FramerError {
        self.deframer.borrow().framer_error()
    }

    pub fn state(&self) -> SpdyState {
        self.deframer.borrow().state()
    }

    pub fn has_error(&self) -> bool {
        self.deframer.borrow().has_error()
    }

    pub fn create_rst_stream(&self, stream_id: u32, error_code: ErrorCode) -> Vec<u8> {
        let rst_ir = RstStreamIR::new(stream_id, error_code);
        self.spdy_framer.borrow().serialize_rst_stream(&rst_ir)
    }

    pub fn create_settings(&self, values: &SettingsMap) -> Vec<u8> {
        let mut settings_ir = SettingsIR::new();
        for it in values.in_order() {
            settings_ir.add_setting(it.parameter, it.value as i32);
        }
        self.spdy_framer.borrow().serialize_settings(&settings_ir)
    }

    pub fn create_ping_frame(&self, unique_id: u64, is_ack: bool) -> Vec<u8> {
        let mut ping_ir = PingIR::new(unique_id);
        ping_ir.is_ack = is_ack;
        self.spdy_framer.borrow().serialize_ping(&ping_ir)
    }

    pub fn create_window_update(&self, stream_id: u32, delta_window_size: u32) -> Vec<u8> {
        let update_ir = WindowUpdateIR::new(stream_id, delta_window_size as i32);
        self.spdy_framer
            .borrow()
            .serialize_window_update(&update_ir)
    }

    pub fn create_data_frame(&self, stream_id: u32, data: &[u8], flags: u8) -> Vec<u8> {
        let mut data_ir = DataIR::new(stream_id, data);
        data_ir.fin = flags & FLAG_END_STREAM != 0;
        self.spdy_framer.borrow().serialize_data(&data_ir)
    }

    pub fn create_priority(
        &self,
        stream_id: u32,
        dependency_id: u32,
        weight: i32,
        exclusive: bool,
    ) -> Vec<u8> {
        let priority_ir = PriorityIR::new(stream_id, dependency_id, weight, exclusive);
        self.spdy_framer.borrow().serialize_priority(&priority_ir)
    }

    pub fn serialize_frame(&self, frame: &dyn FrameIR) -> Vec<u8> {
        self.spdy_framer.borrow_mut().serialize_frame(frame)
    }

    pub fn update_header_encoder_table_size(&self, value: u32) {
        self.spdy_framer
            .borrow_mut()
            .update_header_encoder_table_size(value);
    }

    pub fn header_encoder_table_size(&self) -> u64 {
        self.spdy_framer.borrow().header_encoder_table_size()
    }
}

/// The SpdyFramerVisitorInterface half of the framer for the duration of one
/// process_input call.
pub(super) struct BufferedFramerListener<'a, 'v> {
    pub(super) b: &'a mut BufferedFramerState,
    pub(super) visitor: &'a mut (dyn BufferedFramerVisitor + 'v),
}

impl FramerVisitor for BufferedFramerListener<'_, '_> {
    fn on_error(&mut self, spdy_framer_error: FramerError, _: &str) {
        self.visitor.on_error(spdy_framer_error);
    }

    fn on_headers(
        &mut self,
        stream_id: u32,
        _: usize,
        has_priority: bool,
        weight: i32,
        parent_stream_id: u32,
        exclusive: bool,
        fin: bool,
        _: bool,
    ) {
        self.b.frames_received += 1;
        self.b.control_frame_fields = ControlFrameFields::default();
        self.b.control_frame_fields.frame_type = FrameType::HEADERS;
        self.b.control_frame_fields.stream_id = stream_id;
        self.b.control_frame_fields.has_priority = has_priority;
        if self.b.control_frame_fields.has_priority {
            self.b.control_frame_fields.weight = weight;
            self.b.control_frame_fields.parent_stream_id = parent_stream_id;
            self.b.control_frame_fields.exclusive = exclusive;
        }
        self.b.control_frame_fields.fin = fin;
        self.b.control_frame_fields.recv_first_byte_time = (self.b.time_func)();
    }

    fn on_data_frame_header(&mut self, stream_id: u32, length: usize, fin: bool) {
        self.b.frames_received += 1;
        self.visitor.on_data_frame_header(stream_id, length, fin);
    }

    fn on_stream_frame_data(&mut self, stream_id: u32, data: &[u8]) {
        self.visitor.on_stream_frame_data(stream_id, data);
    }

    fn on_stream_end(&mut self, stream_id: u32) {
        self.visitor.on_stream_end(stream_id);
    }

    fn on_stream_pad_length(&mut self, stream_id: u32, _: usize) {
        // Deliver the stream pad length byte for flow control handling.
        self.visitor.on_stream_padding(stream_id, 1);
    }

    fn on_stream_padding(&mut self, stream_id: u32, len: usize) {
        self.visitor.on_stream_padding(stream_id, len);
    }

    fn on_header_frame_start(&mut self, _: u32) -> Option<HeadersHandlerRef> {
        let coalescer = Rc::new(RefCell::new(HeaderCoalescer::new(
            self.b.max_header_list_size,
        )));
        self.b.coalescer = Some(coalescer.clone());
        Some(coalescer)
    }

    fn on_header_frame_end(&mut self, stream_id: u32) {
        let coalescer = self
            .b
            .coalescer
            .clone()
            .expect("OnHeaderFrameEnd without OnHeaderFrameStart");
        if coalescer.borrow().error_seen() {
            self.visitor
                .on_stream_error(stream_id, "Could not parse Spdy Control Frame Header.");
            self.b.control_frame_fields = ControlFrameFields::default();
            return;
        }
        let frame = self.b.control_frame_fields;
        match frame.frame_type {
            FrameType::HEADERS => {
                let headers = coalescer.borrow_mut().release_headers();
                self.visitor.on_headers(
                    frame.stream_id,
                    frame.has_priority,
                    frame.weight,
                    frame.parent_stream_id,
                    frame.exclusive,
                    frame.fin,
                    headers,
                    frame.recv_first_byte_time,
                );
            }
            FrameType::PUSH_PROMISE => {
                let headers = coalescer.borrow_mut().release_headers();
                self.visitor
                    .on_push_promise(frame.stream_id, frame.promised_stream_id, headers);
            }
            _ => {}
        }
        self.b.control_frame_fields = ControlFrameFields::default();
    }

    fn on_settings(&mut self) {
        self.visitor.on_settings();
    }

    fn on_setting(&mut self, id: SettingsParameter, value: u32) {
        self.visitor.on_setting(id, value);
    }

    fn on_settings_ack(&mut self) {
        self.visitor.on_settings_ack();
    }

    fn on_settings_end(&mut self) {
        self.visitor.on_settings_end();
    }

    fn on_ping(&mut self, unique_id: u64, is_ack: bool) {
        self.visitor.on_ping(unique_id, is_ack);
    }

    fn on_rst_stream(&mut self, stream_id: u32, error_code: ErrorCode) {
        self.visitor.on_rst_stream(stream_id, error_code);
    }

    fn on_go_away(&mut self, last_accepted_stream_id: u32, error_code: ErrorCode) {
        self.b.go_away_fields = GoAwayFields::default();
        self.b.go_away_fields.last_accepted_stream_id = last_accepted_stream_id;
        self.b.go_away_fields.error_code = error_code;
    }

    fn on_go_away_frame_data(&mut self, mut data: &[u8]) -> bool {
        if !data.is_empty() {
            if self.b.go_away_fields.debug_data.len() < GO_AWAY_DEBUG_DATA_MAX_SIZE {
                let available =
                    GO_AWAY_DEBUG_DATA_MAX_SIZE - self.b.go_away_fields.debug_data.len();
                if data.len() > available {
                    data = &data[..available];
                }
                self.b.go_away_fields.debug_data.extend_from_slice(data);
            }
            return true;
        }
        self.visitor.on_go_away(
            self.b.go_away_fields.last_accepted_stream_id,
            self.b.go_away_fields.error_code,
            &self.b.go_away_fields.debug_data,
        );
        self.b.go_away_fields = GoAwayFields::default();
        true
    }

    fn on_window_update(&mut self, stream_id: u32, delta_window_size: i32) {
        self.visitor.on_window_update(stream_id, delta_window_size);
    }

    fn on_push_promise(&mut self, stream_id: u32, promised_stream_id: u32, _: bool) {
        self.b.frames_received += 1;
        self.b.control_frame_fields = ControlFrameFields::default();
        self.b.control_frame_fields.frame_type = FrameType::PUSH_PROMISE;
        self.b.control_frame_fields.stream_id = stream_id;
        self.b.control_frame_fields.promised_stream_id = promised_stream_id;
        self.b.control_frame_fields.recv_first_byte_time = (self.b.time_func)();
    }

    fn on_alt_svc(&mut self, stream_id: u32, origin: &[u8], services: &[AlternativeService]) {
        self.visitor.on_alt_svc(stream_id, origin, services);
    }

    fn on_continuation(&mut self, _: u32, _: usize, _: bool) {}

    fn on_unknown_frame(&mut self, stream_id: u32, frame_type: FrameType) -> bool {
        self.visitor.on_unknown_frame(stream_id, frame_type)
    }

    // BufferedSpdyFramer leaves these empty (Go: the embedded NoOpVisitor).
    fn on_priority(&mut self, _: u32, _: u32, _: i32, _: bool) {}
    fn on_priority_update(&mut self, _: u32, _: &[u8]) {}
    fn on_unknown_frame_start(&mut self, _: u32, _: usize, _: FrameType, _: u8) {}
    fn on_unknown_frame_payload(&mut self, _: u32, _: &[u8]) {}
}
