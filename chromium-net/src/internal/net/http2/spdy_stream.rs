// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_stream.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{string_to_int, time_ticks_now, TimeTicks};
use crate::internal::net::base::{
    DrainableIOBuffer, IOBuffer, ERR_HTTP2_FLOW_CONTROL_ERROR, ERR_HTTP2_PROTOCOL_ERROR,
    ERR_HTTP2_RST_STREAM_NO_ERROR_RECEIVED, ERR_HTTP2_STREAM_CLOSED, ERR_IO_PENDING, OK,
};
use crate::internal::net::spdy::{
    Buffer, BufferProducer, ConsumeSource, Priority, SimpleBufferProducer,
};
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2::decoder::{FrameType, FLAG_END_STREAM, MAXIMUM_WINDOW_SIZE};
use crate::internal::quiche::http2::{DATA_FRAME_MINIMUM_SIZE, HTTP2_STATUS_HEADER};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub(super) enum SpdySendStatus {
    MoreDataToSend = 0,
    NoMoreDataToSend = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum StreamState {
    Idle = 0,
    Open = 1,
    HalfClosedLocal = 2,
    HalfClosedRemote = 3,
    /// Push is disabled, but this value precedes STATE_CLOSED.
    ReservedRemote = 4,
    Closed = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ResponseState {
    ReadyForHeaders = 0,
    ReadyForDataOrTrailers = 1,
    TrailersReceived = 2,
}

/// Stream is the bidirectional SpdyStream used by proxy tunnels.
///
/// The session owns it while it is created or active. The proxy socket that
/// is its delegate refers to it weakly and outlives it, so that its read
/// queue can be drained after the stream has closed.
pub struct Stream {
    pub(super) stream_id: Cell<u32>,
    pub(super) priority: Cell<Priority>,

    pub(super) send_stalled_by_flow_control: Cell<bool>,
    pub(super) send_window_size: Cell<i64>,
    pub(super) max_recv_window_size: Cell<i64>,
    pub(super) recv_window_size: Cell<i64>,
    pub(super) unacked_recv_window_bytes: Cell<i64>,
    pub(super) last_recv_window_update: Cell<TimeTicks>,

    session: Weak<Session>,
    pub(super) delegate: RefCell<Option<Weak<SpdyProxyClientSocket>>>,

    pub(super) request_headers: RefCell<Option<HttpHeaderBlock>>,
    pub(super) pending_send_data: RefCell<Option<DrainableIOBuffer>>,
    pub(super) pending_send_status: Cell<SpdySendStatus>,
    pub(super) response_headers: RefCell<Option<HttpHeaderBlock>>,
    pub(super) response_state: Cell<ResponseState>,
    pub(super) io_state: Cell<StreamState>,

    weak_self: Weak<Stream>,
}

/// A HEADERS write waits for activation so the stream ID and HPACK
/// encoder state are assigned in wire order.
pub(super) struct HeadersBufferProducer {
    pub(super) stream: Rc<Stream>,
}

impl BufferProducer for HeadersBufferProducer {
    fn produce_buffer(self: Box<Self>) -> Rc<Buffer> {
        Buffer::from_frame(self.stream.produce_headers_frame())
    }

    fn discard(self: Box<Self>) {
        // No encoded buffer or reserved flow-control credit exists yet.
    }
}

impl Stream {
    pub(super) fn new(
        session: Weak<Session>,
        priority: Priority,
        initial_send_window_size: i64,
        max_recv_window_size: i64,
    ) -> Rc<Stream> {
        Rc::new_cyclic(|weak| Stream {
            stream_id: Cell::new(0),
            priority: Cell::new(priority),
            send_stalled_by_flow_control: Cell::new(false),
            send_window_size: Cell::new(initial_send_window_size),
            max_recv_window_size: Cell::new(max_recv_window_size),
            recv_window_size: Cell::new(max_recv_window_size),
            unacked_recv_window_bytes: Cell::new(0),
            last_recv_window_update: Cell::new(time_ticks_now()),
            session,
            delegate: RefCell::new(None),
            request_headers: RefCell::new(None),
            pending_send_data: RefCell::new(None),
            pending_send_status: Cell::new(SpdySendStatus::MoreDataToSend),
            response_headers: RefCell::new(None),
            response_state: Cell::new(ResponseState::ReadyForHeaders),
            io_state: Cell::new(StreamState::Idle),
            weak_self: weak.clone(),
        })
    }

    fn self_rc(&self) -> Rc<Stream> {
        self.weak_self
            .upgrade()
            .expect("SpdyStream used while it is being destroyed")
    }

    /// Only the session holds streams, so it is alive whenever one is.
    fn session(&self) -> Rc<Session> {
        self.session
            .upgrade()
            .expect("SpdyStream outlived its SpdySession")
    }

    /// None after the stream has closed, or once the socket was dropped.
    fn delegate(&self) -> Option<Rc<SpdyProxyClientSocket>> {
        self.delegate.borrow().as_ref()?.upgrade()
    }

    pub(super) fn set_delegate(&self, delegate: Weak<SpdyProxyClientSocket>) {
        if self.delegate.borrow().is_some() {
            panic!("invalid SpdyStream delegate");
        }
        self.delegate.replace(Some(delegate));
        if self.io_state.get() != StreamState::Idle
            && self.io_state.get() != StreamState::ReservedRemote
        {
            panic!("cannot attach a delegate to an active SpdyStream");
        }
    }

    pub(super) fn produce_headers_frame(&self) -> Vec<u8> {
        let mut flags = 0;
        if self.pending_send_status.get() == SpdySendStatus::NoMoreDataToSend {
            flags = FLAG_END_STREAM;
        }
        let request_headers = self.request_headers.take().unwrap_or_default();
        self.session().create_headers(
            self.stream_id.get(),
            self.priority.get(),
            flags,
            request_headers,
        )
    }

    pub(super) fn set_priority(&self, priority: Priority) {
        if self.priority.get() == priority {
            return;
        }
        self.session()
            .update_stream_priority(&self.self_rc(), self.priority.get(), priority);
        self.priority.set(priority);
    }

    pub(super) fn adjust_send_window_size(&self, delta: i64) -> bool {
        if self.is_closed() {
            return true;
        }
        if delta > 0 && self.send_window_size.get() > i64::from(MAXIMUM_WINDOW_SIZE) - delta {
            return false;
        }
        self.send_window_size
            .set(self.send_window_size.get() + delta);
        self.possibly_resume_if_send_stalled();
        true
    }

    pub(super) fn on_write_buffer_consumed(
        &self,
        frame_payload_size: usize,
        consume_size: usize,
        consume_source: ConsumeSource,
    ) {
        if consume_source == ConsumeSource::Discard {
            let remaining_payload_bytes = consume_size.min(frame_payload_size);
            self.increase_send_window_size(remaining_payload_bytes as i64);
        }
    }

    pub(super) fn increase_send_window_size(&self, delta_window_size: i64) {
        if !self.adjust_send_window_size(delta_window_size) {
            self.session()
                .reset_stream(self.stream_id.get(), ERR_HTTP2_FLOW_CONTROL_ERROR);
        }
    }

    pub(super) fn decrease_send_window_size(&self, delta_window_size: i64) {
        if self.is_closed() {
            return;
        }
        self.send_window_size
            .set(self.send_window_size.get() - delta_window_size);
    }

    pub(super) fn on_read_buffer_consumed(&self, consume_size: usize, _: ConsumeSource) {
        self.increase_recv_window_size(consume_size as i64);
    }

    pub(super) fn increase_recv_window_size(&self, delta: i64) {
        // A stream that is not active has no session to report to.
        let Some(session) = self.session.upgrade() else {
            return;
        };
        if !session.is_stream_active(self.stream_id.get()) {
            return;
        }
        self.recv_window_size
            .set(self.recv_window_size.get() + delta);
        self.unacked_recv_window_bytes
            .set(self.unacked_recv_window_bytes.get() + delta);
        let elapsed = time_ticks_now() - self.last_recv_window_update.get();
        if self.unacked_recv_window_bytes.get() > self.max_recv_window_size.get() / 2
            || elapsed >= TIME_TO_BUFFER_SMALL_WINDOW_UPDATES
        {
            self.last_recv_window_update.set(time_ticks_now());
            session.send_stream_window_update(
                self.stream_id.get(),
                self.unacked_recv_window_bytes.get() as u32,
            );
            if self.is_closed() {
                return;
            }
            self.unacked_recv_window_bytes.set(0);
        }
    }

    pub(super) fn decrease_recv_window_size(&self, delta: i64) {
        if delta > self.recv_window_size.get() - self.unacked_recv_window_bytes.get() {
            self.session()
                .reset_stream(self.stream_id.get(), ERR_HTTP2_FLOW_CONTROL_ERROR);
            return;
        }
        self.recv_window_size
            .set(self.recv_window_size.get() - delta);
    }

    pub(super) fn on_headers_received(&self, response_headers: HttpHeaderBlock) {
        let session = self.session();
        match self.response_state.get() {
            ResponseState::ReadyForHeaders => {
                let status = response_headers
                    .find(HTTP2_STATUS_HEADER)
                    .map(|it| string_to_int(it.value()));
                let Some((status, true)) = status else {
                    session.reset_stream(self.stream_id.get(), ERR_HTTP2_PROTOCOL_ERROR);
                    return;
                };
                if status / 100 == 1 && status != 101 {
                    if status == 103 {
                        self.on_early_hints_received(&response_headers);
                    }
                    return;
                }
                self.response_state
                    .set(ResponseState::ReadyForDataOrTrailers);
                // A host read may report a reply before the HEADERS write callback
                // reaches the network sequence.
                if self.io_state.get() == StreamState::Idle
                    && session.is_in_flight_write_stream(self)
                    && session.in_flight_write_frame_type.get() == FrameType::HEADERS
                {
                    self.io_state.set(StreamState::Open);
                }

                if self.io_state.get() == StreamState::Idle {
                    session.reset_stream(self.stream_id.get(), ERR_HTTP2_PROTOCOL_ERROR);
                    return;
                }
                self.save_response_headers(response_headers);
            }
            ResponseState::ReadyForDataOrTrailers => {
                self.response_state.set(ResponseState::TrailersReceived);
                if let Some(delegate) = self.delegate() {
                    delegate.on_trailers(&response_headers);
                }
            }
            ResponseState::TrailersReceived => {
                session.reset_stream(self.stream_id.get(), ERR_HTTP2_PROTOCOL_ERROR);
            }
        }
    }

    /// `None` is the end-of-stream notification.
    pub(super) fn on_data_received(&self, buffer: Option<Rc<Buffer>>) {
        // The stream owns the buffer until it passes it to the proxy delegate.
        if let Some(buffer) = self.deliver_data(buffer) {
            buffer.discard();
        }
    }

    /// Returns a buffer that the delegate did not take.
    fn deliver_data(&self, buffer: Option<Rc<Buffer>>) -> Option<Rc<Buffer>> {
        let session = self.session();
        if self.response_state.get() == ResponseState::ReadyForHeaders {
            session.reset_stream(self.stream_id.get(), ERR_HTTP2_PROTOCOL_ERROR);
            return buffer;
        }
        if self.response_state.get() == ResponseState::TrailersReceived && buffer.is_some() {
            session.reset_stream(self.stream_id.get(), ERR_HTTP2_PROTOCOL_ERROR);
            return buffer;
        }
        if self.io_state.get() == StreamState::HalfClosedRemote {
            session.reset_stream(self.stream_id.get(), ERR_HTTP2_STREAM_CLOSED);
            return buffer;
        }
        let Some(buffer) = buffer else {
            if self.io_state.get() == StreamState::Open {
                self.io_state.set(StreamState::HalfClosedRemote);
                if let Some(delegate) = self.delegate() {
                    delegate.on_data_received(None);
                }
            } else if self.io_state.get() == StreamState::HalfClosedLocal {
                self.io_state.set(StreamState::Closed);
                session.close_active_stream(self.stream_id.get(), OK);
            }
            return None;
        };
        let length = buffer.get_remaining_size();
        self.decrease_recv_window_size(length as i64);
        if self.is_closed() {
            return Some(buffer);
        }
        let weak = self.weak_self.clone();
        buffer.add_consume_callback(Rc::new(move |consume_size, consume_source| {
            if let Some(stream) = weak.upgrade() {
                stream.on_read_buffer_consumed(consume_size, consume_source);
            }
        }));
        let Some(delegate) = self.delegate() else {
            return Some(buffer);
        };
        delegate.on_data_received(Some(buffer));
        None
    }

    pub(super) fn on_padding_consumed(&self, length: i64) {
        self.decrease_recv_window_size(length);
        if self.is_closed() {
            return;
        }
        self.increase_recv_window_size(length);
    }

    pub(super) fn on_frame_write_complete(&self, frame_type: FrameType, frame_size: usize) {
        if frame_type != FrameType::HEADERS && frame_type != FrameType::DATA {
            return;
        }
        let result = if frame_type == FrameType::HEADERS {
            self.on_headers_sent()
        } else {
            self.on_data_sent(frame_size)
        };
        if result == ERR_IO_PENDING {
            return;
        }

        if self.pending_send_status.get() == SpdySendStatus::NoMoreDataToSend {
            if self.io_state.get() == StreamState::Open {
                self.io_state.set(StreamState::HalfClosedLocal);
            } else if self.io_state.get() == StreamState::HalfClosedRemote {
                self.io_state.set(StreamState::Closed);
            }
        }
        if let Some(delegate) = self.delegate() {
            if frame_type == FrameType::HEADERS {
                delegate.on_headers_sent();
            } else {
                delegate.on_data_sent();
            }
        }
        if self.io_state.get() == StreamState::Closed {
            self.session().close_active_stream(self.stream_id.get(), OK);
        }
    }

    fn on_headers_sent(&self) -> i32 {
        // A response may already have advanced the remote half of the stream.
        if self.io_state.get() == StreamState::Idle {
            self.io_state.set(StreamState::Open);
        }
        OK
    }

    fn on_data_sent(&self, frame_size: usize) -> i32 {
        let frame_payload_size = frame_size - DATA_FRAME_MINIMUM_SIZE;
        let bytes_remaining = {
            let mut pending_send_data = self.pending_send_data.borrow_mut();
            let pending_send_data = pending_send_data
                .as_mut()
                .expect("DATA sent without pending data");
            pending_send_data.did_consume(frame_payload_size as i32);
            pending_send_data.bytes_remaining()
        };
        if bytes_remaining > 0 {
            self.queue_next_data_frame();
            return ERR_IO_PENDING;
        }
        self.pending_send_data.replace(None);
        OK
    }

    pub(super) fn on_close(&self, mut status: i32) {
        self.io_state.set(StreamState::Closed);
        if status == ERR_HTTP2_RST_STREAM_NO_ERROR_RECEIVED {
            if self.response_state.get() == ResponseState::ReadyForHeaders {
                status = ERR_HTTP2_PROTOCOL_ERROR;
            } else {
                status = OK;
            }
        }
        let delegate = self.delegate();
        self.delegate.replace(None);
        if let Some(delegate) = delegate {
            delegate.on_close(status);
        }
        // The delegate can still look up the stream ID during OnClose.
        self.stream_id.set(0);
        self.request_headers.replace(None);
        self.response_headers.replace(None);
        self.pending_send_data.replace(None);
    }

    pub(super) fn cancel(&self, err: i32) {
        if self.is_closed() {
            return;
        }
        if self.stream_id.get() != 0 {
            self.session().reset_stream(self.stream_id.get(), err);
        } else {
            self.session().close_created_stream(&self.self_rc(), err);
        }
    }

    pub(super) fn send_request_headers(
        &self,
        request_headers: HttpHeaderBlock,
        send_status: SpdySendStatus,
    ) -> i32 {
        self.request_headers.replace(Some(request_headers));
        self.pending_send_status.set(send_status);
        let stream = self.self_rc();
        let producer = Box::new(HeadersBufferProducer {
            stream: stream.clone(),
        });
        self.session()
            .enqueue_stream_write(&stream, FrameType::HEADERS, producer);
        ERR_IO_PENDING
    }

    pub(super) fn send_data(&self, data: IOBuffer, send_status: SpdySendStatus) {
        self.pending_send_data
            .replace(Some(DrainableIOBuffer::new(data)));
        self.pending_send_status.set(send_status);
        self.queue_next_data_frame();
    }

    /// PossiblyResumeIfSendStalled returns true for Requeue. A stream-level
    /// WINDOW_UPDATE may resume this write before the session revisits its ID.
    pub(super) fn possibly_resume_if_send_stalled(&self) -> bool {
        if self.is_locally_closed() || !self.send_stalled_by_flow_control.get() {
            return false;
        }
        if self.session().is_send_stalled() || self.send_window_size.get() <= 0 {
            return true;
        }
        self.send_stalled_by_flow_control.set(false);
        self.queue_next_data_frame();
        false
    }

    pub(super) fn is_closed(&self) -> bool {
        self.io_state.get() == StreamState::Closed
    }

    pub(super) fn is_locally_closed(&self) -> bool {
        self.io_state.get() == StreamState::HalfClosedLocal
            || self.io_state.get() == StreamState::Closed
    }

    pub(super) fn is_remote_closed(&self) -> bool {
        self.io_state.get() == StreamState::HalfClosedRemote
    }

    pub(super) fn is_open(&self) -> bool {
        self.io_state.get() == StreamState::Open
    }

    pub(super) fn queue_next_data_frame(&self) {
        let session = self.session();
        let mut flags = 0;
        if self.pending_send_status.get() == SpdySendStatus::NoMoreDataToSend {
            flags = FLAG_END_STREAM;
        }
        let data = self
            .pending_send_data
            .borrow()
            .as_ref()
            .expect("no pending data to queue")
            .data();
        let Some(data_buffer) = session.create_data_buffer(self.stream_id.get(), data, flags)
        else {
            return;
        };
        let payload_size = data_buffer.get_remaining_size() - DATA_FRAME_MINIMUM_SIZE;
        if payload_size != 0 {
            self.decrease_send_window_size(payload_size as i64);
            let weak = self.weak_self.clone();
            data_buffer.add_consume_callback(Rc::new(move |consume_size, consume_source| {
                if let Some(stream) = weak.upgrade() {
                    stream.on_write_buffer_consumed(payload_size, consume_size, consume_source);
                }
            }));
        }
        session.enqueue_stream_write(
            &self.self_rc(),
            FrameType::DATA,
            SimpleBufferProducer::new(data_buffer),
        );
    }

    fn on_early_hints_received(&self, response_headers: &HttpHeaderBlock) {
        if response_headers.contains(b"transfer-encoding") {
            self.session()
                .reset_stream(self.stream_id.get(), ERR_HTTP2_PROTOCOL_ERROR);
            return;
        }
        // Only SPDY_REQUEST_RESPONSE_STREAM can accept early hints. Proxy
        // CONNECTs and preambles are both SPDY_BIDIRECTIONAL_STREAM.
        self.session()
            .reset_stream(self.stream_id.get(), ERR_HTTP2_PROTOCOL_ERROR);
    }

    fn save_response_headers(&self, response_headers: HttpHeaderBlock) {
        if response_headers.contains(b"transfer-encoding") {
            self.session()
                .reset_stream(self.stream_id.get(), ERR_HTTP2_PROTOCOL_ERROR);
            return;
        }
        self.response_headers
            .replace(Some(response_headers.clone()));
        // RST_STREAM inspects the private copy; the delegate takes the
        // original block.
        if let Some(delegate) = self.delegate() {
            delegate.on_headers_received(response_headers);
        }
    }
}
