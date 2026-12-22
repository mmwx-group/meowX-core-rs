// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::{string_to_int, time_ticks_now, CircularDeque, TimeTicks};
use crate::internal::net::base::{
    ERR_HTTP2_FLOW_CONTROL_ERROR, ERR_HTTP2_PING_FAILED, ERR_HTTP2_PROTOCOL_ERROR,
    ERR_HTTP2_RST_STREAM_NO_ERROR_RECEIVED, ERR_HTTP2_SERVER_REFUSED_STREAM, ERR_HTTP_1_1_REQUIRED,
    OK,
};
use crate::internal::net::spdy::{Buffer, BufferedFramerVisitor, ConsumeSource, Priority};
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, SettingsParameter, MAXIMUM_WINDOW_SIZE,
};
use crate::internal::quiche::http2::{
    AlternativeService, FramerError, SettingsIR, SettingsMap, CONNECTION_HEADER_PREFIX,
    DEPRECATE_HTTP2_PRIORITIES, ENABLE_CONNECT_PROTOCOL, HTTP2_STATUS_HEADER,
    SESSION_FLOW_CONTROL_STREAM_ID,
};

impl Session {
    pub(super) fn send_initial_data(&self) {
        let mut settings_map = SettingsMap::new();
        for (&setting_id, &value) in self.initial_settings.iter() {
            if !is_spdy_setting_at_default_initial_value(setting_id, value) {
                settings_map.insert(setting_id, value);
            }
        }
        // Naive uses HttpNetworkSessionParams' disabled SETTINGS grease.
        let framer = self.framer();
        let settings_frame = framer.create_settings(&settings_map);
        let mut window_update_frame = Vec::new();
        let session_max_recv_window_size = i64::from(SESSION_MAX_RECV_WINDOW_SIZE);
        let send_window_update = session_max_recv_window_size > self.session_recv_window_size.get();
        if send_window_update {
            let delta_window_size =
                session_max_recv_window_size - self.session_recv_window_size.get();
            self.session_recv_window_size
                .set(self.session_recv_window_size.get() + delta_window_size);
            self.last_recv_window_update.set(time_ticks_now());
            self.session_unacked_recv_window_bytes
                .set(self.session_unacked_recv_window_bytes.get() + delta_window_size);
            window_update_frame = framer.create_window_update(
                SESSION_FLOW_CONTROL_STREAM_ID,
                self.session_unacked_recv_window_bytes.get() as u32,
            );
            self.session_unacked_recv_window_bytes.set(0);
        }
        let initial_frame = [
            CONNECTION_HEADER_PREFIX,
            &settings_frame,
            &window_update_frame,
        ]
        .concat();
        self.enqueue_session_write(Priority::Highest, FrameType::SETTINGS, initial_frame);
    }

    pub(super) fn handle_setting(&self, id: SettingsParameter, mut value: u32) {
        match id {
            SettingsParameter::HEADER_TABLE_SIZE => {
                self.framer().update_header_encoder_table_size(value);
            }
            SettingsParameter::MAX_CONCURRENT_STREAMS => {
                if value > MAX_CONCURRENT_STREAM_LIMIT {
                    value = MAX_CONCURRENT_STREAM_LIMIT;
                }
                self.max_concurrent_streams.set(value as usize);
                self.process_pending_stream_requests();
            }
            SettingsParameter::INITIAL_WINDOW_SIZE => {
                if value > MAXIMUM_WINDOW_SIZE {
                    return;
                }
                let delta = i64::from(value) - self.stream_initial_send_window_size.get();
                self.stream_initial_send_window_size.set(i64::from(value));
                self.update_streams_send_window_size(delta);
            }
            ENABLE_CONNECT_PROTOCOL => {
                if (value != 0 && value != 1) || (self.support_websocket.get() && value == 0) {
                    self.do_drain_session(
                        ERR_HTTP2_PROTOCOL_ERROR,
                        "Invalid value for spdy::SETTINGS_ENABLE_CONNECT_PROTOCOL.",
                    );
                    return;
                }
                if value == 1 {
                    self.support_websocket.set(true);
                }
            }
            DEPRECATE_HTTP2_PRIORITIES => {
                if value != 0 && value != 1 {
                    self.do_drain_session(
                        ERR_HTTP2_PROTOCOL_ERROR,
                        "Invalid value for spdy::SETTINGS_DEPRECATE_HTTP2_PRIORITIES.",
                    );
                    return;
                }
                if self.settings_frame_received.get() {
                    if (value == 1) != self.deprecate_http2_priorities.get() {
                        self.do_drain_session(
                            ERR_HTTP2_PROTOCOL_ERROR,
                            "spdy::SETTINGS_DEPRECATE_HTTP2_PRIORITIES value changed after first SETTINGS frame.",
                        );
                    }
                } else if value == 1 {
                    self.deprecate_http2_priorities.set(true);
                }
            }
            _ => {}
        }
    }

    pub(super) fn update_streams_send_window_size(&self, delta: i64) {
        let created_streams = self.created_streams.borrow().clone();
        for stream in self.active_in_order().iter().chain(&created_streams) {
            if !stream.adjust_send_window_size(delta) {
                self.do_drain_session(
                    ERR_HTTP2_FLOW_CONTROL_ERROR,
                    &format!(
                        "New spdy::SETTINGS_INITIAL_WINDOW_SIZE value overflows flow control window of stream {}.",
                        stream.stream_id.get()
                    ),
                );
                return;
            }
        }
    }

    pub(super) fn maybe_send_preface_ping(&self) {
        if self.ping_in_flight.get() || self.check_ping_status_timer.borrow().is_some() {
            return;
        }
        if self.time_now() > self.last_read_time.get() + CONNECTION_AT_RISK_OF_LOSS_TIME {
            self.write_ping_frame(self.next_ping_id.get(), false);
        }
    }

    pub(super) fn send_window_update_frame(
        &self,
        stream_id: u32,
        delta_window_size: u32,
        priority: Priority,
    ) {
        let window_update_frame = self
            .framer()
            .create_window_update(stream_id, delta_window_size);
        self.enqueue_session_write(priority, FrameType::WINDOW_UPDATE, window_update_frame);
    }

    pub(super) fn write_ping_frame(&self, id: u64, ack: bool) {
        let ping_frame = self.framer().create_ping_frame(id, ack);
        self.enqueue_session_write(Priority::Highest, FrameType::PING, ping_frame);
        if !ack && self.availability_state.get() != AvailabilityState::Draining {
            self.ping_in_flight.set(true);
            self.next_ping_id
                .set(self.next_ping_id.get().wrapping_add(1));
            self.plan_to_check_ping_status();
        }
    }

    pub(super) fn plan_to_check_ping_status(&self) {
        if self.check_ping_status_timer.borrow().is_some() {
            return;
        }
        let last_check_time = self.time_now();
        // Cancel the handle on drain in place of the session's weak pointer.
        let timer = self.runner.post_cancelable_delayed_task(
            self.bind_weak(move |s| s.check_ping_status(last_check_time)),
            HUNG_INTERVAL,
        );
        self.check_ping_status_timer.replace(Some(timer));
    }

    pub(super) fn check_ping_status(&self, last_check_time: TimeTicks) {
        if !self.ping_in_flight.get()
            || self.availability_state.get() == AvailabilityState::Draining
        {
            self.check_ping_status_timer.replace(None);
            return;
        }
        let now = self.time_now();
        let last_read_time = self.last_read_time.get();
        if now > last_read_time + HUNG_INTERVAL || last_read_time < last_check_time {
            self.check_ping_status_timer.replace(None);
            self.do_drain_session(ERR_HTTP2_PING_FAILED, "Failed ping.");
            return;
        }
        let delay = last_read_time + HUNG_INTERVAL - now;
        let timer = self
            .runner
            .post_cancelable_delayed_task(self.bind_weak(move |s| s.check_ping_status(now)), delay);
        self.check_ping_status_timer.replace(Some(timer));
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
        let max_delta_window_size =
            i64::from(MAXIMUM_WINDOW_SIZE) - self.session_send_window_size.get();
        if delta_window_size > max_delta_window_size {
            self.do_drain_session(
                ERR_HTTP2_PROTOCOL_ERROR,
                &format!(
                    "Received WINDOW_UPDATE [delta: {}] for session overflows session_send_window_size_ [current: {}]",
                    delta_window_size,
                    self.session_send_window_size.get()
                ),
            );
            return;
        }
        self.session_send_window_size
            .set(self.session_send_window_size.get() + delta_window_size);
        self.resume_send_stalled_streams();
    }

    pub(super) fn decrease_send_window_size(&self, delta_window_size: i64) {
        self.session_send_window_size
            .set(self.session_send_window_size.get() - delta_window_size);
    }

    pub(super) fn on_read_buffer_consumed(&self, consume_size: usize, _: ConsumeSource) {
        // A closed proxy stream can still deliver buffered DATA. Once the
        // read pump has detached its framer, the C++ weak callback is gone.
        if self.buffered_spdy_framer.borrow().is_none() {
            return;
        }
        self.increase_recv_window_size(consume_size as i64);
    }

    pub(super) fn increase_recv_window_size(&self, delta_window_size: i64) {
        self.session_recv_window_size
            .set(self.session_recv_window_size.get() + delta_window_size);
        self.session_unacked_recv_window_bytes
            .set(self.session_unacked_recv_window_bytes.get() + delta_window_size);
        let elapsed = time_ticks_now() - self.last_recv_window_update.get();
        if self.session_unacked_recv_window_bytes.get()
            > i64::from(SESSION_MAX_RECV_WINDOW_SIZE / 2)
            || elapsed >= TIME_TO_BUFFER_SMALL_WINDOW_UPDATES
        {
            self.last_recv_window_update.set(time_ticks_now());
            self.send_window_update_frame(
                SESSION_FLOW_CONTROL_STREAM_ID,
                self.session_unacked_recv_window_bytes.get() as u32,
                Priority::Highest,
            );
            self.session_unacked_recv_window_bytes.set(0);
        }
    }

    pub(super) fn decrease_recv_window_size(&self, delta_window_size: i64) {
        let receiving_window_size =
            self.session_recv_window_size.get() - self.session_unacked_recv_window_bytes.get();
        if delta_window_size > receiving_window_size {
            self.do_drain_session(
                ERR_HTTP2_FLOW_CONTROL_ERROR,
                &format!(
                    "delta_window_size is {delta_window_size} in DecreaseRecvWindowSize, which is larger than the receive window size of {receiving_window_size}"
                ),
            );
            return;
        }
        self.session_recv_window_size
            .set(self.session_recv_window_size.get() - delta_window_size);
    }

    /// The queue stores IDs. A stream-level WINDOW_UPDATE may unstall the
    /// stream before the next connection-level update pops its original ID.
    pub(super) fn queue_send_stalled_stream(&self, stream: &Stream) {
        let priority = stream.priority.get();
        self.stream_send_unstall_queue.borrow_mut()[priority as usize]
            .push_back(stream.stream_id.get());
    }

    pub(super) fn resume_send_stalled_streams(&self) {
        let mut streams_to_requeue: CircularDeque<Rc<Stream>> = CircularDeque::new();
        while !self.is_send_stalled() {
            let stream_id = self.pop_stream_to_possibly_resume();
            if stream_id == 0 {
                break;
            }
            if let Some(stream) = self.active_stream(stream_id) {
                if stream.possibly_resume_if_send_stalled() {
                    streams_to_requeue.push_back(stream);
                }
            }
        }
        while !streams_to_requeue.empty() {
            let stream = streams_to_requeue.pop_front();
            self.queue_send_stalled_stream(&stream);
        }
    }

    pub(super) fn pop_stream_to_possibly_resume(&self) -> u32 {
        for queue in self.stream_send_unstall_queue.borrow_mut().iter_mut().rev() {
            if !queue.empty() {
                return queue.pop_front();
            }
        }
        0
    }
}

// The BufferedFramer callbacks run synchronously in do_read_complete. The
// session is its own visitor through a shared reference.
impl BufferedFramerVisitor for &Session {
    fn on_error(&mut self, code: FramerError) {
        let description = format!("Framer error: {} ({}).", code as i32, code.error());
        self.do_drain_session(map_framer_error_to_net_error(code), &description);
    }

    fn on_stream_error(&mut self, id: u32, _: &str) {
        let Some(stream) = self.active_stream(id) else {
            self.enqueue_reset_stream_frame(id, Priority::Idle, ErrorCode::PROTOCOL_ERROR);
            return;
        };
        self.reset_stream_iterator(&stream, ERR_HTTP2_PROTOCOL_ERROR);
    }

    fn on_ping(&mut self, id: u64, ack: bool) {
        if !ack {
            self.write_ping_frame(id, true);
            return;
        }
        if !self.ping_in_flight.get() {
            self.do_drain_session(ERR_HTTP2_PROTOCOL_ERROR, "Unexpected PING ACK.");
            return;
        }
        self.ping_in_flight.set(false);
    }

    fn on_rst_stream(&mut self, id: u32, code: ErrorCode) {
        let Some(stream) = self.active_stream(id) else {
            return;
        };
        if stream.is_remote_closed() {
            if code == ErrorCode::NO_ERROR {
                self.close_active_stream_iterator(&stream, OK);
                return;
            }
            if code == ErrorCode::CANCEL || code == ErrorCode::STREAM_CLOSED {
                let status = stream
                    .response_headers
                    .borrow()
                    .as_ref()
                    .and_then(|headers| headers.find(HTTP2_STATUS_HEADER))
                    .map(|status_it| string_to_int(status_it.value()));
                if matches!(status, Some((status, true)) if status >= 300) {
                    self.close_active_stream_iterator(&stream, OK);
                    return;
                }
            }
        }
        if code == ErrorCode::NO_ERROR {
            self.close_active_stream_iterator(&stream, ERR_HTTP2_RST_STREAM_NO_ERROR_RECEIVED);
        } else if code == ErrorCode::REFUSED_STREAM {
            self.close_active_stream_iterator(&stream, ERR_HTTP2_SERVER_REFUSED_STREAM);
        } else if code == ErrorCode::HTTP11_REQUIRED {
            self.do_drain_session(ERR_HTTP_1_1_REQUIRED, "HTTP_1_1_REQUIRED for stream.");
        } else {
            self.close_active_stream_iterator(&stream, ERR_HTTP2_PROTOCOL_ERROR);
        }
    }

    fn on_go_away(&mut self, last: u32, code: ErrorCode, _: &[u8]) {
        let net_error = if code == ErrorCode::HTTP11_REQUIRED {
            ERR_HTTP_1_1_REQUIRED
        } else if code == ErrorCode::NO_ERROR {
            ERR_HTTP2_SERVER_REFUSED_STREAM
        } else {
            ERR_HTTP2_PROTOCOL_ERROR
        };
        self.make_unavailable(net_error);
        if net_error == ERR_HTTP_1_1_REQUIRED {
            self.do_drain_session(net_error, "HTTP_1_1_REQUIRED for stream.");
        } else {
            self.start_going_away(last, net_error);
        }
        self.maybe_finish_going_away();
    }

    /// A SpdyProxyClientSocket reports zero total received bytes. Its tunnel
    /// does not expose SpdyHttpStream's byte counts or compressed-frame visitor.
    fn on_data_frame_header(&mut self, _: u32, _: usize, _: bool) {}

    fn on_stream_frame_data(&mut self, stream_id: u32, data: &[u8]) {
        let buffer = Buffer::new(data);
        self.decrease_recv_window_size(data.len() as i64);
        let weak = self.weak_self();
        buffer.add_consume_callback(Rc::new(move |consume_size, consume_source| {
            if let Some(session) = weak.upgrade() {
                session.on_read_buffer_consumed(consume_size, consume_source);
            }
        }));
        let Some(stream) = self.active_stream(stream_id) else {
            buffer.discard();
            return;
        };
        stream.on_data_received(Some(buffer));
    }

    fn on_stream_end(&mut self, id: u32) {
        let Some(stream) = self.active_stream(id) else {
            return;
        };
        stream.on_data_received(None);
    }

    fn on_stream_padding(&mut self, id: u32, n: usize) {
        self.decrease_recv_window_size(n as i64);
        self.increase_recv_window_size(n as i64);
        let Some(stream) = self.active_stream(id) else {
            return;
        };
        stream.on_padding_consumed(n as i64);
    }

    fn on_settings(&mut self) {
        let mut settings_ir = SettingsIR::new();
        settings_ir.is_ack = true;
        let frame = self.framer().serialize_frame(&settings_ir);
        self.enqueue_session_write(Priority::Highest, FrameType::SETTINGS, frame);
    }

    fn on_settings_ack(&mut self) {}

    fn on_setting(&mut self, id: SettingsParameter, value: u32) {
        self.handle_setting(id, value);
    }

    fn on_settings_end(&mut self) {
        self.settings_frame_received.set(true);
    }

    fn on_window_update(&mut self, stream_id: u32, delta_window_size: i32) {
        if stream_id == SESSION_FLOW_CONTROL_STREAM_ID {
            if delta_window_size < 1 {
                self.do_drain_session(
                    ERR_HTTP2_PROTOCOL_ERROR,
                    &format!(
                        "Received WINDOW_UPDATE with an invalid delta_window_size {delta_window_size}"
                    ),
                );
                return;
            }
            self.increase_send_window_size(i64::from(delta_window_size));
        } else {
            let Some(stream) = self.active_stream(stream_id) else {
                return;
            };
            if delta_window_size < 1 {
                self.reset_stream_iterator(&stream, ERR_HTTP2_FLOW_CONTROL_ERROR);
                return;
            }
            stream.increase_send_window_size(i64::from(delta_window_size));
        }
    }

    fn on_push_promise(&mut self, _: u32, _: u32, _: HttpHeaderBlock) {
        self.do_drain_session(ERR_HTTP2_PROTOCOL_ERROR, "PUSH_PROMISE received");
    }

    fn on_headers(
        &mut self,
        stream_id: u32,
        _: bool,
        _: i32,
        _: u32,
        _: bool,
        _: bool,
        headers: HttpHeaderBlock,
        _: TimeTicks,
    ) {
        let Some(stream) = self.active_stream(stream_id) else {
            return;
        };
        stream.on_headers_received(headers);
    }

    /// Proxy tunnels never select a different peer from alternative services.
    /// The decoder still validates the complete ALTSVC wire format.
    fn on_alt_svc(&mut self, _: u32, _: &[u8], _: &[AlternativeService]) {}

    fn on_unknown_frame(&mut self, id: u32, _: FrameType) -> bool {
        if id % 2 == 1 {
            return id <= self.stream_hi_water_mark.get();
        }
        id == 0
    }
}
