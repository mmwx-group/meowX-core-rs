// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::net::base::{
    CompletionOnceCallback, IOBuffer, NetError, ERR_CONNECTION_CLOSED, ERR_HTTP2_PROTOCOL_ERROR,
    ERR_IO_PENDING, ERR_READ_IF_READY_NOT_IMPLEMENTED, ERR_UNEXPECTED, OK,
};
use crate::internal::quiche::http2::decoder::FrameType;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ReadState {
    DoRead = 0,
    DoReadComplete = 1,
}

impl Session {
    pub(super) fn pump_read_loop(&self, result: i32) {
        self.waiting_for_read.set(false);
        if self.availability_state.get() == AvailabilityState::Draining {
            return;
        }
        self.do_read_loop(result);
    }

    pub(super) fn do_read_loop(&self, mut result: i32) {
        let mut bytes_read_without_yielding = 0;
        let yield_after_time = self.time_now() + YIELD_AFTER_DURATION;
        loop {
            match self.read_state.get() {
                ReadState::DoRead => {
                    if result < 0 {
                        self.complete_socket_read(result);
                        return;
                    }
                    result = self.do_read();
                }
                ReadState::DoReadComplete => {
                    if result > 0 {
                        bytes_read_without_yielding += result;
                    }
                    self.complete_socket_read(result);
                    self.read_buffer.replace(None);
                    result = OK;
                }
            }
            if self.availability_state.get() == AvailabilityState::Draining
                || result == ERR_IO_PENDING
            {
                return;
            }
            if self.read_state.get() == ReadState::DoRead
                && (bytes_read_without_yielding > YIELD_AFTER_BYTES_READ
                    || self.time_now() > yield_after_time)
            {
                self.post_task(|s| s.pump_read_loop(OK));
                return;
            }
        }
    }

    fn io_callback(&self, pump: fn(&Session, i32)) -> CompletionOnceCallback {
        let weak = self.weak_self();
        Box::new(move |result| {
            if let Some(session) = weak.upgrade() {
                pump(&session, result);
            }
        })
    }

    pub(super) fn do_read(&self) -> i32 {
        self.read_state.set(ReadState::DoReadComplete);
        let conn = self.conn();
        let read_buffer = IOBuffer::new(READ_BUFFER_SIZE);
        self.read_buffer.replace(Some(read_buffer.clone()));
        let rv = conn.read_if_ready(
            read_buffer.clone(),
            self.io_callback(Session::pump_read_loop),
        );
        if rv == ERR_IO_PENDING {
            // An idle TLS connection releases its 8 KiB read buffer while
            // waiting for readiness.
            self.read_buffer.replace(None);
            self.read_state.set(ReadState::DoRead);
            self.waiting_for_read.set(true);
            return ERR_IO_PENDING;
        }
        if rv == ERR_READ_IF_READY_NOT_IMPLEMENTED {
            return conn.read_async(read_buffer, self.io_callback(Session::pump_read_loop));
        }
        rv
    }

    pub(super) fn complete_socket_read(&self, result: i32) {
        if self.availability_state.get() == AvailabilityState::Draining {
            return;
        }
        if result > READ_BUFFER_SIZE as i32 {
            self.abort(ERR_UNEXPECTED);
            return;
        }
        self.do_read_complete(result);
    }

    pub(super) fn do_read_complete(&self, result: i32) {
        if result == 0 {
            self.do_drain_session(ERR_CONNECTION_CLOSED, "Connection closed");
            return;
        }
        if result < 0 {
            self.do_drain_session(
                result,
                &format!("Error {} reading from socket.", i64::from(result).abs()),
            );
            return;
        }

        self.last_read_time.set(self.time_now());
        let framer = self.framer();
        let read_buffer = self
            .read_buffer
            .borrow()
            .clone()
            .expect("a read completed without a buffer");
        read_buffer.slice(..result as usize).with(|data| {
            let mut available_data = data;
            while !available_data.is_empty() {
                let mut visitor = self;
                let bytes_processed = framer.process_input(available_data, &mut visitor);
                if bytes_processed == 0 || bytes_processed > available_data.len() {
                    self.do_drain_session(
                        ERR_HTTP2_PROTOCOL_ERROR,
                        "HTTP2 framer made no progress.",
                    );
                    return;
                }
                available_data = &available_data[bytes_processed..];
                if self.availability_state.get() == AvailabilityState::Draining {
                    return;
                }
            }
            self.read_state.set(ReadState::DoRead);
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum WriteState {
    Idle = 0,
    DoWrite = 1,
    DoWriteComplete = 2,
}

impl Session {
    pub(super) fn pump_write_loop(&self, result: i32) {
        if self.transport_closed.get() {
            return;
        }
        self.do_write_loop(result);
        if self.availability_state.get() == AvailabilityState::Draining
            && self.in_flight_write.borrow().is_none()
            && self.write_queue.is_empty()
        {
            self.close_transport();
        }
    }

    pub(super) fn maybe_post_write_loop(&self) {
        if self.write_state.get() == WriteState::Idle {
            self.write_state.set(WriteState::DoWrite);
            self.post_task(|s| s.pump_write_loop(OK));
        }
    }

    pub(super) fn do_write_loop(&self, mut result: i32) {
        loop {
            match self.write_state.get() {
                WriteState::Idle => return,
                WriteState::DoWrite => {
                    result = self.do_write();
                    if result == ERR_IO_PENDING {
                        return;
                    }
                }
                WriteState::DoWriteComplete => self.complete_socket_write(result),
            }
        }
    }

    pub(super) fn do_write(&self) -> i32 {
        if self.in_flight_write.borrow().is_none() {
            let Some(pending) = self.write_queue.dequeue() else {
                self.write_state.set(WriteState::Idle);
                return OK;
            };

            if pending.frame_type == FrameType::HEADERS {
                let stream = pending
                    .stream
                    .as_ref()
                    .expect("HEADERS write without a stream");
                self.activate_created_stream(stream);
                self.insert_activated_stream(stream);
                if self.stream_hi_water_mark.get() > LAST_STREAM_ID {
                    self.make_unavailable(ERR_HTTP2_PROTOCOL_ERROR);
                    self.start_going_away(LAST_STREAM_ID, ERR_HTTP2_PROTOCOL_ERROR);
                }
            }
            let in_flight_write = pending.frame_producer.produce_buffer();
            self.in_flight_write_frame_type.set(pending.frame_type);
            self.in_flight_write_frame_size
                .set(in_flight_write.get_remaining_size());
            self.in_flight_write.replace(Some(in_flight_write));
            self.in_flight_write_stream.replace(pending.stream);
        }
        self.write_state.set(WriteState::DoWriteComplete);
        let write_io_buffer = self.in_flight_buffer().get_io_buffer_for_remaining_data();
        self.conn()
            .write_async(write_io_buffer, self.io_callback(Session::pump_write_loop))
    }

    fn in_flight_buffer(&self) -> std::rc::Rc<crate::internal::net::spdy::Buffer> {
        self.in_flight_write
            .borrow()
            .clone()
            .expect("a write completed without a frame in flight")
    }

    pub(super) fn complete_socket_write(&self, result: i32) {
        if result == 0
            || result > 0 && result as usize > self.in_flight_buffer().get_remaining_size()
        {
            // The socket broke its contract. Go: io.ErrShortWrite.
            self.discard_in_flight_write();
            self.abort(ERR_UNEXPECTED);
            return;
        }
        self.do_write_complete(result);
    }

    /// An error releases the pending buffer and resumes the write loop
    /// before draining the session.
    pub(super) fn discard_in_flight_write(&self) {
        let in_flight_write = self.in_flight_write.borrow().clone();
        if let Some(in_flight_write) = in_flight_write {
            in_flight_write.discard();
        }
        self.clear_in_flight_write();
        self.write_state.set(WriteState::DoWrite);
    }

    fn clear_in_flight_write(&self) {
        self.in_flight_write.replace(None);
        self.in_flight_write_frame_type.set(FrameType::DATA);
        self.in_flight_write_frame_size.set(0);
        self.in_flight_write_stream.replace(None);
    }

    pub(super) fn do_write_complete(&self, result: i32) {
        if result < 0 {
            self.discard_in_flight_write();
            self.do_drain_session(result, "Write error");
            return;
        }

        if result > 0 {
            let in_flight_write = self.in_flight_buffer();
            in_flight_write.consume(result as usize);
            if in_flight_write.get_remaining_size() == 0 {
                let stream = self.in_flight_write_stream.borrow().clone();
                if let Some(stream) = stream {
                    stream.on_frame_write_complete(
                        self.in_flight_write_frame_type.get(),
                        self.in_flight_write_frame_size.get(),
                    );
                }
                self.clear_in_flight_write();
            }
        }

        self.write_state.set(WriteState::DoWrite);
    }

    /// No more streams may be created. Bound teardown if
    /// the peer stops reading before the last queued write completes.
    pub(super) fn on_drain(&self) {
        if let Some(timer) = self.check_ping_status_timer.take() {
            timer.cancel_task();
        }
        self.stream_send_unstall_queue.take();
        self.pending_create_stream_queues.take();
        if self.waiting_for_read.get() {
            self.waiting_for_read.set(false);
            self.conn().cancel_read_if_ready();
        }
        if self.pool().is_some() {
            let timer = self.runner.post_cancelable_delayed_task(
                self.bind_weak(|s| s.close_transport()),
                HUNG_INTERVAL,
            );
            self.drain_timer.replace(Some(timer));
        }
    }

    /// A broken socket contract has no Chromium counterpart. Nothing more is
    /// written, not even a GOAWAY.
    pub(super) fn abort(&self, err: NetError) {
        self.do_drain_session(err, "");
        self.write_queue.clear();
    }

    /// Detach the TLS socket while still on the network sequence. Only the
    /// underlying host Close may block behind another proxy.
    pub(super) fn close_transport(&self) {
        if self.transport_closed.replace(true) {
            return;
        }
        if let Some(timer) = self.drain_timer.take() {
            timer.cancel_task();
        }
        if let Some(pool) = self.pool() {
            pool.remove_unavailable_session(self);
        }
        self.conn().close();
    }
}
