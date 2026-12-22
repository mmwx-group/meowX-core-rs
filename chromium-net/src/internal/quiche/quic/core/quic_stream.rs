// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

/// Called when a stream has new data, a FIN or a reset for its decoder.
pub type OnDataAvailable = Rc<dyn Fn() -> Result<(), QuicError>>;

/// Stream exposes one IETF QUIC stream. HTTP/3 receives decoder and write
/// callbacks on the same network sequence as packet processing.
///
/// A handle keeps its session alive. The session drops its own references to
/// streams when the connection closes.
pub struct Stream {
    pub(super) weak_self: Weak<Stream>,
    pub(super) sequencer: RefCell<StreamSequencer>,
    pub(super) session: Rc<Session>,
    pub(super) priority: Cell<HttpStreamPriority>,
    pub(super) stream_bytes_read: Cell<u64>,
    pub(super) stream_error: Cell<ResetStreamError>,
    pub(super) id: u32,
    pub(super) connection_error: Cell<QuicErrorCode>,
    pub(super) flow_controller: FlowController,
    pub(super) send_buffer: RefCell<StreamSendBufferInlining>,
    pub(super) creation_time: Cell<TimeTicks>,
    pub(super) pending_duration: Cell<TimeDelta>,
    pub(super) typ: Cell<StreamType>,

    pub(super) read_side_closed: Cell<bool>,
    pub(super) write_side_closed: Cell<bool>,
    pub(super) write_side_data_recvd_state_notified: Cell<bool>,
    pub(super) fin_buffered: Cell<bool>,
    pub(super) fin_sent: Cell<bool>,
    pub(super) fin_outstanding: Cell<bool>,
    pub(super) fin_lost: Cell<bool>,
    pub(super) fin_received: Cell<bool>,
    pub(super) rst_sent: Cell<bool>,
    pub(super) rst_received: Cell<bool>,
    pub(super) stop_sending_sent: Cell<bool>,
    pub(super) is_static: Cell<bool>,
    pub(super) was_draining: Cell<bool>,

    /// QuicSpdyStream and the HTTP/3 static stream subtype.
    pub(super) ack_listener: RefCell<Option<Rc<dyn StreamAckListener>>>,
    pub(super) unacked_frame_headers_offsets: RefCell<IntervalSet>,
    pub(super) static_type: Cell<u64>,

    /// The write continuation and the stream handle.
    pub(super) direct_write: Cell<bool>,
    pub(super) on_data_available: RefCell<Option<OnDataAvailable>>,
    pub(super) proxy_handle: Cell<bool>,
    pub(super) handle_can_write: RefCell<Option<Rc<dyn Fn()>>>,
    pub(super) io: StreamIO,
}

/// The outbound only negotiates IETF QUIC. A missing peer limit defaults to zero.
/// This client leaves all three directional overrides unset.
pub(super) fn get_initial_stream_flow_control_window_to_send(session: &Session, stream_id: u32) -> u64 {
    let saved_config = session.saved_config.borrow();
    if !is_bidirectional_stream_id(stream_id) {
        return saved_config.get_initial_max_stream_data_bytes_unidirectional_to_send();
    }
    if is_outgoing_stream_id(stream_id) {
        return saved_config.get_initial_max_stream_data_bytes_outgoing_bidirectional_to_send();
    }
    saved_config.get_initial_max_stream_data_bytes_incoming_bidirectional_to_send()
}

pub(super) fn get_received_flow_control_window(session: &Session, stream_id: u32) -> u64 {
    let saved_config = session.saved_config.borrow();
    if !is_bidirectional_stream_id(stream_id) {
        if saved_config.has_received_initial_max_stream_data_bytes_unidirectional() {
            return saved_config.received_initial_max_stream_data_bytes_unidirectional();
        }
        return 0;
    }

    if is_outgoing_stream_id(stream_id) {
        if saved_config.has_received_initial_max_stream_data_bytes_outgoing_bidirectional() {
            return saved_config.received_initial_max_stream_data_bytes_outgoing_bidirectional();
        }
        return 0;
    }

    if saved_config.has_received_initial_max_stream_data_bytes_incoming_bidirectional() {
        return saved_config.received_initial_max_stream_data_bytes_incoming_bidirectional();
    }
    0
}

/// FlowController in quic_stream.cc. CRYPTO has a separate sequencer.
pub(super) fn stream_flow_controller(id: u32, session: &Session) -> FlowController {
    FlowController::new(
        session.weak_self.clone(),
        id,
        false,
        get_received_flow_control_window(session, id),
        get_initial_stream_flow_control_window_to_send(session, id),
        STREAM_RECEIVE_WINDOW_LIMIT,
        session.flow_controller.auto_tune_receive_window,
    )
}

fn close_error(code: QuicErrorCode, details: impl Into<Vec<u8>>, frame_type: u64) -> QuicError {
    new_connection_close_frame(code, 0, details, frame_type).into()
}

/// PendingStream and QuicStream use the same backing storage. Promotion
/// keeps the sequencer, flow controller and stream ID in place.
#[derive(Clone)]
pub(super) struct PendingStream(pub(super) Rc<Stream>);

impl std::ops::Deref for PendingStream {
    type Target = Rc<Stream>;
    fn deref(&self) -> &Rc<Stream> {
        &self.0
    }
}

impl PendingStream {
    pub(super) fn new(id: u32, session: &Session) -> PendingStream {
        let pending = Stream::allocate(id, session);
        pending.typ.set(get_stream_type(id, true));
        pending.creation_time.set(TimeTicks::now());
        PendingStream(pending)
    }

    fn check_flow_control(&self, frame_type: u64) -> Result<(), QuicError> {
        if self.flow_controller.flow_control_violation() || self.session.flow_controller.flow_control_violation() {
            return Err(close_error(
                Q_FLOW_CONTROL_RECEIVED_TOO_MUCH_DATA,
                "Flow control violation after increasing offset",
                frame_type,
            ));
        }
        Ok(())
    }

    pub(super) fn on_pending_stream_frame(&self, frame: &QuicFrame<'_>) -> Result<(), QuicError> {
        let frame_payload_size = frame.data.len() as u64;
        let is_stream_too_long =
            frame.offset > MAX_STREAM_LENGTH || MAX_STREAM_LENGTH - frame.offset < frame_payload_size;
        if is_stream_too_long {
            return Err(close_error(
                Q_STREAM_LENGTH_OVERFLOW,
                "Peer sends more data than allowed on this stream.",
                F_STREAM,
            ));
        }
        let close_offset = self.sequencer.borrow().close_offset;
        if frame.offset + frame_payload_size > close_offset {
            let details = format!(
                "Stream {} received data with offset: {}, which is beyond close offset: {}",
                self.id,
                frame.offset + frame_payload_size,
                close_offset
            );
            return Err(close_error(Q_STREAM_DATA_BEYOND_CLOSE_OFFSET, details, F_STREAM));
        }
        if frame.fin {
            self.fin_received.set(true);
        }
        self.stream_bytes_read.add(frame_payload_size);
        if frame_payload_size > 0 && self.maybe_increase_highest_received_offset(frame.offset + frame_payload_size) {
            self.check_flow_control(F_STREAM)?;
        }
        let (flushed, _) = self.sequencer.borrow_mut().on_stream_frame(frame)?;
        if flushed != 0 {
            self.add_bytes_consumed(flushed, TimeTicks::now());
        }
        Ok(())
    }

    pub(super) fn on_rst_stream_frame(&self, frame: &QuicFrame<'_>) -> Result<(), QuicError> {
        if frame.offset > MAX_STREAM_LENGTH {
            return Err(close_error(
                Q_STREAM_LENGTH_OVERFLOW,
                "Reset frame stream offset overflow.",
                F_RST_STREAM,
            ));
        }
        let close_offset = self.sequencer.borrow().close_offset;
        if close_offset != u64::MAX && frame.offset != close_offset {
            let details = format!(
                "Stream {} received new final offset: {}, which is different from close offset: {}",
                self.id, frame.offset, close_offset
            );
            return Err(close_error(Q_STREAM_MULTIPLE_OFFSET, details, F_RST_STREAM));
        }
        self.maybe_increase_highest_received_offset(frame.offset);
        self.check_flow_control(F_RST_STREAM)
    }

    pub(super) fn pending_mark_consumed(&self, num_bytes: u64) {
        if self.sequencer.borrow_mut().mark_consumed(num_bytes) {
            self.add_bytes_consumed(num_bytes, TimeTicks::now());
        }
    }

    pub(super) fn stop_reading(&self) {
        let flushed = self.sequencer.borrow_mut().stop_reading();
        self.add_bytes_consumed(flushed, TimeTicks::now());
    }
}

impl Stream {
    /// The fields that PendingStream and QuicStream have in common.
    fn allocate(id: u32, session: &Session) -> Rc<Stream> {
        let session = session.strong();
        Rc::new_cyclic(|weak_self: &Weak<Stream>| Stream {
            weak_self: weak_self.clone(),
            sequencer: RefCell::new(StreamSequencer::new()),
            priority: Cell::default(),
            stream_bytes_read: Cell::default(),
            stream_error: Cell::default(),
            id,
            connection_error: Cell::default(),
            flow_controller: stream_flow_controller(id, &session),
            session,
            send_buffer: RefCell::default(),
            creation_time: Cell::default(),
            pending_duration: Cell::default(),
            typ: Cell::default(),
            read_side_closed: Cell::default(),
            write_side_closed: Cell::default(),
            write_side_data_recvd_state_notified: Cell::default(),
            fin_buffered: Cell::default(),
            fin_sent: Cell::default(),
            fin_outstanding: Cell::default(),
            fin_lost: Cell::default(),
            fin_received: Cell::default(),
            rst_sent: Cell::default(),
            rst_received: Cell::default(),
            stop_sending_sent: Cell::default(),
            is_static: Cell::default(),
            was_draining: Cell::default(),
            ack_listener: RefCell::default(),
            unacked_frame_headers_offsets: RefCell::default(),
            static_type: Cell::default(),
            direct_write: Cell::default(),
            on_data_available: RefCell::default(),
            proxy_handle: Cell::default(),
            handle_can_write: RefCell::default(),
            io: StreamIO::default(),
        })
    }

    pub(super) fn strong(&self) -> Rc<Stream> {
        self.weak_self.upgrade().expect("a stream method runs on a live stream")
    }

    /// newStreamFromPending moves the pending sequencer and flow controller in
    /// place. The HTTP/3 stream decoder already holds this stream when the
    /// type is known.
    pub(super) fn from_pending(pending: &PendingStream, is_static: bool) -> Rc<Stream> {
        let st = pending.0.clone();
        st.initialize_stream(is_static, TimeTicks::now() - st.creation_time.get());
        st
    }

    pub(super) fn new(id: u32, session: &Session, is_static: bool) -> Rc<Stream> {
        let st = Stream::allocate(id, session);
        st.initialize_stream(is_static, TimeDelta::ZERO);
        st
    }

    fn initialize_stream(&self, is_static: bool, pending_duration: TimeDelta) {
        self.stream_error.set(no_reset_error());
        self.creation_time.set(TimeTicks::now());
        self.pending_duration.set(pending_duration);
        self.typ.set(get_stream_type(self.id, self.session.is_incoming_stream(self.id)));
        self.is_static.set(is_static);
        self.priority.set(HttpStreamPriority { urgency: DEFAULT_URGENCY, incremental: DEFAULT_INCREMENTAL });
        if self.typ.get() == StreamType::WriteUnidirectional {
            self.fin_received.set(true);
            self.close_read_side();
        } else if self.typ.get() == StreamType::ReadUnidirectional {
            self.fin_sent.set(true);
            self.close_write_side();
        }
        self.session.register_stream_priority(self.id, is_static, self.priority.get());
    }

    pub fn id(&self) -> u64 {
        self.id as u64
    }

    /// SetPriority updates the stream before invoking QuicSpdyStream's virtual
    /// hook. The control stream can reenter the transport.
    pub fn set_priority(
        &self,
        priority: HttpStreamPriority,
        maybe_send_priority_update_frame: Option<&dyn Fn(HttpStreamPriority) -> Result<(), QuicError>>,
    ) -> Result<(), QuicError> {
        self.priority.set(priority);

        let mut result = Ok(());
        if let Some(maybe_send_priority_update_frame) = maybe_send_priority_update_frame {
            result = maybe_send_priority_update_frame(priority);
        }

        self.session.update_stream_priority(self.id, priority);
        result
    }

    pub(super) fn destroy(&self) {
        self.session.unregister_stream_priority(self.id);
        self.release_transport_state();
    }

    pub(super) fn on_stream_frame(&self, f: &QuicFrame<'_>) -> Result<(), QuicError> {
        if f.fin && self.is_static.get() {
            return Err(close_error(Q_INVALID_STREAM_ID, "Attempt to close a static stream", F_STREAM));
        }
        if self.typ.get() == StreamType::WriteUnidirectional {
            return Err(close_error(
                Q_DATA_RECEIVED_ON_WRITE_UNIDIRECTIONAL_STREAM,
                "Data received on write unidirectional stream",
                F_STREAM,
            ));
        }
        let length = f.data.len() as u64;
        if f.offset > MAX_STREAM_LENGTH || MAX_STREAM_LENGTH - f.offset < length {
            let details = format!(
                "Peer sends more data than allowed on stream {}. frame: offset = {}, length = {}. {}",
                self.id,
                f.offset,
                length,
                self.sequencer.borrow().debug_string()
            );
            return Err(close_error(Q_STREAM_LENGTH_OVERFLOW, details, F_STREAM));
        }
        let end = f.offset + length;
        let close_offset = self.sequencer.borrow().close_offset;
        if end > close_offset {
            let details = format!(
                "Stream {} received data with offset: {}, which is beyond close offset: {}",
                self.id, end, close_offset
            );
            return Err(close_error(Q_STREAM_DATA_BEYOND_CLOSE_OFFSET, details, F_STREAM));
        }
        if f.fin && !self.fin_received.get() {
            self.fin_received.set(true);
            // Incoming unidirectional streams stay pending until their type is read.
            if self.fin_sent.get() {
                self.session.stream_draining(self);
            }
        }
        if self.read_side_closed.get() {
            return Ok(());
        }
        self.stream_bytes_read.add(length);
        if length > 0
            && self.maybe_increase_highest_received_offset(end)
            && (self.flow_controller.flow_control_violation()
                || self.session.flow_controller.flow_control_violation())
        {
            return Err(close_error(
                Q_FLOW_CONTROL_RECEIVED_TOO_MUCH_DATA,
                "Flow control violation after increasing offset",
                F_STREAM,
            ));
        }

        let (flushed, data_available) = self.sequencer.borrow_mut().on_stream_frame(f)?;
        let (ignore_read_data, is_closed) = {
            let sequencer = self.sequencer.borrow();
            (sequencer.ignore_read_data, sequencer.is_closed())
        };
        if ignore_read_data {
            if flushed != 0 {
                self.add_bytes_consumed(flushed, TimeTicks::now());
            }
            if is_closed {
                self.close_read_side();
            }
            return Ok(());
        }
        if data_available {
            return self.notify_data_available();
        }
        Ok(())
    }

    pub(super) fn on_stop_sending(&self, code: ResetStreamError) -> Result<(), QuicError> {
        if self.write_side_closed.get() && !self.is_waiting_for_acks() {
            return Ok(());
        }
        if self.is_static.get() {
            let details = if self.static_type.get() == 0 {
                "STOP_SENDING received for send control stream"
            } else {
                "STOP_SENDING received for QPACK send stream"
            };
            return Err(close_error(Q_HTTP_CLOSED_CRITICAL_STREAM, details, F_STOP_SENDING));
        }
        self.stream_error.set(code);
        let notify_close = self.read_side_closed.get() && !self.write_side_closed.get();
        self.maybe_send_rst_stream(code, true);
        self.session.check_error()?;
        self.maybe_finish();
        // QuicChromiumClientStream::OnClose notifies its handle only when
        // both directions have closed. If RESET_STREAM came first the
        // decoder needs another callback to complete pending header/body reads.
        if notify_close && self.write_side_closed.get() {
            return self.notify_data_available();
        }
        Ok(())
    }

    /// Both sides are closed and nothing awaits an acknowledgement.
    fn maybe_finish(&self) {
        if self.read_side_closed.get() && self.write_side_closed.get() && !self.is_waiting_for_acks() {
            self.session.maybe_close_zombie_stream(self.id);
        }
    }

    pub(super) fn on_stream_reset(&self, f: &QuicFrame<'_>) -> Result<(), QuicError> {
        if self.is_static.get() {
            let details = if self.static_type.get() == 0 {
                "RESET_STREAM received for receive control stream"
            } else {
                "RESET_STREAM received for QPACK receive stream"
            };
            return Err(close_error(Q_HTTP_CLOSED_CRITICAL_STREAM, details, F_RST_STREAM));
        }
        // QuicSpdyStream::OnStreamReset runs for every frame, before the
        // base class checks its final offset. A later STOP_SENDING may
        // repeat the read notification, but is not another reset frame.
        let s = &self.session;
        if let Some(app) = s.application() {
            app.on_stream_reset(&self.strong());
            s.check_error()?;
        }

        self.rst_received.set(true);
        if f.offset > MAX_STREAM_LENGTH {
            return Err(close_error(
                Q_STREAM_LENGTH_OVERFLOW,
                "Reset frame stream offset overflow.",
                F_RST_STREAM,
            ));
        }
        let close_offset = self.sequencer.borrow().close_offset;
        if close_offset != u64::MAX && close_offset != f.offset {
            let details = format!(
                "Stream {} received new final offset: {}, which is different from close offset: {}",
                self.id, f.offset, close_offset
            );
            return Err(close_error(Q_STREAM_MULTIPLE_OFFSET, details, F_RST_STREAM));
        }
        self.maybe_increase_highest_received_offset(f.offset);
        if self.flow_controller.flow_control_violation() || s.flow_controller.flow_control_violation() {
            return Err(close_error(
                Q_FLOW_CONTROL_RECEIVED_TOO_MUCH_DATA,
                "Flow control violation after increasing offset",
                F_RST_STREAM,
            ));
        }

        self.stream_error.set(f.reset_stream_error());
        *self.io.read_err.borrow_mut() = Some(StreamError { id: self.id(), code: f.value, remote: true }.into());
        self.close_read_side();
        s.check_error()?;
        self.notify_data_available()
    }

    pub(super) fn on_connection_closed(&self) {
        if !self.read_side_closed.get() || !self.write_side_closed.get() {
            let err = self.session.err.borrow().clone();
            if let Some(frame) = err.as_ref().and_then(QuicError::connection) {
                if frame.internal != Q_NO_ERROR {
                    self.stream_error.set(reset_error_from_internal(R_STREAM_CONNECTION_ERROR));
                    self.connection_error.set(frame.internal);
                }
            }
            if !self.write_side_closed.get() {
                *self.io.write_err.borrow_mut() = err.clone();
            }
            // A FIN whose payload is still buffered cannot become a
            // successful EOF when the connection discards that payload.
            if !self.read_side_closed.get()
                && (!self.fin_received.get() || !self.sequencer.borrow().is_closed())
            {
                *self.io.read_err.borrow_mut() = err;
            }
            self.close_write_side();
            self.close_read_side();
        }
        self.session.maybe_close_zombie_stream(self.id);
    }

    /// Callers may retain a handle after the connection is gone. Drop the
    /// buffers and the callbacks that lead back to the owner of the handle.
    pub(super) fn release_transport_state(&self) {
        if !self.write_side_closed.replace(true) {
            *self.io.write_err.borrow_mut() = self.session.err.borrow().clone();
        }
        if !self.read_side_closed.replace(true) {
            *self.io.read_err.borrow_mut() = self.session.err.borrow().clone();
        }
        self.io.pending_consumed.set(0);
        self.sequencer.borrow_mut().release_buffer();
        self.send_buffer.take();
        self.unacked_frame_headers_offsets.take();
        let callbacks = (self.ack_listener.take(), self.on_data_available.take(), self.handle_can_write.take());
        drop(callbacks);
        self.direct_write.set(false);
        self.fin_outstanding.set(false);
        self.fin_lost.set(false);
    }

    /// s.streamMap[st.id] == st
    fn is_active(&self) -> bool {
        self.session.stream(self.id).is_some_and(|st| std::ptr::eq(&*st, self))
    }

    pub(super) fn reset_stream_with_error(&self, code: ResetStreamError) {
        let s = &self.session;
        if !self.is_active() {
            return;
        }
        self.stream_error.set(code);
        let flusher = s.scoped_stream_flusher();
        self.maybe_send_stop_sending(code);
        self.maybe_send_rst_stream(code, false);
        self.maybe_finish();
        s.signal();
        drop(flusher);
    }

    pub(super) fn reset_write_side(&self, code: ResetStreamError) {
        self.stream_error.set(code);
        self.maybe_send_rst_stream(code, false);
        self.maybe_finish();
    }

    pub(super) fn send_stop_sending(&self, code: ResetStreamError) {
        self.stream_error.set(code);
        self.maybe_send_stop_sending(code);
        self.maybe_finish();
    }

    pub(super) fn cancel_read_side(&self, code: u64) {
        *self.io.read_err.borrow_mut() = Some(StreamError { id: self.id(), code, remote: false }.into());
        self.close_read_side();
    }

    pub(super) fn is_stream_frame_outstanding(&self, offset: u64, data_length: u64, fin: bool) -> bool {
        self.send_buffer.borrow().is_stream_data_outstanding(offset, data_length)
            || (fin && self.fin_outstanding.get())
    }

    pub(super) fn close_read_side(&self) {
        if self.read_side_closed.get() {
            return;
        }
        self.read_side_closed.set(true);
        self.io.pending_consumed.set(0);
        self.sequencer.borrow_mut().release_buffer();
        if self.write_side_closed.get() {
            self.session.on_stream_closed(self.id);
            self.on_close();
        }
    }

    pub(super) fn close_write_side(&self) {
        if self.write_side_closed.get() {
            return;
        }
        self.write_side_closed.set(true);
        if self.read_side_closed.get() {
            self.session.on_stream_closed(self.id);
            self.on_close();
        }
    }

    fn maybe_send_stop_sending(&self, code: ResetStreamError) {
        if self.stop_sending_sent.get() {
            return;
        }
        self.session.maybe_send_stop_sending_frame(self.id, code);
        self.stop_sending_sent.set(true);
        if !self.read_side_closed.get() {
            self.cancel_read_side(code.ietf_application_code);
        }
    }

    fn maybe_send_rst_stream(&self, code: ResetStreamError, remote: bool) {
        if self.rst_sent.get() {
            return;
        }
        let s = &self.session;
        // Bundling QPACK instructions can flush queued writes. Stop writes
        // before fixing RESET_STREAM's final size.
        self.rst_sent.set(true);
        if !s.has_error() {
            let err = StreamError { id: self.id(), code: code.ietf_application_code, remote };
            *self.io.write_err.borrow_mut() = Some(err.into());
        }
        self.direct_write.set(false);
        let bytes_written = self.send_buffer.borrow().stream_bytes_written;
        s.maybe_send_rst_stream_frame(self.id, code, bytes_written);
        self.close_write_side();
        s.signal();
    }

    fn on_close(&self) {
        if !self.fin_sent.get() && !self.rst_sent.get() {
            self.maybe_send_rst_stream(reset_error_from_internal(R_RST_ACKNOWLEDGEMENT), false);
            self.session.maybe_close_zombie_stream(self.id);
        }
        if self.flow_controller.flow_control_violation() || self.session.flow_controller.flow_control_violation() {
            return;
        }
        let bytes_to_consume =
            self.flow_controller.highest_received_byte_offset.get() - self.flow_controller.bytes_consumed.get();
        self.add_bytes_consumed(bytes_to_consume, TimeTicks::now());
    }

    pub(super) fn on_window_update_frame(&self, frame: &QuicFrame<'_>) -> Result<(), QuicError> {
        if self.typ.get() == StreamType::ReadUnidirectional {
            return Err(close_error(
                Q_WINDOW_UPDATE_RECEIVED_ON_READ_UNIDIRECTIONAL_STREAM,
                "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream.",
                frame.typ,
            ));
        }
        if self.flow_controller.update_send_window_offset(frame.offset) {
            self.session.mark_connection_level_write_blocked(self.id);
        }
        Ok(())
    }

    fn maybe_increase_highest_received_offset(&self, new_offset: u64) -> bool {
        let increment = new_offset.wrapping_sub(self.flow_controller.highest_received_byte_offset.get());
        if !self.flow_controller.update_highest_received_offset(new_offset) {
            return false;
        }
        let connection_flow_controller = &self.session.flow_controller;
        connection_flow_controller.update_highest_received_offset(
            connection_flow_controller.highest_received_byte_offset.get().wrapping_add(increment),
        );
        true
    }

    pub(super) fn add_bytes_consumed(&self, n: u64, now: TimeTicks) {
        if !self.read_side_closed.get() {
            self.flow_controller.add_bytes_consumed(n, now);
        }
        self.session.flow_controller.add_bytes_consumed(n, now);
    }

    pub(super) fn maybe_config_send_window_offset(&self, offset: u64, rejected: bool) -> Result<(), QuicError> {
        let send_window_offset = self.flow_controller.send_window_offset.get();
        let bytes_sent = self.flow_controller.bytes_sent.get();
        if offset < send_window_offset {
            if rejected && offset < bytes_sent {
                let details = format!(
                    "Server rejected 0-RTT, aborting because new stream max data {} for stream {} is less than currently used: {}",
                    offset, self.id, bytes_sent
                );
                return Err(close_error(Q_ZERO_RTT_UNRETRANSMITTABLE, details, 0));
            }
            return Err(zero_rtt_limit_reduced(
                rejected,
                &format!("new stream max data {offset} decreases current limit: {send_window_offset}"),
            ));
        }
        if self.flow_controller.update_send_window_offset(offset) {
            self.session.mark_connection_level_write_blocked(self.id);
        }
        Ok(())
    }

    pub(super) fn on_stream_frame_acked(
        &self,
        offset: u64,
        data_length: u64,
        fin_acked: bool,
        ack_delay_time: TimeDelta,
        receive_timestamp: TimeTicks,
        newly_acked_length: &mut u64,
        is_retransmission: bool,
    ) -> bool {
        let s = &self.session;
        let (acked, ok) = self.send_buffer.borrow_mut().on_stream_data_acked(offset, data_length);
        *newly_acked_length = acked;
        if !ok {
            let frame_type = s.framer.current_frame_type.get();
            s.fail(close_error(Q_INTERNAL_ERROR, "Trying to ack unsent data.", frame_type), false);
            return false;
        }
        if !self.fin_sent.get() && fin_acked {
            let frame_type = s.framer.current_frame_type.get();
            s.fail(close_error(Q_INTERNAL_ERROR, "Trying to ack unsent fin.", frame_type), false);
            return false;
        }
        let new_data_acked = acked > 0 || (fin_acked && self.fin_outstanding.get());
        if fin_acked {
            self.fin_outstanding.set(false);
            self.fin_lost.set(false);
        }
        if !self.is_waiting_for_acks()
            && self.write_side_closed.get()
            && !self.write_side_data_recvd_state_notified.get()
        {
            // The client has no WebTransport visitor or RESET_STREAM_AT.
            self.write_side_data_recvd_state_notified.set(true);
        }
        if new_data_acked && self.typ.get() == StreamType::Bidirectional {
            self.on_new_data_acked(offset, data_length, acked, receive_timestamp, ack_delay_time, is_retransmission);
        }
        self.maybe_finish();
        new_data_acked
    }

    pub(super) fn on_stream_frame_retransmitted(&self, offset: u64, data_length: u64, fin_retransmitted: bool) {
        self.send_buffer.borrow_mut().on_stream_data_retransmitted(offset, data_length);
        if fin_retransmitted {
            self.fin_lost.set(false);
        }
        if self.typ.get() == StreamType::Bidirectional {
            self.on_spdy_stream_frame_retransmitted(offset, data_length);
        }
    }

    pub(super) fn on_stream_frame_lost(&self, f: &FrameRecord) {
        if f.length > 0 {
            self.send_buffer.borrow_mut().on_stream_data_lost(f.offset, f.length);
        }
        if f.fin && self.fin_outstanding.get() {
            self.fin_lost.set(true);
        }
    }

    pub(super) fn has_received_final_offset(&self) -> bool {
        self.fin_received.get() || self.rst_received.get()
    }

    pub(super) fn is_zombie(&self) -> bool {
        self.read_side_closed.get() && self.write_side_closed.get() && self.is_waiting_for_acks()
    }

    pub(super) fn is_waiting_for_acks(&self) -> bool {
        (!self.rst_sent.get() || self.stream_error.get().ok())
            && (self.send_buffer.borrow().stream_bytes_outstanding > 0 || self.fin_outstanding.get())
    }

    pub(super) fn on_stream_created_from_pending_stream(&self) -> Result<(), QuicError> {
        // PendingStream already processed the type frame, including its FIN.
        // Only a later QuicStream::OnStreamFrame applies the static FIN check.
        let available = self.sequencer.borrow_mut().set_unblocked();
        if available {
            return self.notify_data_available();
        }
        Ok(())
    }
}
