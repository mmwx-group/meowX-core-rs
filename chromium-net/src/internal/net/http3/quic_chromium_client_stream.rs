// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{
    CompletionOnceCallback, IOBuffer, NetError, ERR_CONNECTION_CLOSED, ERR_INVALID_RESPONSE, ERR_IO_PENDING, ERR_QUIC_PROTOCOL_ERROR, OK,
};
use crate::internal::net::spdy::HeadersCallback;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::quic::core::qpack::QuicHeaderList;
use crate::internal::quiche::quic::core::{self as quic_core, http as qh, HttpStreamPriority, QuicError};

/// QuicChromiumClientStream and its Handle. A handle may detach while the
/// stream continues to process QPACK. Both live in the same allocation, as in
/// Go. Only the fields queried by the proxy client survive detachment.
///
/// The proxy client sees the handle as `spdy::QUICClientStream`.
pub struct Stream {
    weak_self: Weak<Stream>,
    pub(super) session: Rc<Session>,
    pub(super) raw: Rc<quic_core::Stream>,
    /// Tests replace it.
    pub(super) h3: RefCell<Rc<qh::SpdyStream>>,

    pub(super) initial_headers_arrived: Cell<bool>,
    pub(super) headers_delivered: Cell<bool>,
    pub(super) write_closed: Cell<bool>,
    pub(super) read_eof: Cell<bool>,
    pub(super) stream_closed: Cell<bool>,
    pub(super) initial_headers: RefCell<Option<HttpHeaderBlock>>,
    pub(super) trailers: RefCell<Option<HttpHeaderBlock>>,
    pub(super) early_hints: RefCell<VecDeque<HttpHeaderBlock>>,

    // QuicChromiumClientStream::Handle.
    /// The live reference `Handle::stream_`, cleared at Handle::OnError.
    pub(super) attached: Cell<bool>,
    pub(super) read_headers_callback: RefCell<Option<HeadersCallback>>,
    pub(super) read_body_callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) read_body_buffer: RefCell<IOBuffer>,
    pub(super) write_callback: RefCell<Option<CompletionOnceCallback>>,
    done_reading: Cell<bool>,
    clean_fin: Cell<bool>,
    pub(super) handle_err: Cell<NetError>,
}

/// QuicChromiumClientStream::Handle.
impl Stream {
    fn on_early_hints_available(&self) {
        let callback = self.read_headers_callback.take();
        let Some(callback) = callback else {
            return;
        };
        let (headers, rv) = self.deliver_early_hints();
        callback(headers, rv);
    }

    fn on_initial_headers_available(&self) {
        let callback = self.read_headers_callback.take();
        let Some(callback) = callback else {
            return;
        };
        let (headers, rv) = self.deliver_initial_headers();
        callback(headers, rv);
    }

    pub(super) fn on_data_available(&self) {
        if self.read_body_callback.borrow().is_none() {
            return;
        }
        let buffer = self.read_body_buffer.borrow().clone();
        let rv = self.read(&buffer);
        if rv == ERR_IO_PENDING {
            return;
        }
        drop(self.read_body_buffer.take());
        let callback = self.read_body_callback.take();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    fn on_can_write(&self) {
        if !self.attached.get() {
            return;
        }
        let callback = self.write_callback.take();
        if let Some(callback) = callback {
            callback(OK);
        }
    }

    fn handle_on_close(&self) {
        if self.handle_err.get() == OK {
            // The cause of a transport error stays with the session.
            let err = if self.raw.has_clean_fin() { ERR_CONNECTION_CLOSED } else { ERR_QUIC_PROTOCOL_ERROR };
            self.handle_err.set(err);
        }
        self.handle_on_error(self.handle_err.get());
    }

    fn handle_on_error(&self, err: NetError) {
        self.handle_err.set(err);
        self.save_state();
        self.attached.set(false);
        // A packet flusher can close the stream on its caller's stack.
        let h = self.strong();
        self.session.runner.post_task(Box::new(move || h.invoke_callbacks_on_close()));
    }

    pub(super) fn invoke_callbacks_on_close(&self) {
        drop(self.read_body_buffer.take());
        // Each callback may disconnect the socket and clear the remaining ones.
        let callback = self.read_headers_callback.take();
        if let Some(callback) = callback {
            callback(None, self.handle_err.get());
        }
        let callback = self.read_body_callback.take();
        if let Some(callback) = callback {
            callback(self.handle_err.get());
        }
        let callback = self.write_callback.take();
        if let Some(callback) = callback {
            callback(self.handle_err.get());
        }
    }

    pub(super) fn handle_set_priority(&self, priority: HttpStreamPriority) -> i32 {
        if self.attached.get() {
            let h3 = self.h3();
            let send = |priority| h3.maybe_send_priority_update_frame(priority);
            if self.raw.set_priority(priority, Some(&send)).is_err() {
                self.reset(ERR_QUIC_PROTOCOL_ERROR, qh::STREAM_CANCELLED);
                return ERR_QUIC_PROTOCOL_ERROR;
            }
        }
        OK
    }

    pub(super) fn reset(&self, err: NetError, code: u64) {
        if self.attached.get() {
            self.h3().reset_with_error(code);
            self.on_error(err);
            self.on_close();
        }
    }

    pub(super) fn is_done_reading(&self) -> bool {
        if !self.attached.get() {
            return self.done_reading.get();
        }
        self.h3().is_done_reading()
    }

    fn save_state(&self) {
        self.clean_fin.set(self.raw.has_clean_fin());
        self.done_reading.set(self.h3().is_done_reading());
    }

    /// An error raised during a synchronous write can detach the handle.
    /// A clean close after both FINs still preserves the accepted write.
    pub(super) fn handle_io_complete(&self, rv: i32) -> i32 {
        if rv != OK || self.attached.get() {
            return rv;
        }
        if self.clean_fin.get() {
            return rv;
        }
        self.handle_err.get()
    }
}

impl Stream {
    pub(super) fn new(s: &Rc<Session>, raw: Rc<quic_core::Stream>) -> Rc<Stream> {
        let st = Rc::new_cyclic(|weak_self: &Weak<Stream>| Stream {
            weak_self: weak_self.clone(),
            session: s.clone(),
            h3: RefCell::new(qh::SpdyStream::new(&s.h3, raw.id(), raw.clone(), weak_self.clone())),
            raw,
            initial_headers_arrived: Cell::default(),
            headers_delivered: Cell::default(),
            write_closed: Cell::default(),
            read_eof: Cell::default(),
            stream_closed: Cell::default(),
            initial_headers: RefCell::default(),
            trailers: RefCell::default(),
            early_hints: RefCell::default(),
            attached: Cell::default(),
            read_headers_callback: RefCell::default(),
            read_body_callback: RefCell::default(),
            read_body_buffer: RefCell::default(),
            write_callback: RefCell::default(),
            done_reading: Cell::default(),
            clean_fin: Cell::default(),
            handle_err: Cell::new(OK),
        });
        let (reader, writer) = (st.weak_self.clone(), st.weak_self.clone());
        st.raw.attach_proxy_handle(
            Rc::new(move || reader.upgrade().map_or(Ok(()), |st| st.on_transport_data_available())),
            Rc::new(move || {
                if let Some(st) = writer.upgrade() {
                    st.on_can_write();
                }
            }),
        );
        st
    }

    fn strong(&self) -> Rc<Stream> {
        self.weak_self.upgrade().expect("QUIC stream used after it was dropped")
    }

    pub(super) fn h3(&self) -> Rc<qh::SpdyStream> {
        self.h3.borrow().clone()
    }

    /// Posts a notification for the handle, which finds the stream again.
    fn post_task(&self, task: fn(&Stream)) {
        let st = self.strong();
        self.session.runner.post_task(Box::new(move || task(&st)));
    }

    /// QuicChromiumClientStream::OnClose. A normal FIN
    /// leaves the proxy handle attached because it never calls OnFinRead.
    /// A reset closing both halves or a session shutdown ends the stream.
    pub(super) fn on_close(&self) {
        if self.attached.get() {
            self.handle_on_close();
        }
        self.stream_closed.set(true);
        self.h3().close_read_side();
        self.h3().on_close();
        let active = self.session.active.borrow_mut().remove(&self.raw.id());
        drop(active);
        self.early_hints.take();
        self.initial_headers.take();
        self.trailers.take();
    }

    pub(super) fn write_headers_impl(&self, headers: &HttpHeaderBlock, fin: bool) -> Result<(), QuicError> {
        if !self.session.conn.one_rtt_keys_available() && !headers.contains(b":method") {
            panic!("missing :method in 0-RTT request");
        }

        self.h3().write_headers(&*self.raw, headers, fin)?;
        self.write_closed.set(fin);
        Ok(())
    }

    pub(super) fn write_stream_data_impl(&self, data: &[u8], fin: bool) -> Result<bool, QuicError> {
        self.h3().write_or_buffer_body(&*self.raw, data, fin)?;
        Ok(self.raw.handle_buffered_data_bytes() == 0)
    }

    pub(super) fn create_handle(&self) {
        if self.attached.replace(true) {
            panic!("QUIC stream already has a handle");
        }
        self.save_state();
        if self.initial_headers_arrived.get() {
            self.on_initial_headers_available();
        }
    }

    pub(super) fn on_error(&self, err: NetError) {
        if self.attached.get() {
            self.handle_on_error(err);
        }
    }

    pub(super) fn read(&self, buffer: &IOBuffer) -> i32 {
        let h3 = self.h3();
        if h3.is_done_reading() {
            return 0;
        }

        // If a reset has arrived, the sequencer has already discarded its queue.
        // The transport callback releases borrowed views before publishing EOF.
        if !h3.has_bytes_to_read() || self.raw.read_state().reset {
            return ERR_IO_PENDING;
        }
        let n = buffer.with_mut(|buffer| h3.readv(&mut [buffer]));
        if n == 0 {
            // The connection released the buffer. OnClose completes the read.
            return ERR_IO_PENDING;
        }
        // MarkConsumed can close the sequencer during Readv.
        if !h3.has_bytes_to_read() && self.raw.read_state().fin_received && !self.read_eof.get() {
            self.process_read();
        }
        n as i32
    }

    pub(super) fn notify_handle_of_initial_headers_available(&self) {
        if !self.attached.get() {
            return;
        }
        if !self.headers_delivered.get() {
            self.on_initial_headers_available();
        }
    }

    fn notify_handle_of_trailing_headers_available(&self) {
        if !self.attached.get() {
            return;
        }
        if !self.h3().trailers_decompressed() {
            return;
        }
        if !self.headers_delivered.get() {
            return;
        }

        self.post_task(Stream::notify_handle_of_data_available);
        // QuicProxyClientSocket never calls ReadTrailingHeaders. There is
        // no header callback to run and the trailers remain unconsumed.
    }

    fn notify_handle_of_data_available(&self) {
        if self.attached.get() {
            self.on_data_available();
        }
    }

    /// For the proxy a non-negative frame length is success. It does not use
    /// that byte count, so deliver the header block and the error directly.
    pub(super) fn deliver_early_hints(&self) -> (Option<HttpHeaderBlock>, i32) {
        match self.early_hints.borrow_mut().pop_front() {
            Some(hints) => (Some(hints), OK),
            None => (None, ERR_IO_PENDING),
        }
    }

    pub(super) fn deliver_initial_headers(&self) -> (Option<HttpHeaderBlock>, i32) {
        if !self.initial_headers_arrived.get() {
            return (None, ERR_IO_PENDING);
        }
        self.headers_delivered.set(true);
        if self.initial_headers.borrow().as_ref().map_or(0, HttpHeaderBlock::len) == 0 {
            return (None, ERR_INVALID_RESPONSE);
        }

        // OnBodyAvailable may have run before the header callback was installed.
        qh::StreamVisitor::on_body_available(self);

        (self.initial_headers.take(), OK)
    }

    pub(super) fn process_read(&self) {
        if self.raw.read_state().reset {
            // A reset interrupts even a decoder blocked on QPACK.
            let result = self.raw.peek_region(self.h3().sequencer_offset()).map(drop);
            self.handle_read_result(result);
            return;
        }
        self.handle_read_result(self.h3().on_data_available());
    }

    /// QuicSpdyStream::CloseReadSide follows the base stream. A later
    /// STOP_SENDING can complete OnClose without a new QPACK cancellation.
    pub(super) fn on_read_side_closed(&self) {
        self.h3().close_read_side();
        self.read_eof.set(true);
        if self.write_closed.get() || self.raw.write_side_closed() {
            self.on_close();
        }
    }

    pub(super) fn handle_read_result(&self, result: Result<(), QuicError>) {
        if self.stream_closed.get() || self.session.err.get() != OK || self.session.h3.err().is_some() {
            return;
        }
        if self.h3().reset_code.get() != 0 {
            self.on_close();
            return;
        }
        match result {
            Ok(()) => {}
            Err(QuicError::Eof) => self.read_eof.set(true),
            Err(QuicError::Stream(reset)) if reset.remote => self.on_read_side_closed(),
            Err(_) => self.reset(ERR_QUIC_PROTOCOL_ERROR, qh::STREAM_CANCELLED),
        }
    }
}

impl qh::StreamVisitor for Stream {
    fn on_initial_headers_complete(&self, header_list: QuicHeaderList, frame_len: u64) {
        let h3 = self.h3();
        // The base method returns void. Even if it reset the stream, Chromium
        // continues to check the header block and parse the status code.
        h3.on_initial_headers_complete(&header_list, frame_len);

        let mut header_block = HttpHeaderBlock::new();
        let mut length = -1;
        if !qh::copy_and_validate_headers(&header_list, &mut length, &mut header_block) {
            h3.consume_header_list();
            h3.on_invalid_headers();
            return;
        }

        let Some(response_code) = qh::parse_header_status_code(&header_block) else {
            h3.on_invalid_headers();
            return;
        };
        if response_code == 101 {
            h3.on_invalid_headers();
            return;
        }

        if (100..200).contains(&response_code) {
            h3.set_headers_decompressed(false);
            h3.consume_header_list();
            if response_code == 103 {
                self.early_hints.borrow_mut().push_back(header_block);
                if self.attached.get() && h3.reset_code.get() == 0 {
                    self.on_early_hints_available();
                }
            }
            return;
        }

        h3.consume_header_list();
        self.initial_headers_arrived.set(true);
        self.initial_headers.replace(Some(header_block));
        if self.attached.get() && h3.reset_code.get() == 0 {
            self.post_task(Stream::notify_handle_of_initial_headers_available);
        }
    }

    fn on_trailing_headers_complete(&self, trailers: HttpHeaderBlock, _: u64) {
        self.trailers.replace(Some(trailers));
        if self.attached.get() && self.h3().reset_code.get() == 0 {
            self.post_task(Stream::notify_handle_of_trailing_headers_available);
        }
    }

    fn on_body_available(&self) {
        let h3 = self.h3();
        if !h3.finished_reading_headers() || !self.headers_delivered.get() {
            return;
        }
        if !h3.has_bytes_to_read() && !h3.finished_reading_trailers(self.raw.read_state().fin_received) {
            return;
        }
        if self.attached.get() && h3.reset_code.get() == 0 {
            self.post_task(Stream::notify_handle_of_data_available);
        }
    }

    /// QPACK can resume the stream from within its encoder-stream callback.
    /// OnHeadersDecoded already ran OnDataAvailable on this sequence.
    fn on_headers_unblocked(&self, result: Result<(), QuicError>) {
        self.handle_read_result(result);
    }
}
