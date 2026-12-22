// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).
// The methods of the handle that implement spdy.QUICClientStream are in this file
// too, because Rust has one block for them.

use std::net::SocketAddr;

use super::*;
use crate::internal::net::base::{
    CompletionOnceCallback, IOBuffer, ERR_ABORTED, ERR_INVALID_ARGUMENT, ERR_IO_PENDING, ERR_QUIC_PROTOCOL_ERROR, OK,
};
use crate::internal::net::spdy::{self, HeadersCallback, Priority};
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::quic::core::{http as qh, HttpStreamPriority, QuicError};

impl spdy::QUICClientStream for Stream {
    fn is_open(&self) -> bool {
        self.attached.get()
    }

    fn has_bytes_to_read(&self) -> bool {
        self.attached.get() && self.h3().has_bytes_to_read()
    }

    fn read_initial_headers(&self, callback: HeadersCallback) -> (Option<HttpHeaderBlock>, i32) {
        if !self.attached.get() {
            return (None, self.handle_err.get());
        }
        if self.session.err.get() != OK {
            return (None, self.session.err.get());
        }
        let (response, rv) = self.deliver_early_hints();
        if rv != ERR_IO_PENDING {
            return (response, rv);
        }
        let (response, rv) = self.deliver_initial_headers();
        if rv != ERR_IO_PENDING {
            return (response, rv);
        }
        self.read_headers_callback.replace(Some(callback));
        (None, ERR_IO_PENDING)
    }

    /// The proxy never calls ReadTrailingHeaders. FIN alone does not complete
    /// a read when trailing headers are still undelivered.
    fn read_body(&self, buffer: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.is_done_reading() {
            return 0;
        }
        if !self.attached.get() {
            return self.handle_err.get();
        }
        if self.raw.read_state().reset {
            return 0;
        }
        if self.session.err.get() != OK {
            return self.session.err.get();
        }
        if buffer.is_empty() {
            return 0;
        }
        let rv = self.read(&buffer);
        if rv != ERR_IO_PENDING {
            return rv;
        }
        self.read_body_callback.replace(Some(callback));
        self.read_body_buffer.replace(buffer);
        ERR_IO_PENDING
    }

    fn cancel_read_body(&self) {
        self.clear_read_body();
    }

    /// WriteHeaders returns zero on a detached handle. The proxy reads the
    /// saved error through ReadInitialHeaders after DoSendRequestComplete.
    fn write_headers(&self, headers: HttpHeaderBlock, fin: bool) -> i32 {
        if !self.attached.get() {
            return OK;
        }
        if self.session.err.get() != OK {
            return self.session.err.get();
        }
        let mut rv = OK;
        if self.write_headers_impl(&headers, fin).is_err() {
            rv = ERR_QUIC_PROTOCOL_ERROR;
            self.reset(rv, qh::STREAM_CANCELLED);
        }
        let rv = self.handle_io_complete(rv);
        self.session.finish_callbacks();
        rv
    }

    fn write_stream_data(&self, data: IOBuffer, fin: bool, callback: CompletionOnceCallback) -> i32 {
        if !self.attached.get() {
            return self.handle_err.get();
        }
        if self.session.err.get() != OK {
            return self.session.err.get();
        }
        if self.write_closed.get() {
            return ERR_ABORTED;
        }
        if data.is_empty() && !fin {
            return OK;
        }
        match data.with(|data| self.write_stream_data_impl(data, fin)) {
            Err(_) => return ERR_QUIC_PROTOCOL_ERROR,
            Ok(true) => return self.handle_io_complete(OK),
            Ok(false) => {}
        }
        self.write_callback.replace(Some(callback));
        ERR_IO_PENDING
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.raw.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.raw.remote_addr()
    }

    fn set_priority(&self, priority: Priority) -> i32 {
        if !priority.valid() {
            return ERR_INVALID_ARGUMENT;
        }
        let attached = self.attached.get();
        let rv = self.handle_set_priority(HttpStreamPriority {
            urgency: i32::from(priority.quic_priority()),
            incremental: spdy::DEFAULT_PRIORITY_INCREMENTAL,
        });
        if attached {
            self.session.finish_callbacks();
        }
        rv
    }

    /// Disconnect drops callbacks even when OnError has already posted a task.
    fn close(&self) {
        let callbacks = (self.read_headers_callback.take(), self.write_callback.take());
        self.clear_read_body();
        if self.attached.get() {
            self.reset(ERR_ABORTED, qh::STREAM_CANCELLED);
            self.session.finish_callbacks();
        }
        drop(callbacks);
    }

    fn close_write(&self) -> i32 {
        if !self.attached.get() {
            return self.handle_err.get();
        }
        if self.write_closed.get() {
            return OK;
        }
        if self.raw.close_write().is_err() {
            return ERR_QUIC_PROTOCOL_ERROR;
        }
        self.write_closed.set(true);
        if self.read_eof.get() && self.raw.read_state().reset {
            self.on_close();
        }
        OK
    }
}

impl Stream {
    /// A refused Fast Open read returns its borrowed buffer to the relay.
    /// The owner can disconnect from the read callback, leaving writes intact
    /// until then.
    fn clear_read_body(&self) {
        let callback = self.read_body_callback.take();
        let buffer = self.read_body_buffer.take();
        drop((callback, buffer));
    }

    pub(super) fn on_transport_data_available(&self) -> Result<(), QuicError> {
        let s = &self.session;
        s.check_error()?;
        if self.stream_closed.get() {
            return Ok(());
        }
        self.process_read();
        s.receive_stream_error()
    }
}
