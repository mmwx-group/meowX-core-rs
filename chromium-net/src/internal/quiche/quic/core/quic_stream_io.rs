// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of internal/quiche/quic/core/quic_stream_io.go (naiveproxy-go e610e492).
//
// I/O and decoder bindings for QuicStream and QuicStreamSequencer.

use std::cell::{Cell, Ref, RefCell};
use std::net::SocketAddr;

use super::*;
use crate::internal::base::TimeTicks;

#[derive(Default)]
pub(super) struct StreamIO {
    pub(super) read_err: RefCell<Option<QuicError>>,
    pub(super) write_err: RefCell<Option<QuicError>>,
    pub(super) handle_err: RefCell<Option<QuicError>>,
    pub(super) pending_consumed: Cell<u64>,
}

/// StreamReadState keeps the arrival of FIN and consumption of its final
/// offset distinct. The decoder observes both at once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamReadState {
    pub sequencer_closed: bool,
    pub fin_received: bool,
    /// RESET_STREAM or a local read cancellation
    pub reset: bool,
}

impl Stream {
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.session.local_addr()
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.session.remote_addr()
    }

    /// GetReadableRegion borrows one span for the synchronous control and
    /// QPACK decoders. They return its processed prefix through MarkConsumed,
    /// after they release the borrow.
    pub fn get_readable_region(&self) -> Ref<'_, [u8]> {
        let sequencer = self.sequencer.borrow();
        if self.session.has_error() || self.read_side_closed.get() || sequencer.ignore_read_data {
            return Ref::map(sequencer, |_| &[][..]);
        }
        let iov = Ref::map(sequencer, StreamSequencer::get_readable_region);
        self.io.pending_consumed.set(max_bytes(self.io.pending_consumed.get(), iov.len() as u64));
        iov
    }

    /// PeekRegion is QuicStreamSequencer::PeekRegion for an HTTP/3 decoder.
    /// Like QUICHE, the decoder can advance its own cursor past pending body
    /// fragments. The packet loop calls OnDataAvailable again when a gap is
    /// filled or the readable region grows. An empty region has no data yet.
    /// A final offset is not EOF until the application has drained the body.
    /// The caller releases the borrow before it calls the stream again.
    pub fn peek_region(&self, offset: u64) -> Result<Ref<'_, [u8]>, QuicError> {
        // A detached handle can no longer read, but the HTTP/3 decoder
        // still consumes STREAM frames until the transport stream closes.
        if self.on_data_available.borrow().is_none() {
            if let Some(err) = &*self.io.handle_err.borrow() {
                return Err(err.clone());
            }
        }
        self.transport_read_error()?;
        self.session.check_error()?;
        let pending_consumed = self.io.pending_consumed.get();
        let seq = self.sequencer.borrow();
        let consumed = seq.num_bytes_consumed();
        if offset < consumed || offset > consumed + pending_consumed {
            return Err(QuicError::new(format!(
                "quic: decoder offset {} outside [{}, {}]",
                offset,
                consumed,
                consumed + pending_consumed
            )));
        }
        let is_closed = seq.is_closed();
        let data = Ref::map(seq, |seq| seq.peek_region(offset));
        if !data.is_empty() {
            // A QPACK block can pause the decoder part way through this region.
            // Peeking again must not count the same bytes twice.
            self.io.pending_consumed.set(max_bytes(pending_consumed, offset - consumed + data.len() as u64));
            return Ok(data);
        }
        if is_closed {
            drop(data);
            self.on_fin_available();
            return Err(QuicError::Eof);
        }
        Ok(data)
    }

    /// Rust only. Copies unread bytes that the HTTP/3 decoder already saw, in
    /// place of the slice it keeps in Go. False once the buffer was released.
    pub fn copy_region(&self, offset: u64, dst: &mut [u8]) -> bool {
        let sequencer = self.sequencer.borrow();
        let region = sequencer.peek_region(offset);
        if region.len() < dst.len() {
            return false;
        }
        dst.copy_from_slice(&region[..dst.len()]);
        true
    }

    pub fn mark_consumed(&self, n: u64) {
        let s = &self.session;
        if self.read_side_closed.get() || n == 0 {
            return;
        }
        let pending_consumed = self.io.pending_consumed.get();
        if n > pending_consumed || !self.sequencer.borrow_mut().mark_consumed(n) {
            // QuicStreamSequencer::MarkConsumed resets only this stream.
            self.reset_stream_with_error(reset_error_from_internal(R_ERROR_PROCESSING_STREAM));
            return;
        }
        self.io.pending_consumed.set(pending_consumed - n);
        self.add_bytes_consumed(n, TimeTicks::now());
        if self.io.pending_consumed.get() == 0 && self.sequencer.borrow().is_closed() {
            self.on_fin_available();
        }
        if s.control_frame_manager.willing_to_write() {
            s.signal();
        }
    }

    fn transport_read_error(&self) -> Result<(), QuicError> {
        if let Some(err) = &*self.io.read_err.borrow() {
            return Err(err.clone());
        }
        if self.read_side_closed.get() {
            if self.fin_received.get() {
                return Err(QuicError::Eof);
            }
            return Err(QuicError::Closed);
        }
        Ok(())
    }

    pub fn read_state(&self) -> StreamReadState {
        StreamReadState {
            reset: matches!(&*self.io.read_err.borrow(), Some(QuicError::Stream(_))),
            sequencer_closed: self.sequencer.borrow().is_closed(),
            fin_received: self.fin_received.get(),
        }
    }

    /// WriteSideClosed observes the stream itself after a GOAWAY has
    /// detached its handle. Handle errors alone do not close this direction.
    pub fn write_side_closed(&self) -> bool {
        self.write_side_closed.get()
    }

    /// BufferedDataBytes in Go, for the handle.
    pub fn handle_buffered_data_bytes(&self) -> u64 {
        // OnClose detaches the caller even while the session still owns the
        // stream for a final ACK or the next closed-stream cleanup.
        if self.read_side_closed.get() && self.write_side_closed.get() {
            return 0;
        }
        self.buffered_data_bytes()
    }

    pub(super) fn write_error(&self) -> Result<(), QuicError> {
        if let Some(err) = &*self.io.handle_err.borrow() {
            return Err(err.clone());
        }
        match &*self.io.write_err.borrow() {
            Some(err) => Err(err.clone()),
            None => Ok(()),
        }
    }

    pub fn close_write(&self) -> Result<(), QuicError> {
        if self.proxy_write_stopped() {
            return Ok(());
        }
        self.write_error()?;
        if self.write_side_closed.get() || self.fin_buffered.get() {
            return Ok(());
        }
        self.session.check_error()?;
        self.write_or_buffer_data_at_level(&[], true)
    }

    /// Reset is QuicStream::ResetWithError. The STOP_SENDING and
    /// RESET_STREAM calls share the connection's packet flusher. Neither
    /// half tests for a previous FIN. Only a reset already sent on that
    /// half, or a unidirectional stream, suppresses the corresponding frame.
    pub fn reset(&self, code: u64) {
        // Handle::OnClose clears stream_ even when the session retains
        // a zombie stream for acknowledgements.
        if self.io.handle_err.borrow().is_some() || self.proxy_handle.get() && self.is_zombie() {
            return;
        }
        self.reset_stream_with_error(reset_error_from_ietf(code));
    }

    /// ResetWithError is called by the HTTP/3 decoder, which can outlive
    /// the request handle. Only a live transport stream can send a reset.
    pub fn reset_with_error(&self, code: u64) {
        if self.is_zombie() {
            return;
        }
        self.reset_stream_with_error(reset_error_from_ietf(code));
    }

    /// The protocol loop visits application streams in packet order. The
    /// HTTP/3 decoder reads and consumes regions inside this call.
    pub(super) fn notify_data_available(&self) -> Result<(), QuicError> {
        let callback = self.on_data_available.borrow().clone();
        let Some(callback) = callback else {
            return Ok(());
        };
        let result = callback();
        self.session.check_error()?;
        result
    }
}
