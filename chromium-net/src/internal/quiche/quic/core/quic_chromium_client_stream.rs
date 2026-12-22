// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by BSD-style licenses in LICENSE and licenses/quiche.txt.
// Rust translation of net/quic/quic_chromium_client_stream.cc,
// net/quic/quic_proxy_client_socket.cc, net/quic/quic_chromium_client_session.cc
// and quiche/quic/core/quic_stream_sequencer.cc

use std::rc::Rc;

use super::*;

impl Stream {
    /// AttachProxyHandle keeps an outgoing HTTP/3 proxy request readable until
    /// Disconnect. QuicProxyClientSocket::Read uses Handle::ReadBody, which
    /// observes EOF without calling Handle::OnFinRead.
    /// Stream allocation and registration run on the same network sequence,
    /// before the next frame can reach this stream.
    pub fn attach_proxy_handle(&self, on_data_available: OnDataAvailable, on_can_write: Rc<dyn Fn()>) {
        if self.typ.get() != StreamType::Bidirectional || !is_outgoing_stream_id(self.id) {
            return;
        }
        self.proxy_handle.set(true);
        *self.on_data_available.borrow_mut() = Some(on_data_available);
        *self.handle_can_write.borrow_mut() = Some(on_can_write);
    }

    /// MaybeCloseStream notifies the decoder. MarkConsumed can make the final
    /// offset readable while PeekRegion is waiting for the body to drain.
    pub(super) fn on_fin_available(&self) {
        // HTTP/3 control and QPACK streams can inherit FIN from PendingStream.
        // Their decoders consume bytes without invoking OnFinRead.
        if self.is_static.get() {
            return;
        }
        if self.proxy_handle.get() {
            return;
        }
        self.close_read_side();
    }

    /// DetachHandle implements the handle side of
    /// QuicChromiumClientSession::OnHttp3GoAway. Stop write callbacks and
    /// reject new writes, leaving already queued bytes and acknowledgements
    /// with the transport. The HTTP/3 decoder remains attached to process
    /// a later QPACK insertion, trailers or RESET_STREAM.
    pub fn detach_handle(&self, err: QuicError) {
        if self.io.handle_err.borrow().is_some() {
            return;
        }
        *self.io.handle_err.borrow_mut() = Some(err);
        let callback = self.handle_can_write.take();
        drop(callback);
    }

    /// QuicChromiumClientStream::OnCanWrite runs after QuicStream has returned.
    /// The packet pump resumes a suspended WriteBufferedData in the same place.
    /// The handle can write again or reset a stream.
    pub(super) fn on_handle_can_write(&self) {
        if self.has_buffered_data() || self.io.write_err.borrow().is_some() || self.session.has_error() {
            return;
        }
        let callback = self.handle_can_write.borrow().clone();
        if let Some(callback) = callback {
            callback();
        }
    }

    /// STOP_SENDING closes the transport's write side. The Chromium proxy
    /// handle stays attached until OnClose, so an outstanding write callback
    /// must not turn this half-close into a failure of the response body.
    pub(super) fn proxy_write_stopped(&self) -> bool {
        if !self.proxy_handle.get()
            || !self.rst_sent.get()
            || self.read_side_closed.get()
            || self.io.handle_err.borrow().is_some()
            || self.session.has_error()
        {
            return false;
        }
        matches!(&*self.io.write_err.borrow(), Some(QuicError::Stream(e)) if e.remote)
    }

    /// HasCleanFin takes one snapshot of the four fields checked by
    /// QuicChromiumClientStream::Handle::OnClose and HandleIOComplete.
    pub fn has_clean_fin(&self) -> bool {
        self.stream_error.get().ok()
            && self.connection_error.get() == Q_NO_ERROR
            && self.fin_sent.get()
            && self.fin_received.get()
    }
}
