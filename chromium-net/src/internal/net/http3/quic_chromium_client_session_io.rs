// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::net::base::{NetError, ERR_ABORTED, ERR_QUIC_PROTOCOL_ERROR, ERR_TIMED_OUT, OK};
use crate::internal::net::{socket, ssl};
use crate::internal::quiche::quic::core::{self as quic_core, http as qh, ConnectionError, QuicError};

// Packet processing and HTTP/3 callbacks share the network sequence.
impl quic_core::ClientApplication for Session {
    fn send_initial_data(&self) -> Result<(), QuicError> {
        if self.h3.err().is_some() {
            return Err(QuicError::Net(ERR_QUIC_PROTOCOL_ERROR));
        }
        self.h3.send_initial_data()
    }

    fn resume_application_state(&self, state: &[u8]) -> bool {
        // The early handshake has not yet returned the session to the caller.
        self.h3.resume_application_state(state) && self.h3.err().is_none()
    }

    /// QuicSession::OnZeroRttRejected records rejection even if TLS did not
    /// negotiate ALPS. The transport marks the packets for retransmission.
    fn on_zero_rtt_rejected(&self) {
        self.h3.was_zero_rtt_rejected.set(true);
    }

    fn on_alps_data(&self, data: &[u8]) -> String {
        self.h3.on_alps_data(data)
    }

    /// OnStreamReset is the QuicSpdyStream callback before QuicStream
    /// validates the final offset and closes its read side.
    fn on_stream_reset(&self, raw: &Rc<quic_core::Stream>) {
        if self.err.get() != OK || self.h3.err().is_some() {
            return;
        }
        if let Some(stream) = self.get_active_stream(raw.id()) {
            stream.on_stream_reset();
            return;
        }
        // A reset can arrive after the session released the request stream.
        // There is no longer a header accumulator to cancel.
        if !raw.read_state().fin_received {
            if let Some(decoder) = self.h3.decoder() {
                decoder.on_stream_reset(raw.id());
            }
        }
    }

    /// The transport has consumed the type. Register the
    /// receiver now. The sequencer invokes the callback only after activation,
    /// including for bytes buffered before the type was decoded.
    fn process_read_unidirectional_pending_stream(
        &self,
        stream_type: u64,
        pending: &Rc<quic_core::Stream>,
    ) -> Result<Option<quic_core::OnDataAvailable>, QuicError> {
        self.check_error()?;
        let Some(stream) = self.h3.process_read_unidirectional_pending_stream(stream_type, pending.clone()) else {
            self.receive_stream_error()?;
            return Ok(None);
        };
        // The HTTP/3 session owns the receiver, which refers to the transport stream.
        let (s, stream) = (self.weak_self.clone(), Rc::downgrade(&stream));
        Ok(Some(Rc::new(move || {
            let (Some(s), Some(stream)) = (s.upgrade(), stream.upgrade()) else {
                return Ok(());
            };
            s.check_error()?;
            stream.on_data_available();
            s.receive_stream_error()
        })))
    }

    fn maybe_bundle_opportunistically(&self) {
        if self.err.get() == OK && self.h3.err().is_none() {
            self.h3.maybe_bundle_opportunistically();
        }
    }

    fn on_datagram_received(&self, datagram: &[u8]) -> Result<(), QuicError> {
        self.check_error()?;
        self.h3.on_datagram_received(datagram, &|id| self.get_active_stream(id));
        self.receive_stream_error()
    }
}

impl Session {
    pub(super) fn open_static_stream(&self, stream_type: u64) -> Option<Rc<qh::CriticalStreamWriter>> {
        match self.conn.open_static_stream(stream_type) {
            Some(stream) => Some(stream),
            None => None,
        }
    }

    pub(super) fn check_error(&self) -> Result<(), QuicError> {
        match self.err.get() {
            OK => Ok(()),
            err => Err(QuicError::Net(err)),
        }
    }

    /// Closing synchronously inside the transport callback would wait for
    /// the packet loop itself. Return the error to QuicConnection instead.
    pub(super) fn receive_stream_error(&self) -> Result<(), QuicError> {
        if let Some(e) = self.h3.err() {
            self.err.set(ERR_QUIC_PROTOCOL_ERROR);
            return Err(ConnectionError::new(e.code.0, e.detail.as_str()).into());
        }
        Ok(())
    }

    /// Packet callbacks return receive_stream_error. Outside packet dispatch a
    /// local operation that failed in QPACK must request connection closure.
    pub(super) fn finish_callbacks(&self) {
        if let Some(e) = self.h3.err() {
            if self.err.get() == OK {
                self.err.set(ERR_QUIC_PROTOCOL_ERROR);
                self.conn.request_close(e.code.0, &e.detail);
            }
        }
    }

    /// Only non-static request streams are registered in active.
    pub(super) fn get_active_stream(&self, id: u64) -> Option<Rc<qh::SpdyStream>> {
        self.active.borrow().get(&id).map(|stream| stream.h3())
    }
}

/// Go returns the transport failure itself. Here only its NetError is returned, and this goes with it.
pub(super) fn connect_failure(err: &QuicError) -> socket::ConnectFailure {
    let error = match err {
        QuicError::Connection(closed) if closed.timeout() => ERR_TIMED_OUT,
        QuicError::Connection(closed) => match closed.cause() {
            Some(QuicError::Tls(cause)) => ssl::map_last_open_ssl_error(cause),
            _ => net_error(err),
        },
        _ => net_error(err),
    };
    socket::ConnectFailure { error, detail: err.to_string() }
}

/// The NetError of a transport failure: its own one, else that of its cause.
/// Go returns the failure itself, which wraps the same NetError.
pub(super) fn net_error(err: &QuicError) -> NetError {
    match err {
        QuicError::Net(rv) => *rv,
        QuicError::Closed | QuicError::Canceled => ERR_ABORTED,
        QuicError::Connection(err) => err.cause().map_or(ERR_QUIC_PROTOCOL_ERROR, net_error),
        _ => ERR_QUIC_PROTOCOL_ERROR,
    }
}
