// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Package http3 maps proxy requests to HTTP/3 control and request streams.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{OnceClosure, SingleThreadTaskRunner};
use crate::internal::net::base::{
    CompletionOnceCallback, NetError, ERR_CONNECTION_CLOSED, ERR_IO_PENDING, ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED,
    ERR_QUIC_PROTOCOL_ERROR, OK,
};
use crate::internal::net::quic::SessionAliasKey;
use crate::internal::net::{socket, spdy};
use crate::internal::quiche::quic::core::{self as quic_core, http as qh, QuicError};
use crate::internal::url::{scheme_host_port_from_url, SchemeHostPort, GURL};

pub(super) const QUIC_MAX_HEADER_LIST_SIZE: u64 = 256 * 1024;

/// The network sequence as a session sees it. Tests advance their own queue.
pub(super) trait PostTask {
    fn post_task(&self, task: OnceClosure) -> bool;
}

impl PostTask for SingleThreadTaskRunner {
    fn post_task(&self, task: OnceClosure) -> bool {
        (**self).post_task(task)
    }
}

/// Session owns the HTTP/3 streams and QPACK state on the network sequence.
///
/// The pool keeps it until OnSessionClosed. The transport and the streams
/// refer to it strongly until then, so a session has to be closed.
pub struct Session {
    pub(super) weak_self: Weak<Session>,
    pub(super) conn: Rc<quic_core::Session>,
    pub(super) done: quic_core::SessionDone,
    pub(super) h3: Rc<qh::SpdySession>,
    pub(super) active: RefCell<BTreeMap<u64, Rc<Stream>>>,
    /// OK, or the error that ended the session. The transport keeps its cause.
    pub(super) err: Cell<NetError>,

    session_pool: Weak<SessionPool>,
    pub(super) session_alias_key: SessionAliasKey,
    pub(super) crypto_config_handle: RefCell<Option<CryptoClientConfigHandle>>,

    pub(super) accept_ch_entries_received_via_alps: RefCell<HashMap<SchemeHostPort, Vec<u8>>>,
    pub(super) received_origins: RefCell<HashSet<SchemeHostPort>>,
    pub(super) runner: Rc<dyn PostTask>,
}

/// SessionHandle belongs to one tunnel request. Each handle can have one
/// outstanding StreamRequest, even when several handles use the same session.
/// Dropping it cancels the request.
pub struct SessionHandle {
    weak_self: Weak<SessionHandle>,
    pub(super) session: Option<Rc<Session>>,
    pub(super) stream_request: RefCell<Option<Rc<StreamRequest>>>,
}

impl SessionHandle {
    /// QuicChromiumClientSession::AddHandle clears the session of a handle
    /// that arrives too late. Attached handles observe the shared
    /// HandlesClosed flag on the transport.
    pub(super) fn new(session: &Rc<Session>) -> Rc<SessionHandle> {
        let session = (!session.conn.going_away()).then(|| session.clone());
        Rc::new_cyclic(|weak_self| SessionHandle {
            weak_self: weak_self.clone(),
            session,
            stream_request: RefCell::default(),
        })
    }

    /// CloseAllHandles invalidates every attached handle before pending
    /// requests fail, independently of the pool removing its last alias.
    pub fn is_connected(&self) -> bool {
        self.session.as_ref().is_some_and(|session| !session.conn.handles_closed())
    }

    /// Why the connection under this handle ended.
    pub fn connect_failure(&self) -> Option<socket::ConnectFailure> {
        self.session.as_ref().and_then(|session| session.conn.error()).map(|err| connect_failure(&err))
    }

    pub fn request_stream(&self, callback: CompletionOnceCallback) -> i32 {
        if self.stream_request.borrow().is_some() {
            panic!("QUIC stream request already pending");
        }
        if !self.is_connected() || self.session.as_ref().is_some_and(|session| session.conn.going_away()) {
            return ERR_CONNECTION_CLOSED;
        }
        let request = StreamRequest::new(self.weak_self.clone());
        self.stream_request.replace(Some(request.clone()));
        request.start_request(callback)
    }

    pub fn release_stream(&self) -> Rc<Stream> {
        let request = self.stream_request.take().expect("missing QUIC stream request");
        request.release_stream()
    }

    pub fn cancel_request(&self) {
        let Some(r) = self.stream_request.take() else {
            return;
        };
        let callback = r.callback.take();
        if let Some(session) = &self.session {
            let queued: Rc<dyn quic_core::StreamRequest> = r.clone();
            session.conn.cancel_stream_request(&queued);
        }
        let stream = r.stream.borrow().clone();
        if let Some(stream) = stream {
            spdy::QUICClientStream::close(&*stream);
        }
        drop(callback);
    }

    pub(super) fn try_create_stream(&self, request: &Rc<StreamRequest>) -> i32 {
        match &self.session {
            Some(session) if self.is_connected() => session.try_create_stream(request),
            _ => ERR_CONNECTION_CLOSED,
        }
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        self.cancel_request();
    }
}

impl Session {
    pub(super) fn new(
        conn: Rc<quic_core::Session>,
        pool: Weak<SessionPool>,
        key: SessionAliasKey,
        handle: Option<CryptoClientConfigHandle>,
        runner: Rc<dyn PostTask>,
    ) -> Rc<Session> {
        let s = Rc::new_cyclic(|weak_self| Session {
            weak_self: weak_self.clone(),
            conn,
            done: quic_core::SessionDone::default(),
            h3: qh::SpdySession::new(),
            active: RefCell::default(),
            err: Cell::new(OK),
            session_pool: pool,
            session_alias_key: key,
            crypto_config_handle: RefCell::new(handle),
            accept_ch_entries_received_via_alps: RefCell::default(),
            received_origins: RefCell::default(),
            runner,
        });
        let visitor: Rc<dyn qh::ControlStreamVisitor> = s.clone();
        s.h3.set_control_stream_visitor(Rc::downgrade(&visitor));
        s
    }

    pub(super) fn strong(&self) -> Rc<Session> {
        self.weak_self.upgrade().expect("QUIC session used after it was dropped")
    }

    pub(super) fn initialize(&self) -> Result<(), QuicError> {
        self.h3.set_max_inbound_header_list_size(QUIC_MAX_HEADER_LIST_SIZE);
        self.conn.initialize(Some(self.strong()))?;
        self.h3.initialize(
            Some(&|stream_type| self.open_static_stream(stream_type)),
            Some(Box::new(quic_core::HostRandom)),
        );
        Ok(())
    }

    pub fn get_accept_ch_via_alps(&self, scheme_host_port: &SchemeHostPort) -> Vec<u8> {
        self.accept_ch_entries_received_via_alps.borrow().get(scheme_host_port).cloned().unwrap_or_default()
    }

    pub(super) fn on_connection_closed(&self) {
        if self.err.get() == OK {
            self.err.set(match self.conn.error() {
                Some(_) => ERR_QUIC_PROTOCOL_ERROR,
                None => ERR_CONNECTION_CLOSED,
            });
        }
        self.notify_factory_of_session_going_away();
        // QuicSession::OnConnectionClosed closes each non-static stream.
        // Its handle derives the result from the stream and connection state
        // unless an earlier OnError (e.g. GOAWAY) already detached it.
        self.perform_action_on_active_streams(|stream| {
            stream.on_close();
            true
        });
        self.h3.close();
        // InvokeCallbacksOnClose was posted by the streams. Release the
        // session only after those callbacks have run on the same sequence.
        let s = self.strong();
        self.runner.post_task(Box::new(move || {
            s.notify_factory_of_session_closed();
            s.done.close();
        }));
    }

    /// Record the local error for stream callbacks before starting shutdown.
    pub(super) fn close_session_on_error(&self, net_error: NetError, quic_error: u32) {
        if self.err.get() == OK && self.conn.error().is_none() {
            self.err.set(net_error);
            self.notify_all_streams_of_error(net_error);
            self.notify_factory_of_session_going_away();
        }
        self.conn.request_close(quic_error, "net error");
    }

    /// The transport handles CanOpenNextOutgoingBidirectionalStream, the
    /// pending request queue and CancelRequest.
    pub(super) fn try_create_stream(&self, request: &Rc<StreamRequest>) -> i32 {
        if self.h3.go_away_received.get() {
            return ERR_CONNECTION_CLOSED;
        }
        if self.err.get() != OK {
            return ERR_CONNECTION_CLOSED;
        }
        match self.conn.try_create_stream(request.clone()) {
            Ok(raw) => {
                let stream = self.create_outgoing_reliable_stream_impl(raw);
                stream.create_handle();
                request.stream.replace(Some(stream));
                OK
            }
            Err(QuicError::Net(ERR_IO_PENDING)) => ERR_IO_PENDING,
            Err(_) => ERR_CONNECTION_CLOSED,
        }
    }

    pub(super) fn create_outgoing_reliable_stream_impl(&self, raw: Rc<quic_core::Stream>) -> Rc<Stream> {
        let id = raw.id();
        let stream = Stream::new(&self.strong(), raw);
        self.active.borrow_mut().insert(id, stream.clone());
        stream
    }

    pub(super) fn notify_all_streams_of_error(&self, net_error: NetError) {
        self.perform_action_on_active_streams(|stream| {
            stream.on_error(net_error);
            true
        });
    }

    pub(super) fn notify_factory_of_session_going_away(&self) {
        self.conn.notify_session_going_away();
        if let Some(pool) = self.session_pool.upgrade() {
            pool.on_session_going_away(self);
        }
    }

    fn notify_factory_of_session_closed(&self) {
        if let Some(pool) = self.session_pool.upgrade() {
            pool.on_session_closed(self);
        }
    }

    /// quiche/quic/core/quic_session.cc, QuicSession::PerformActionOnActiveStreams.
    /// Keep dynamic streams with detached handles until the transport closes
    /// them. Static streams and transport-only zombies are excluded.
    /// Take a snapshot before invoking callbacks that can detach handles.
    pub(super) fn perform_action_on_active_streams(&self, action: impl Fn(&Rc<Stream>) -> bool) {
        let streams: Vec<_> = self.active.borrow().values().cloned().collect();
        for stream in &streams {
            if !action(stream) {
                return;
            }
        }
    }

    pub(super) fn create_handle(&self) -> Rc<SessionHandle> {
        SessionHandle::new(&self.strong())
    }
}

impl qh::ControlStreamVisitor for Session {
    /// QuicSpdySession::OnHttp3GoAway validates the ID before invoking
    /// the Chromium session callback.
    fn on_http3_go_away(&self, id: u64) {
        self.notify_factory_of_session_going_away();
        self.perform_action_on_active_streams(|stream| {
            stream.on_http3_go_away(id);
            true
        });
    }

    fn on_accept_ch_frame_received_via_alps(&self, frame: qh::AcceptCHFrame) {
        for entry in frame.entries {
            let origin_url = GURL::new(&entry.origin);
            let scheme_host_port = scheme_host_port_from_url(&origin_url);
            let serialized = scheme_host_port.serialize();
            if serialized.is_empty() || entry.origin != serialized.as_bytes() {
                continue;
            }
            self.accept_ch_entries_received_via_alps.borrow_mut().entry(scheme_host_port).or_insert(entry.value);
        }
    }

    /// Only an ACCEPT_CH frame delivered via ALPS affects the session.
    fn on_accept_ch_frame(&self, _: qh::AcceptCHFrame) {}

    /// QuicParams enables ORIGIN by default. This pool only reuses sessions
    /// for the same proxy and has no cross-origin connection attempts to wake.
    fn on_origin_frame(&self, frame: qh::OriginFrame) {
        const MAX_ORIGIN_COUNT: usize = 20;
        let mut received_origins = self.received_origins.borrow_mut();
        for origin_str in &frame.origins {
            if received_origins.len() >= MAX_ORIGIN_COUNT {
                return;
            }
            let origin_url = GURL::new(&[origin_str, &b"/"[..]].concat());
            if !origin_url.is_valid() || origin_url.path() != "/" {
                continue;
            }
            let origin = scheme_host_port_from_url(&origin_url);
            if !origin.is_valid() {
                continue;
            }
            received_origins.insert(origin);
        }
    }

    fn on_application_state(&self, data: &[u8]) {
        self.conn.set_application_state(data);
    }
}

impl Stream {
    fn on_http3_go_away(&self, id: u64) {
        if self.raw.id() >= id {
            // OnHttp3GoAway calls QuicChromiumClientStream::OnError.
            // The handle detaches, so a later Disconnect cannot reset
            // the transport stream.
            self.on_error(ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED);
            self.raw.detach_handle(QuicError::Net(ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED));
        }
    }
}
