// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{CompletionOnceCallback, ERR_CONNECTION_CLOSED, ERR_IO_PENDING, OK};
use crate::internal::quiche::quic::core::{self as quic_core, QuicError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamRequestState {
    None,
    WaitForConfirmation,
    WaitForConfirmationComplete,
    RequestStream,
    RequestStreamComplete,
}
use StreamRequestState as State;

/// The session handle owns this request until ReleaseStream. The transport
/// queues the same request when stream credit is exhausted.
pub(super) struct StreamRequest {
    weak_self: Weak<StreamRequest>,
    pub(super) session: Weak<SessionHandle>,
    pub(super) stream: RefCell<Option<Rc<Stream>>>,
    pub(super) next_state: Cell<State>,
    pub(super) callback: RefCell<Option<CompletionOnceCallback>>,
}

impl StreamRequest {
    pub(super) fn new(session: Weak<SessionHandle>) -> Rc<StreamRequest> {
        Rc::new_cyclic(|weak_self| StreamRequest {
            weak_self: weak_self.clone(),
            session,
            stream: RefCell::default(),
            next_state: Cell::new(State::None),
            callback: RefCell::default(),
        })
    }

    pub(super) fn start_request(&self, callback: CompletionOnceCallback) -> i32 {
        if !self.session.upgrade().is_some_and(|session| session.is_connected()) {
            return ERR_CONNECTION_CLOSED;
        }
        self.next_state.set(State::WaitForConfirmation);
        let rv = self.do_loop(OK);
        if rv == ERR_IO_PENDING {
            self.callback.replace(Some(callback));
        }
        rv
    }

    pub(super) fn release_stream(&self) -> Rc<Stream> {
        self.stream.take().expect("missing QUIC stream handle")
    }

    fn do_callback(&self, rv: i32) {
        let callback = self.callback.take();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    pub(super) fn do_loop(&self, mut rv: i32) -> i32 {
        loop {
            let state = self.next_state.replace(State::None);
            rv = match state {
                State::WaitForConfirmation => {
                    assert_eq!(rv, OK, "unexpected error before confirmation");
                    self.do_wait_for_confirmation()
                }
                State::WaitForConfirmationComplete => self.do_wait_for_confirmation_complete(rv),
                State::RequestStream => {
                    assert_eq!(rv, OK, "unexpected error before stream request");
                    self.do_request_stream()
                }
                State::RequestStreamComplete => rv, // DoRequestStreamComplete
                State::None => panic!("invalid StreamRequest state"),
            };
            if self.next_state.get() == State::None || rv == ERR_IO_PENDING {
                return rv;
            }
        }
    }

    pub(super) fn do_wait_for_confirmation(&self) -> i32 {
        self.next_state.set(State::WaitForConfirmationComplete);
        // HttpProxyConnectJob passes false, and QuicParams::disable_gquic_zero_rtt
        // defaults to false. CryptoConnect already applied the pool policy.
        OK
    }

    pub(super) fn do_wait_for_confirmation_complete(&self, rv: i32) -> i32 {
        if rv != OK {
            return rv;
        }
        self.next_state.set(State::RequestStream);
        OK
    }

    fn do_request_stream(&self) -> i32 {
        self.next_state.set(State::RequestStreamComplete);
        match (self.session.upgrade(), self.weak_self.upgrade()) {
            (Some(session), Some(request)) => session.try_create_stream(&request),
            _ => ERR_CONNECTION_CLOSED,
        }
    }
}

impl quic_core::StreamRequest for StreamRequest {
    fn on_request_complete_success(&self, raw: Rc<quic_core::Stream>) {
        let handle = self.session.upgrade();
        // A handle leaves the queue when it is dropped.
        let session = handle.as_ref().and_then(|handle| handle.session.as_ref()).expect("QUIC stream request without a session");
        let stream = session.create_outgoing_reliable_stream_impl(raw);
        stream.create_handle();
        self.stream.replace(Some(stream));
        self.do_callback(OK);
    }

    fn on_request_complete_failure(&self, err: QuicError) {
        if self.callback.borrow().is_none() {
            return;
        }
        let handle = self.session.upgrade();
        let (Some(session), Some(r)) =
            (handle.as_ref().and_then(|handle| handle.session.as_ref()), self.weak_self.upgrade())
        else {
            return;
        };
        // Avoid reentrancy into a closing session. CancelRequest clears
        // the callback if its owner disconnects before the task runs.
        let rv = net_error(&err);
        session.runner.post_task(Box::new(move || r.do_callback(rv)));
    }
}
