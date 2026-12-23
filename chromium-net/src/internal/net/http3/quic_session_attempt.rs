// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_session_attempt.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::HostTask;
use crate::internal::net::base::{
    CompletionOnceCallback, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_IO_PENDING, ERR_QUIC_HANDSHAKE_FAILED,
    ERR_QUIC_PROTOCOL_ERROR, OK,
};
use crate::internal::net::socket;
use crate::internal::quiche::quic::core::{self as quic_core, QuicError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SessionAttemptState {
    None,
    CreateSession,
    CreateSessionComplete,
    CryptoConnect,
    ConfirmConnection,
}
use SessionAttemptState as State;

pub(super) struct SessionAttempt {
    weak_self: Weak<SessionAttempt>,
    delegate: Weak<DirectJob>,
    endpoint: socket::ServiceEndpoint,
    pub(super) was_alternative_service_recently_broken: bool,

    pub(super) callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) next_state: Cell<State>,
    in_loop: Cell<bool>,
    pub(super) session: RefCell<Option<Rc<Session>>>,
    /// Go returns this as the error.
    pub(super) failure: RefCell<Option<socket::ConnectFailure>>,
    /// The socket being connected. Go cancels it through the context of the job.
    dial: RefCell<Option<HostTask>>,
}

impl SessionAttempt {
    pub(super) fn new(delegate: &DirectJob, endpoint: socket::ServiceEndpoint) -> Rc<SessionAttempt> {
        let broken = delegate.pool().was_quic_recently_broken(&delegate.key.session_key);
        Rc::new_cyclic(|weak_self| SessionAttempt {
            weak_self: weak_self.clone(),
            delegate: delegate.weak_self.clone(),
            endpoint,
            was_alternative_service_recently_broken: broken,
            callback: RefCell::default(),
            next_state: Cell::new(State::None),
            in_loop: Cell::default(),
            session: RefCell::default(),
            failure: RefCell::default(),
            dial: RefCell::default(),
        })
    }

    fn delegate(&self) -> Rc<DirectJob> {
        self.delegate.upgrade().expect("QUIC session attempt outlived its job")
    }

    fn session(&self) -> Rc<Session> {
        self.session.borrow().clone().expect("missing QUIC session")
    }

    pub(super) fn start(&self, done: CompletionOnceCallback) -> i32 {
        if self.next_state.get() != State::None {
            panic!("QUIC session attempt already started");
        }
        self.next_state.set(State::CreateSession);
        let rv = self.do_loop(OK);
        if rv != ERR_IO_PENDING {
            return rv;
        }
        self.callback.replace(Some(done));
        rv
    }

    pub(super) fn do_loop(&self, mut rv: i32) -> i32 {
        if self.in_loop.replace(true) {
            panic!("recursive QUIC session attempt");
        }
        if self.next_state.get() == State::None {
            panic!("QUIC session attempt has no next state");
        }
        if rv == ERR_IO_PENDING {
            panic!("QUIC session attempt resumed with pending I/O");
        }
        loop {
            let state = self.next_state.replace(State::None);
            rv = match state {
                State::CreateSession => self.do_create_session(),
                State::CreateSessionComplete => self.do_create_session_complete(rv),
                State::CryptoConnect => self.do_crypto_connect(rv),
                State::ConfirmConnection => self.do_confirm_connection(rv),
                State::None => panic!("invalid QUIC session attempt state"),
            };
            if self.next_state.get() == State::None || rv == ERR_IO_PENDING {
                self.in_loop.set(false);
                return rv;
            }
        }
    }

    fn do_create_session(&self) -> i32 {
        self.next_state.set(State::CreateSessionComplete);
        // DirectJob has one fresh endpoint and no proxy stream.
        let require_confirmation = self.was_alternative_service_recently_broken;
        let delegate = self.delegate();
        let a = self.weak_self.clone();
        let dial = delegate.pool().create_session_async(
            delegate.key.clone(),
            require_confirmation,
            self.endpoint.clone(),
            Box::new(move |session| {
                let Some(a) = a.upgrade() else {
                    return;
                };
                // The attempt may have been canceled inside the dialer.
                let dial = a.dial.take();
                if dial.is_some() {
                    a.on_create_session_complete(session);
                }
            }),
        );
        self.dial.replace(Some(dial));
        ERR_IO_PENDING
    }

    pub(super) fn do_create_session_complete(&self, rv: i32) -> i32 {
        if rv != OK {
            if self.session.borrow().is_some() {
                panic!("unexpected QUIC session on creation failure");
            }
            return rv;
        }
        self.next_state.set(State::CryptoConnect);
        let session = self.session();
        if let Some(err) = session.conn.error() {
            self.failure.replace(Some(connect_failure(&err)));
            return ERR_CONNECTION_CLOSED;
        }
        session.conn.start_reading();
        if let Some(err) = session.conn.error() {
            self.failure.replace(Some(connect_failure(&err)));
            return ERR_QUIC_PROTOCOL_ERROR;
        }
        OK
    }

    fn do_crypto_connect(&self, rv: i32) -> i32 {
        if rv != OK {
            self.reset_session();
            return rv;
        }
        self.next_state.set(State::ConfirmConnection);
        let session = self.session();
        let a = self.weak_self.clone();
        let result = session.conn.crypto_connect(Box::new(move |result| {
            if let Some(a) = a.upgrade() {
                a.on_crypto_connect_complete(result);
            }
        }));
        if let Some(err) = session.conn.error() {
            self.failure.replace(Some(connect_failure(&err)));
            if err.connection().is_some_and(|err| err.internal_code() == quic_core::QUIC_PROOF_INVALID) {
                return ERR_QUIC_HANDSHAKE_FAILED;
            }
        }
        result.map_or_else(|err| net_error(&err), |()| OK)
    }

    fn do_confirm_connection(&self, rv: i32) -> i32 {
        // The host exposes one network. The pool serializes attempts per key
        // and never aliases a different proxy by IP or certificate.
        // A closed pool refuses the session, as the canceled context does in Go.
        if rv != OK {
            self.reset_session();
            return rv;
        }
        let delegate = self.delegate();
        if let Err(err) = delegate.pool().activate_session(&delegate.key, &self.session()) {
            self.reset_session();
            return err;
        }
        OK
    }

    pub(super) fn on_create_session_complete(&self, session: Result<Rc<Session>, i32>) {
        if self.next_state.get() != State::CreateSessionComplete {
            panic!("unexpected QUIC session creation callback");
        }
        let mut rv = OK;
        match session {
            Ok(session) => drop(self.session.replace(Some(session))),
            Err(err) => rv = err,
        }
        let rv = self.do_loop(rv);
        self.maybe_invoke_callback(rv);
    }

    pub(super) fn on_crypto_connect_complete(&self, result: Result<(), QuicError>) {
        // A close before handshake completion can invalidate the session.
        if self.session.borrow().is_none() {
            return;
        }
        if self.next_state.get() != State::ConfirmConnection {
            panic!("unexpected QUIC handshake callback");
        }
        if let Err(err) = &result {
            self.failure.replace(Some(connect_failure(err)));
        }
        let rv = self.do_loop(result.map_or_else(|err| net_error(&err), |()| OK));
        self.maybe_invoke_callback(rv);
    }

    fn maybe_invoke_callback(&self, rv: i32) {
        if rv != ERR_IO_PENDING {
            let callback = self.callback.take();
            if let Some(callback) = callback {
                callback(rv);
            }
        }
    }

    fn reset_session(&self) {
        let session = self.session.take().expect("missing QUIC session");
        session.close_session_on_error(ERR_ABORTED, quic_core::QUIC_CONNECTION_CANCELLED);
    }

    /// The pool cancels the operation that the attempt is waiting for.
    pub(super) fn cancel(&self) {
        match self.next_state.get() {
            State::CreateSessionComplete => {
                let dial = self.dial.take();
                drop(dial);
                self.on_create_session_complete(Err(ERR_ABORTED));
            }
            State::ConfirmConnection => self.session().conn.cancel_crypto_connect(QuicError::Canceled),
            _ => {}
        }
    }
}
