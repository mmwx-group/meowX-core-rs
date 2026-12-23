// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_session_pool_direct_job.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::ops::Deref;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::HostTask;
use crate::internal::net::base::{ERR_DNS_NO_MATCHING_SUPPORTED_ALPN, ERR_IO_PENDING, OK};
use crate::internal::net::quic::SessionAliasKey;
use crate::internal::net::socket;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DirectJobState {
    None,
    ResolveHost,
    ResolveHostComplete,
    AttemptSession,
}
use DirectJobState as State;

pub(super) type DirectJobCallback = Box<dyn FnOnce(&SessionPool, &Rc<DirectJob>, i32)>;

/// Each direct job covers resolution and one session attempt.
pub(super) struct DirectJob {
    pub(super) weak_self: Weak<DirectJob>,
    quic_job: QuicJob,
    pub(super) callback: RefCell<Option<DirectJobCallback>>,
    pub(super) io_state: Cell<State>,
    pub(super) endpoint: RefCell<socket::ServiceEndpoint>,
    pub(super) session_attempt: RefCell<Option<Rc<SessionAttempt>>>,
    /// The job, not its first waiter, owns the resolver.
    pub(super) resolver: RefCell<Option<HostTask>>,
}

impl Deref for DirectJob {
    type Target = QuicJob;
    fn deref(&self) -> &QuicJob {
        &self.quic_job
    }
}

impl DirectJob {
    pub(super) fn new(
        pool: Weak<SessionPool>,
        key: SessionAliasKey,
        handle: CryptoClientConfigHandle,
    ) -> Rc<DirectJob> {
        Rc::new_cyclic(|weak_self| DirectJob {
            weak_self: weak_self.clone(),
            quic_job: QuicJob::new(pool, key, handle),
            callback: RefCell::default(),
            io_state: Cell::new(State::ResolveHost),
            endpoint: RefCell::default(),
            session_attempt: RefCell::default(),
            resolver: RefCell::default(),
        })
    }

    pub(super) fn run(&self, callback: DirectJobCallback) -> i32 {
        let rv = self.do_loop(OK);
        if rv == ERR_IO_PENDING {
            self.callback.replace(Some(callback));
        }
        rv
    }

    fn do_loop(&self, mut rv: i32) -> i32 {
        loop {
            let state = self.io_state.replace(State::None);
            rv = match state {
                State::ResolveHost => self.do_resolve_host(),
                State::ResolveHostComplete => self.do_resolve_host_complete(rv),
                State::AttemptSession => self.do_attempt_session(),
                State::None => panic!("invalid QUIC direct job state"),
            };
            // A pending resolver owns io_state as soon as it starts.
            if rv == ERR_IO_PENDING || self.io_state.get() == State::None {
                return rv;
            }
        }
    }

    fn do_resolve_host(&self) -> i32 {
        self.io_state.set(State::ResolveHostComplete);
        self.start_resolve_host()
    }

    fn do_resolve_host_complete(&self, rv: i32) -> i32 {
        if rv != OK {
            return rv;
        }
        if self.pool().has_active_session(&self.key.session_key) {
            return OK;
        }
        // No other origin is eligible for IP pooling with this proxy.
        self.io_state.set(State::AttemptSession);
        OK
    }

    fn do_attempt_session(&self) -> i32 {
        // The only candidate is the resolved proxy with a known QUIC version.
        let endpoint = self.endpoint.borrow().clone();
        if !endpoint.is_valid() {
            return ERR_DNS_NO_MATCHING_SUPPORTED_ALPN;
        }
        let attempt = SessionAttempt::new(self, endpoint);
        self.session_attempt.replace(Some(attempt.clone()));
        let j = self.weak_self.clone();
        attempt.start(Box::new(move |rv| {
            if let Some(j) = j.upgrade() {
                j.on_job_complete(rv);
            }
        }))
    }

    /// Why the attempt failed.
    pub(super) fn failure(&self) -> Option<socket::ConnectFailure> {
        self.session_attempt.borrow().as_ref().and_then(|attempt| attempt.failure.borrow().clone())
    }

    pub(super) fn on_resolve_host_complete(&self, rv: i32) {
        self.io_state.set(State::ResolveHostComplete);
        let rv = self.do_loop(rv);
        if rv != ERR_IO_PENDING {
            self.on_job_complete(rv);
        }
    }

    fn on_job_complete(&self, rv: i32) {
        // The pool drops its reference to the job.
        let j = self.weak_self.upgrade().expect("completed QUIC session job without an owner");
        let callback = self.callback.take();
        if let Some(callback) = callback {
            callback(&self.pool(), &j, rv);
        }
        self.done.close();
    }
}
