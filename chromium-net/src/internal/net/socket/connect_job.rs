// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/connect_job.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use crate::internal::base::{OneShotTimer, SingleThreadTaskRunner, TimeDelta};
use crate::internal::net::base::{
    close_host, CompletionOnceCallback, HostConn, LoadState, NetError, StreamSocket, ERR_IO_PENDING,
    ERR_TIMED_OUT,
};

/// Why a connection to the proxy failed. Go wraps this in the error it returns; here it travels next to
/// the net error, from the connect job through the pool to the handle (ClientSocketHandle::
/// SetAdditionalErrorState in Chromium). Nothing but the message to the user depends on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectFailure {
    /// The net error of the layer that failed, such as ERR_CERT_DATE_INVALID.
    pub error: NetError,
    /// What the TLS or QUIC layer says about it. Parts of it may come from the peer.
    pub detail: String,
}

/// The backup timer and nested job observe the same network sequence.
#[derive(Default)]
pub struct ConnectState {
    load_state: Cell<LoadState>,
    has_established_connection: Cell<bool>,
    failure: RefCell<Option<ConnectFailure>>,
}

impl ConnectState {
    /// Go accepts a nil state from callers that do not watch the progress.
    /// They pass a fresh one here.
    pub fn new() -> Rc<ConnectState> {
        Rc::new(ConnectState::default())
    }

    pub(super) fn set(&self, state: LoadState, established: bool) {
        self.load_state.set(state);
        self.has_established_connection.set(established);
    }

    pub(super) fn snapshot(&self) -> (LoadState, bool) {
        (self.load_state.get(), self.has_established_connection.get())
    }

    pub fn set_failure(&self, failure: Option<ConnectFailure>) {
        self.failure.replace(failure);
    }

    pub fn failure(&self) -> Option<ConnectFailure> {
        self.failure.borrow().clone()
    }

    pub fn establishing_proxy_tunnel(&self) {
        self.set(LoadState::LoadStateEstablishingProxyTunnel, true);
    }
}

/// How a ConnectJob disposes of a socket it no longer needs. Go tells a host
/// connection from a protocol socket with a type assertion.
pub trait ConnectJobSocket {
    fn close_socket(self, runner: &Rc<SingleThreadTaskRunner>);
}

impl ConnectJobSocket for HostConn {
    fn close_socket(self, runner: &Rc<SingleThreadTaskRunner>) {
        close_host(Some(runner), self, None);
    }
}

impl<T: StreamSocket + ?Sized> ConnectJobSocket for Rc<T> {
    fn close_socket(self, _runner: &Rc<SingleThreadTaskRunner>) {
        self.close();
    }
}

/// ConnectJob drives one ConnectInternal. The outer jobs embed it: they hold
/// the only Rc and may expose it through Deref. Dropping it cancels the job.
/// The delegate reaches the outer job through a Weak.
pub struct ConnectJob<S: ConnectJobSocket + 'static> {
    pub(super) weak_self: Weak<ConnectJob<S>>,
    pub(super) timeout_duration: Cell<TimeDelta>,
    pub(super) timer: OneShotTimer,
    pub delegate: RefCell<Option<CompletionOnceCallback>>,
    pub(super) socket: RefCell<Option<S>>,

    pub runner: Rc<SingleThreadTaskRunner>,
    /// The host operation or nested job of the current stage, which ends
    /// when this is dropped (see connect_job_io.rs).
    pub(super) stage: RefCell<Option<Rc<dyn Any>>>,
}

impl<S: ConnectJobSocket + 'static> ConnectJob<S> {
    /// A zero timeout_duration leaves the job without a timer until
    /// reset_timer.
    pub fn new(
        runner: &Rc<SingleThreadTaskRunner>,
        timeout_duration: TimeDelta,
    ) -> Rc<ConnectJob<S>> {
        Rc::new_cyclic(|weak| ConnectJob {
            weak_self: weak.clone(),
            timeout_duration: Cell::new(timeout_duration),
            timer: OneShotTimer::new(),
            delegate: RefCell::new(None),
            socket: RefCell::new(None),
            runner: runner.clone(),
            stage: RefCell::new(None),
        })
    }

    /// PassSocket moves the successful job's socket to its caller. A second
    /// call returns None, as does a job that failed before SetSocket.
    pub fn pass_socket(&self) -> Option<S> {
        self.socket.borrow_mut().take()
    }

    pub fn connect(&self, connect_internal: impl FnOnce() -> i32) -> i32 {
        if !self.timeout_duration.get().is_zero() {
            self.start_timer(self.timeout_duration.get());
        }
        let rv = connect_internal();
        if rv != ERR_IO_PENDING {
            self.stop_timer_and_log_connect_completion(rv);
            let delegate = self.delegate.borrow_mut().take();
            drop(delegate);
        }
        rv
    }

    /// Clear the delegate before invoking it. The callback may destroy the job.
    pub fn notify_delegate_of_completion(&self, rv: i32) {
        let delegate = self.delegate.borrow_mut().take();
        self.stop_timer_and_log_connect_completion(rv);
        delegate.expect("connect job has already completed")(rv);
    }

    /// The host resolver supplies a single address and no DNS aliases.
    pub fn set_socket(&self, socket: Option<S>) {
        let old = std::mem::replace(&mut *self.socket.borrow_mut(), socket);
        if let Some(old) = old {
            old.close_socket(&self.runner);
        }
    }

    pub fn reset_timer(&self, remaining_time: TimeDelta) {
        self.timer.stop();
        self.cancel_stage();
        if !remaining_time.is_zero() {
            self.start_timer(remaining_time);
        }
    }

    pub fn timer_is_running(&self) -> bool {
        self.timer.is_running()
    }

    // The host owns logging. Completion disarms the timer and drops a
    // pending host operation.
    fn stop_timer_and_log_connect_completion(&self, _rv: i32) {
        self.timer.stop();
        self.cancel_stage();
    }

    pub(super) fn on_timeout(&self) {
        self.set_socket(None);
        self.notify_delegate_of_completion(ERR_TIMED_OUT);
    }
}

impl<S: ConnectJobSocket + 'static> Drop for ConnectJob<S> {
    fn drop(&mut self) {
        // The timer and the stage's operation stop with their fields.
        self.set_socket(None);
    }
}
