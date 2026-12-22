// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::ops::Deref;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{SingleThreadTaskRunner, TimeDelta};
use crate::internal::net::base::{LoadState, StreamSocket, ERR_ABORTED};
use crate::internal::net::spdy::Priority;

/// A job is shared: its first caller may already have received another job's
/// result when this connection finally completes. Go detaches it from the
/// deadline and cancellation of that caller's context (JobValues). Here only
/// `connection` ties a job to its host operations, and the job owns that.
pub(super) struct PoolConnectJob {
    connect_job: Rc<ConnectJob<Rc<dyn StreamSocket>>>,
    weak_self: Weak<PoolConnectJob>,
    pool: Weak<Pool>,
    /// The connection in progress. Dropping it cancels the connection.
    connection: RefCell<Option<Rc<dyn Any>>>,
    /// Completed or canceled: there is no connection to keep any more.
    finished: Cell<bool>,
    pub(super) priority: Cell<Priority>,
    connect_func: ConnectFunc,
    pub(super) state: Rc<ConnectState>,
    delegate: RefCell<Option<Weak<Group>>>,
}

impl Deref for PoolConnectJob {
    type Target = ConnectJob<Rc<dyn StreamSocket>>;

    fn deref(&self) -> &ConnectJob<Rc<dyn StreamSocket>> {
        &self.connect_job
    }
}

impl PoolConnectJob {
    pub(super) fn new(
        runner: &Rc<SingleThreadTaskRunner>,
        pool: Weak<Pool>,
        priority: Priority,
        connect_func: ConnectFunc,
        delegate: Weak<Group>,
    ) -> Rc<PoolConnectJob> {
        Rc::new_cyclic(|weak| PoolConnectJob {
            connect_job: ConnectJob::new(runner, TimeDelta::ZERO),
            weak_self: weak.clone(),
            pool,
            connection: RefCell::new(None),
            finished: Cell::new(false),
            priority: Cell::new(priority),
            connect_func,
            state: ConnectState::new(),
            delegate: RefCell::new(Some(delegate)),
        })
    }

    /// The host resolver and dialer have no task priority parameter.
    pub(super) fn change_priority(&self, priority: Priority) {
        self.priority.set(priority);
    }

    pub(super) fn take_delegate(&self) -> Option<Weak<Group>> {
        self.delegate.borrow_mut().take()
    }

    /// Start the job after RequestSocketInternal has registered it. Even a
    /// synchronous result from an existing session must observe the new request.
    pub(super) fn connect(&self) {
        self.state.set(LoadState::LoadStateResolvingHost, false);
        let job = self.weak_self.clone();
        self.runner.post_task(Box::new(move || {
            if let Some(job) = job.upgrade() {
                job.start();
            }
        }));
    }

    fn start(&self) {
        if self.finished.get() {
            return;
        }
        let (pool, job) = (self.pool.clone(), self.weak_self.clone());
        let connection = (self.connect_func)(
            self.state.clone(),
            Box::new(move |socket, rv| {
                if let (Some(pool), Some(job)) = (pool.upgrade(), job.upgrade()) {
                    pool.on_job_complete(&job, socket, rv);
                } else if let Some(socket) = socket {
                    // The job was canceled.
                    socket.close();
                }
            }),
        );
        if self.finished.get() {
            drop(connection);
            return;
        }
        *self.connection.borrow_mut() = connection;
    }

    /// Go: the job's context.CancelFunc. Also called when the job completes.
    pub(super) fn cancel(&self) {
        self.finished.set(true);
        let connection = self.connection.borrow_mut().take();
        let Some(connection) = connection else {
            return;
        };
        match self.pool.upgrade() {
            Some(pool) => pool.to_cancel.borrow_mut().push(connection),
            None => drop(connection),
        }
    }

    /// As in ConnectJob::NotifyDelegateOfCompletion, the delegate takes
    /// ownership of this job. A prior cancellation clears the delegate.
    fn notify_delegate_of_completion(self: &Rc<Self>, rv: i32) {
        let delegate = self.take_delegate().and_then(|delegate| delegate.upgrade());
        if let Some(delegate) = delegate {
            delegate.on_connect_job_complete(rv, self);
        }
    }
}

impl Pool {
    pub(super) fn on_job_complete(
        &self,
        job: &Rc<PoolConnectJob>,
        socket: Option<Rc<dyn StreamSocket>>,
        rv: i32,
    ) {
        job.set_socket(socket);
        let has_delegate = job.delegate.borrow().is_some();
        if has_delegate {
            job.notify_delegate_of_completion(rv);
        }
        if let Some(socket) = job.pass_socket() {
            self.to_close.borrow_mut().push(socket);
        }
        job.cancel();
        self.close_retired_sockets();
    }

    /// A socket destructor may reenter the pool. Finish mutating the group first.
    pub(super) fn close_retired_sockets(&self) {
        let to_cancel = std::mem::take(&mut *self.to_cancel.borrow_mut());
        let to_close = std::mem::take(&mut *self.to_close.borrow_mut());
        drop(to_cancel);
        for socket in to_close {
            socket.close();
        }
    }

    /// Commit and deliver in posting order. The callback may immediately
    /// reuse its handle or start another request on the same sequence.
    pub(super) fn post_user_callback(&self, pending: Rc<CallbackResultPair>) {
        // A closed pool must still deliver these, so the task keeps it.
        let Some(p) = self.weak_self.upgrade() else {
            return;
        };
        self.runner
            .post_task(Box::new(move || p.run_posted_user_callback(&pending)));
    }

    pub(super) fn run_posted_user_callback(&self, pending: &Rc<CallbackResultPair>) {
        let callback = self.invoke_user_callback(pending);
        if let Some(callback) = callback {
            callback(pending.result);
        }
    }

    /// The proxy shuts down its handles before it destroys the pool. An
    /// outstanding backup job may still be using a transport at that point.
    /// Go waits here for such jobs; canceling one ends it at once.
    pub fn close(&self) {
        self.shutdown();
    }

    pub(super) fn shutdown(&self) {
        self.closed.set(true);
        // Go: net.ErrClosed.
        self.flush_with_error(ERR_ABORTED);
        let group_map = std::mem::take(&mut *self.group_map.borrow_mut());
        drop(group_map);
        self.close_retired_sockets();
    }
}
