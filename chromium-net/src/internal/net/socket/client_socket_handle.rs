// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/client_socket_handle.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{CompletionOnceCallback, StreamSocket, ERR_IO_PENDING, OK};
use crate::internal::net::spdy::Priority;

/// The result of a ConnectFunc. A failed connection may still carry a socket.
pub type ConnectCallback = Box<dyn FnOnce(Option<Rc<dyn StreamSocket>>, i32)>;

/// ConnectFunc establishes one connection for a socket group. The pool calls
/// it again for a backup job.
///
/// The callback may run before the function returns, which then returns None.
/// Otherwise the function returns the connection in progress. Dropping that
/// handle cancels the connection and the callback must not run any more. The
/// pool also drops it after the callback has run.
///
/// The pool holds the function while a request is pending. It must not own
/// the pool.
pub type ConnectFunc = Rc<dyn Fn(Rc<ConnectState>, ConnectCallback) -> Option<Rc<dyn Any>>>;

/// One owner initializes and releases a handle. An asynchronous completion
/// transfers ownership of its socket to the callback. CancelRequest returns
/// true only when it removed the request before that transfer.
///
/// Dropping a handle resets it, as ~ClientSocketHandle does. The pool refers
/// to it weakly.
pub struct ClientSocketHandle {
    pub(super) weak_self: Weak<ClientSocketHandle>,
    pub(super) initialized: Cell<bool>,
    pub(super) socket: RefCell<Option<Rc<dyn StreamSocket>>>,
    pub(super) pool: RefCell<Option<Weak<Pool>>>,
    pub(super) group: RefCell<Option<Rc<Group>>>,
    pub(super) callback: RefCell<Option<CompletionOnceCallback>>,
    /// Go returns this inside the error.
    pub(super) failure: RefCell<Option<ConnectFailure>>,
}

impl ClientSocketHandle {
    pub fn new() -> Rc<ClientSocketHandle> {
        Rc::new_cyclic(|weak| ClientSocketHandle {
            weak_self: weak.clone(),
            initialized: Cell::new(false),
            socket: RefCell::new(None),
            pool: RefCell::new(None),
            group: RefCell::new(None),
            callback: RefCell::new(None),
            failure: RefCell::new(None),
        })
    }

    /// Why the last request failed, if a connect job knows.
    pub fn connect_failure(&self) -> Option<ConnectFailure> {
        self.failure.borrow().clone()
    }

    /// Go: the exported field Socket. The handle keeps the socket.
    pub fn socket(&self) -> Option<Rc<dyn StreamSocket>> {
        self.socket.borrow().clone()
    }

    pub(super) fn pass_socket(&self) -> Option<Rc<dyn StreamSocket>> {
        self.socket.borrow_mut().take()
    }

    pub fn init(
        &self,
        pool: &Rc<Pool>,
        id: GroupID,
        priority: Priority,
        respect_limits: bool,
        connect: ConnectFunc,
        callback: CompletionOnceCallback,
    ) -> i32 {
        assert!(
            id.destination.is_valid(),
            "invalid socket group destination"
        );
        self.reset();
        self.failure.take();

        // A posted result cannot overtake callback registration on this sequence.
        *self.pool.borrow_mut() = Some(Rc::downgrade(pool));
        let request = Request::new(self.weak_self.clone(), priority, respect_limits, connect);
        let rv = pool.request_socket(&id, &request);
        if rv == ERR_IO_PENDING {
            *self.callback.borrow_mut() = Some(callback);
        } else {
            self.handle_init_completion(rv);
        }
        pool.close_retired_sockets();
        rv
    }

    /// CancelRequest and completion run on the same sequence. A callback
    /// already in the queue can still be invalidated before it runs.
    pub fn cancel_request(&self, cancel_connect_job: bool) -> bool {
        if self.pool.borrow().is_none() || self.initialized.get() {
            return false;
        }
        self.reset_internal(true, cancel_connect_job)
    }

    /// NaiveConnection disconnects the socket before releasing it. A preamble
    /// may instead return a connected socket for another Start on the same key.
    pub fn reset(&self) {
        if self.pool.borrow().is_some() {
            self.reset_internal(true, false);
        }
    }

    /// Commit the result before the callback can reuse this handle.
    pub(super) fn on_io_complete(&self, result: i32) -> Option<CompletionOnceCallback> {
        let callback = self.callback.borrow_mut().take();
        self.handle_init_completion(result);
        callback
    }

    fn handle_init_completion(&self, result: i32) {
        assert!(
            result != ERR_IO_PENDING,
            "pending socket request cannot complete"
        );
        if result != OK {
            if self.socket.borrow().is_none() {
                self.reset_internal(false, false);
            } else {
                self.initialized.set(true);
            }
            return;
        }
        self.initialized.set(true);
    }

    fn reset_internal(&self, cancel: bool, cancel_connect_job: bool) -> bool {
        let mut canceled = false;
        // None after the pool has been destroyed.
        let pool = self.pool.borrow().as_ref().and_then(Weak::upgrade);
        if let Some(pool) = &pool {
            if self.initialized.get() {
                if let Some(socket) = self.pass_socket() {
                    let group = self.group.borrow().clone();
                    let group = group.expect("initialized socket handle without a group");
                    pool.release_socket(&group, socket, false);
                }
            } else if cancel {
                canceled = pool.cancel_request(self, cancel_connect_job);
            }
        }
        self.initialized.set(false);
        // Only a socket that has outlived its pool is still here.
        if let Some(socket) = self.pass_socket() {
            socket.close();
        }
        let group = self.group.borrow_mut().take();
        let callback = self.callback.borrow_mut().take();
        *self.pool.borrow_mut() = None;
        drop((group, callback));
        if let Some(pool) = pool {
            pool.close_retired_sockets();
        }
        canceled
    }
}

impl Drop for ClientSocketHandle {
    fn drop(&mut self) {
        self.reset();
    }
}
