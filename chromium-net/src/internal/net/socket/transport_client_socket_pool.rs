// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Package socket schedules connection requests against the proxy socket pool.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{SingleThreadTaskRunner, TimeDelta, TimeTicks};
use crate::internal::net::base::{
    CompletionOnceCallback, StreamSocket, ERR_ABORTED, ERR_IO_PENDING, OK,
};
use crate::internal::net::spdy::Priority;

/// Assigning a job changes the priority of work in progress. A completed
/// socket still goes to the first request in the queue.
pub struct Request {
    /// A handle removes its request before it goes away.
    pub(super) handle: Weak<ClientSocketHandle>,
    pub(super) priority: Priority,
    pub(super) respect_limits: bool,
    pub(super) connect: ConnectFunc,
    pub(super) job: RefCell<Option<Rc<PoolConnectJob>>>,
}

impl Request {
    pub(super) fn new(
        handle: Weak<ClientSocketHandle>,
        priority: Priority,
        respect_limits: bool,
        connect: ConnectFunc,
    ) -> Rc<Request> {
        Rc::new(Request {
            handle,
            priority,
            respect_limits,
            connect,
            job: RefCell::new(None),
        })
    }

    pub(super) fn handle(&self) -> Rc<ClientSocketHandle> {
        self.handle
            .upgrade()
            .expect("socket request outlived its handle")
    }

    pub(super) fn has_job(&self) -> bool {
        self.job.borrow().is_some()
    }

    pub(super) fn assign_job(&self, job: Rc<PoolConnectJob>) {
        if job.priority.get() != self.priority {
            job.change_priority(self.priority);
        }
        *self.job.borrow_mut() = Some(job);
    }

    pub(super) fn release_job(&self) -> Option<Rc<PoolConnectJob>> {
        self.job.borrow_mut().take()
    }
}

#[derive(Clone)]
pub(super) struct IdleSocket {
    pub(super) socket: Rc<dyn StreamSocket>,
    pub(super) start_time: TimeTicks,
}

/// Every request binds ClientSocketHandle.onIOComplete. Only the handle
/// owns the user's callback.
pub(super) struct CallbackResultPair {
    pub(super) handle: Weak<ClientSocketHandle>,
    pub(super) result: i32,
}

/// The pool owns its groups, and they own the jobs and idle sockets. Handles
/// and jobs refer to the pool weakly.
pub struct Pool {
    pub(super) weak_self: Weak<Pool>,
    pub(super) runner: Rc<SingleThreadTaskRunner>,
    pub(super) socket_soft_cap: Cell<i64>,
    pub(super) pool_expandability: Cell<SocketPoolExpandability>,

    /// Sorted by group ID.
    pub(super) group_map: RefCell<Vec<Rc<Group>>>,
    pub(super) pending_callback_map:
        RefCell<HashMap<*const ClientSocketHandle, Rc<CallbackResultPair>>>,
    pub(super) idle_socket_count: Cell<i64>,
    pub(super) connecting_socket_count: Cell<i64>,
    pub(super) handed_out_socket_count: Cell<i64>,
    pub(super) max_sockets_per_group: Cell<i64>,
    pub(super) used_idle_socket_timeout: TimeDelta,

    pub(super) closed: Cell<bool>,
    pub(super) to_close: RefCell<Vec<Rc<dyn StreamSocket>>>,
    /// Connections of finished jobs. Dropping one cancels it, which may run
    /// code outside the pool, so it waits for close_retired_sockets too.
    pub(super) to_cancel: RefCell<Vec<Rc<dyn Any>>>,
}

fn add(count: &Cell<i64>, n: i64) {
    count.set(count.get() + n);
}

impl Pool {
    pub(super) fn new(
        runner: &Rc<SingleThreadTaskRunner>,
        socket_soft_cap: i64,
        max_sockets_per_group: i64,
        used_idle_timeout: TimeDelta,
    ) -> Rc<Pool> {
        Rc::new_cyclic(|weak| Pool {
            weak_self: weak.clone(),
            runner: runner.clone(),
            socket_soft_cap: Cell::new(socket_soft_cap),
            pool_expandability: Cell::new(SocketPoolExpandability::Uncapped),
            group_map: RefCell::new(Vec::new()),
            pending_callback_map: RefCell::new(HashMap::new()),
            idle_socket_count: Cell::new(0),
            connecting_socket_count: Cell::new(0),
            handed_out_socket_count: Cell::new(0),
            max_sockets_per_group: Cell::new(max_sockets_per_group),
            used_idle_socket_timeout: used_idle_timeout,
            closed: Cell::new(false),
            to_close: RefCell::new(Vec::new()),
            to_cancel: RefCell::new(Vec::new()),
        })
    }

    pub(super) fn request_socket(&self, id: &GroupID, request: &Rc<Request>) -> i32 {
        if self.closed.get() {
            // Go: net.ErrClosed.
            return ERR_ABORTED;
        }
        self.cleanup_idle_sockets(false);
        let rv = self.request_socket_internal(id, request);
        if rv == ERR_IO_PENDING {
            let g = self.get_or_create_group(id);
            *request.handle().group.borrow_mut() = Some(g.clone());
            g.insert_unbound_request(request);
        }
        rv
    }

    /// No preconnect requests or layered socket pools are registered. A host
    /// job is always asynchronous. An idle match completes synchronously.
    fn request_socket_internal(&self, id: &GroupID, request: &Rc<Request>) -> i32 {
        self.update_expandability_before_allocation();
        let (_, g) = self.find_group(id);
        if let Some(g) = &g {
            if self.assign_idle_socket_to_request(request, g) {
                return OK;
            }
            if !g.has_available_socket_slot(self.max_sockets_per_group.get())
                && request.respect_limits
            {
                return ERR_IO_PENDING;
            }
        }
        if self.expandability() == SocketPoolExpandability::Capped && request.respect_limits {
            if self.idle_socket_count.get() == 0 {
                return ERR_IO_PENDING;
            }
            while self.idle_socket_count.get() > 0 {
                if !self.close_one_idle_socket_except_in_group(g.as_ref()) {
                    break;
                }
                self.update_expandability_before_allocation();
                if self.expandability() == SocketPoolExpandability::Uncapped {
                    break;
                }
            }
            if self.expandability() == SocketPoolExpandability::Capped {
                return ERR_IO_PENDING;
            }
        }
        let g = self.get_or_create_group(id);
        let connect_job = self.create_connect_job(request, &g);
        connect_job.connect();
        if g.is_empty() {
            g.start_backup_job_timer();
        }
        g.add_job(connect_job);
        add(&self.connecting_socket_count, 1);
        ERR_IO_PENDING
    }

    /// Every socket here has sent a CONNECT or preamble. There is no unused
    /// preconnect socket. Choose the last usable one after scanning the list.
    pub(super) fn assign_idle_socket_to_request(&self, request: &Request, g: &Rc<Group>) -> bool {
        let mut idle_socket_it = None;
        let mut it = 0;
        while let Some(idle_socket) = g.idle_socket(it) {
            if !idle_socket.is_usable() {
                it = self.close_idle_socket(g, it);
                continue;
            }
            idle_socket_it = Some(it);
            it += 1;
        }
        if let Some(it) = idle_socket_it {
            add(&self.idle_socket_count, -1);
            let idle_socket = g.idle_sockets.borrow_mut().remove(it);
            let socket = idle_socket.expect("idle socket in group").socket;
            self.hand_out_socket(socket, &request.handle(), g);
            return true;
        }
        false
    }

    /// The handle may be in its destructor.
    pub(super) fn cancel_request(
        &self,
        handle: &ClientSocketHandle,
        cancel_connect_job: bool,
    ) -> bool {
        let g = handle.group.borrow().clone();
        let pending = self
            .pending_callback_map
            .borrow_mut()
            .remove(&(handle as *const ClientSocketHandle));
        if let Some(pending) = pending {
            if let Some(socket) = handle.pass_socket() {
                let g = g.expect("completed socket handle without a group");
                let mut disconnect = false;
                if pending.result != OK {
                    disconnect = true;
                } else if cancel_connect_job {
                    disconnect = g.unbound_requests.borrow().empty();
                }
                self.release_socket(&g, socket, disconnect);
            }
            return true;
        }
        let Some(g) = g else {
            return false;
        };
        if g.find_and_remove_unbound_request(handle).is_none() {
            return false;
        }
        let reached_limit = self.expandability() == SocketPoolExpandability::Capped;
        let (jobs, unbound_requests) = (g.jobs.borrow().len(), g.unbound_requests.borrow().size());
        if jobs > unbound_requests && (cancel_connect_job || reached_limit) {
            let front = g.jobs.borrow().front().cloned();
            self.remove_connect_job(&front.expect("group has a connect job"), &g);
            if g.is_empty() {
                self.remove_group(&g);
            }
            self.update_expandability_after_release();
            if reached_limit {
                self.check_for_stalled_socket_groups();
            }
        } else if g.is_empty() {
            // A request can be canceled while stalled, before it has any job.
            self.remove_group(&g);
        }
        true
    }

    pub fn close_idle_sockets(&self) {
        self.cleanup_idle_sockets(true);
        self.close_retired_sockets();
    }

    pub(super) fn sockets_in_use(&self) -> i64 {
        self.handed_out_socket_count.get()
            + self.connecting_socket_count.get()
            + self.idle_socket_count.get()
    }

    /// The lower bound in the sorted vector is the insertion point.
    pub(super) fn find_group(&self, id: &GroupID) -> (usize, Option<Rc<Group>>) {
        let group_map = self.group_map.borrow();
        let i = group_map.partition_point(|g| g.id.less(id));
        if i < group_map.len() && group_map[i].id == *id {
            return (i, Some(group_map[i].clone()));
        }
        (i, None)
    }

    pub(super) fn get_or_create_group(&self, id: &GroupID) -> Rc<Group> {
        let (i, existing) = self.find_group(id);
        if let Some(existing) = existing {
            return existing;
        }
        let g = Group::new(id.clone(), self.weak_self.clone());
        self.group_map.borrow_mut().insert(i, g.clone());
        g
    }

    pub(super) fn remove_group(&self, g: &Rc<Group>) {
        let (i, found) = self.find_group(&g.id);
        assert!(
            found.is_some_and(|found| Rc::ptr_eq(&found, g)),
            "socket group not in pool"
        );
        self.remove_group_at(i);
    }

    /// The successor returned by map::erase occupies the erased index.
    pub(super) fn remove_group_at(&self, i: usize) -> usize {
        let g = self.group_map.borrow_mut().remove(i);
        drop(g);
        i
    }

    pub(super) fn group_at(&self, i: usize) -> Option<Rc<Group>> {
        self.group_map.borrow().get(i).cloned()
    }

    pub(super) fn release_socket(
        &self,
        g: &Rc<Group>,
        socket: Rc<dyn StreamSocket>,
        disconnect: bool,
    ) {
        assert!(
            self.handed_out_socket_count.get() > 0,
            "no socket handed out by pool"
        );
        add(&self.handed_out_socket_count, -1);
        assert!(g.active_socket_count.get() > 0, "no active socket in group");
        add(&g.active_socket_count, -1);
        self.update_expandability_after_release();
        let can_reuse_socket = !disconnect && !self.closed.get() && socket.is_connected_and_idle();
        if can_reuse_socket {
            self.add_idle_socket(socket, g);
            self.on_available_socket_slot(g);
        } else {
            if g.is_empty() && !self.closed.get() {
                self.remove_group(g);
            }
            self.to_close.borrow_mut().push(socket);
        }
        self.check_for_stalled_socket_groups();
    }

    fn check_for_stalled_socket_groups(&self) {
        loop {
            let Some(top_group) = self.find_top_stalled_group() else {
                return;
            };
            if self.expandability() == SocketPoolExpandability::Capped {
                if self.idle_socket_count.get() == 0 {
                    return;
                }
                self.close_one_idle_socket_except_in_group(None);
            }
            self.on_available_socket_slot(&top_group);
        }
    }

    fn find_top_stalled_group(&self) -> Option<Rc<Group>> {
        let mut top_group: Option<Rc<Group>> = None;
        for curr_group in self.group_map.borrow().iter() {
            if curr_group.unbound_requests.borrow().empty() {
                continue;
            }
            if curr_group.can_use_additional_socket_slot(self.max_sockets_per_group.get()) {
                let higher = match &top_group {
                    None => true,
                    Some(top_group) => {
                        curr_group.top_pending_priority() > top_group.top_pending_priority()
                    }
                };
                if higher {
                    top_group = Some(curr_group.clone());
                }
            }
        }
        top_group
    }

    /// Only shutdown flushes this pool. No bound requests can outlive it
    /// and no later allocation needs a new group generation.
    pub(super) fn flush_with_error(&self, err: i32) {
        self.cancel_all_connect_jobs();
        self.cleanup_idle_sockets(true);
        self.cancel_all_requests_with_error(err);
        self.reset_expandability();
    }

    fn remove_connect_job(&self, job: &Rc<PoolConnectJob>, g: &Rc<Group>) {
        add(&self.connecting_socket_count, -1);
        let owned_job = g.remove_unbound_job(job);
        owned_job.take_delegate();
        owned_job.cancel();
    }

    fn on_available_socket_slot(&self, g: &Rc<Group>) {
        if g.is_empty() {
            self.remove_group(g);
        } else if !g.unbound_requests.borrow().empty() {
            self.process_pending_request(g);
        }
    }

    fn process_pending_request(&self, g: &Rc<Group>) {
        let next_request = g.get_next_unbound_request();
        let next_request = next_request.expect("group has a pending request");
        if g.idle_sockets.borrow().is_empty()
            && !g.can_use_additional_socket_slot(self.max_sockets_per_group.get())
        {
            return;
        }
        let rv = self.request_socket_internal(&g.id, &next_request);
        if rv != ERR_IO_PENDING {
            let request = g.pop_next_unbound_request();
            let request = request.expect("group has a pending request");
            if g.is_empty() {
                self.remove_group(g);
            }
            self.invoke_user_callback_later(&request.handle, rv);
        }
    }

    pub(super) fn hand_out_socket(
        &self,
        socket: Rc<dyn StreamSocket>,
        handle: &ClientSocketHandle,
        g: &Rc<Group>,
    ) {
        *handle.socket.borrow_mut() = Some(socket);
        *handle.group.borrow_mut() = Some(g.clone());
        add(&self.handed_out_socket_count, 1);
        add(&g.active_socket_count, 1);
    }

    fn cancel_all_connect_jobs(&self) {
        let mut i = 0;
        while let Some(g) = self.group_at(i) {
            add(
                &self.connecting_socket_count,
                -(g.jobs.borrow().len() as i64),
            );
            g.remove_all_unbound_jobs();
            if g.is_empty() {
                i = self.remove_group_at(i);
            } else {
                i += 1;
            }
        }
    }

    fn cancel_all_requests_with_error(&self, err: i32) {
        let mut i = 0;
        while let Some(g) = self.group_at(i) {
            while let Some(request) = g.pop_next_unbound_request() {
                self.invoke_user_callback_later(&request.handle, err);
            }
            if g.is_empty() {
                i = self.remove_group_at(i);
            } else {
                i += 1;
            }
        }
    }

    /// Neither PreambleGetter nor NaiveConnection supplies a proxy auth
    /// callback, so no request can be bound to an individual connect job.
    pub(super) fn on_connect_job_complete(
        &self,
        g: &Rc<Group>,
        result: i32,
        job: &Rc<PoolConnectJob>,
    ) {
        let Some(request) = g.pop_next_unbound_request() else {
            if result == OK {
                let socket = job.pass_socket();
                self.add_idle_socket(socket.expect("connect job succeeded without a socket"), g);
            }
            self.remove_connect_job(job, g);
            if result != OK {
                self.update_expandability_after_release();
            }
            self.on_available_socket_slot(g);
            self.check_for_stalled_socket_groups();
            return;
        };
        let handle = request.handle();
        if result != OK {
            handle.failure.replace(job.state.failure());
        }
        if let Some(socket) = job.pass_socket() {
            self.hand_out_socket(socket, &handle, g);
        }
        self.invoke_user_callback_later(&request.handle, result);
        self.remove_connect_job(job, g);
        if handle.socket.borrow().is_none() {
            self.update_expandability_after_release();
            self.on_available_socket_slot(g);
            self.check_for_stalled_socket_groups();
        }
    }

    fn invoke_user_callback_later(&self, handle: &Weak<ClientSocketHandle>, rv: i32) {
        let pending = Rc::new(CallbackResultPair {
            handle: handle.clone(),
            result: rv,
        });
        let previous = self
            .pending_callback_map
            .borrow_mut()
            .insert(handle.as_ptr(), pending.clone());
        assert!(
            previous.is_none(),
            "socket handle already awaiting completion"
        );
        self.post_user_callback(pending);
    }

    /// A canceled handle can be initialized again before its posted task runs.
    /// Match both the handle and the specific task that was posted.
    pub(super) fn invoke_user_callback(
        &self,
        pending: &Rc<CallbackResultPair>,
    ) -> Option<CompletionOnceCallback> {
        // The key stays unique: `pending` keeps the handle's allocation.
        let key = pending.handle.as_ptr();
        {
            let mut pending_callback_map = self.pending_callback_map.borrow_mut();
            match pending_callback_map.get(&key) {
                Some(current) if Rc::ptr_eq(current, pending) => {}
                _ => return None,
            }
            pending_callback_map.remove(&key);
        }
        let handle = pending.handle.upgrade();
        let handle = handle.expect("pending completion outlived its handle");
        assert!(
            !handle.initialized.get(),
            "socket handle already initialized"
        );
        handle.on_io_complete(pending.result)
    }
}

impl IdleSocket {
    pub(super) fn is_usable(&self) -> bool {
        self.socket.is_connected_and_idle()
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // ~TransportClientSocketPool flushes too. No request is left whose
        // handle could still learn of it.
        self.cancel_all_connect_jobs();
        self.cleanup_idle_sockets(true);
        self.close_retired_sockets();
    }
}
