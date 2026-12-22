// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::OneShotTimer;
use crate::internal::net::base::{LoadState, PriorityQueue, PriorityQueuePointer};
use crate::internal::net::spdy::{Priority, NUM_PRIORITIES};

/// Group has neither preconnect jobs nor requests bound by interactive
/// authentication. All jobs within a group can satisfy its first request.
pub(super) struct Group {
    pub(super) weak_self: Weak<Group>,
    pub(super) id: GroupID,
    pub(super) client_socket_pool: Weak<Pool>,
    pub(super) idle_sockets: RefCell<VecDeque<IdleSocket>>,
    pub(super) jobs: RefCell<VecDeque<Rc<PoolConnectJob>>>,
    pub(super) unassigned_jobs: RefCell<VecDeque<Rc<PoolConnectJob>>>,
    pub(super) unbound_requests: RefCell<PriorityQueue<Rc<Request>>>,
    pub(super) active_socket_count: Cell<i64>,
    backup_job_timer: OneShotTimer,
}

type RequestPointer = PriorityQueuePointer<Rc<Request>>;

impl Group {
    pub(super) fn new(id: GroupID, client_socket_pool: Weak<Pool>) -> Rc<Group> {
        Rc::new_cyclic(|weak| Group {
            weak_self: weak.clone(),
            id,
            client_socket_pool,
            idle_sockets: RefCell::new(VecDeque::new()),
            jobs: RefCell::new(VecDeque::new()),
            unassigned_jobs: RefCell::new(VecDeque::new()),
            unbound_requests: RefCell::new(PriorityQueue::new(NUM_PRIORITIES as u32)),
            active_socket_count: Cell::new(0),
            backup_job_timer: OneShotTimer::new(),
        })
    }

    pub(super) fn idle_socket(&self, index: usize) -> Option<IdleSocket> {
        self.idle_sockets.borrow().get(index).cloned()
    }

    fn request(&self, pointer: RequestPointer) -> Rc<Request> {
        self.unbound_requests.borrow().value(pointer).clone()
    }

    fn first_max(&self) -> RequestPointer {
        self.unbound_requests.borrow().first_max()
    }

    fn get_next_towards_last_min(&self, pointer: RequestPointer) -> RequestPointer {
        self.unbound_requests
            .borrow()
            .get_next_towards_last_min(pointer)
    }

    pub(super) fn on_connect_job_complete(&self, result: i32, job: &Rc<PoolConnectJob>) {
        let (Some(pool), Some(g)) = (self.client_socket_pool.upgrade(), self.weak_self.upgrade())
        else {
            return;
        };
        pool.on_connect_job_complete(&g, result, job);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.active_socket_count.get() == 0
            && self.idle_sockets.borrow().is_empty()
            && self.jobs.borrow().is_empty()
            && self.unbound_requests.borrow().empty()
    }

    pub(super) fn has_available_socket_slot(&self, max_sockets_per_group: i64) -> bool {
        self.num_active_socket_slots() < max_sockets_per_group
    }

    fn num_active_socket_slots(&self) -> i64 {
        self.active_socket_count.get()
            + self.jobs.borrow().len() as i64
            + self.idle_sockets.borrow().len() as i64
    }

    pub(super) fn can_use_additional_socket_slot(&self, max_sockets_per_group: i64) -> bool {
        self.has_available_socket_slot(max_sockets_per_group)
            && self.unbound_requests.borrow().size() > self.jobs.borrow().len()
    }

    pub(super) fn top_pending_priority(&self) -> Priority {
        self.request(self.first_max()).priority
    }

    pub(super) fn start_backup_job_timer(&self) {
        if self.id.destination.host == "preamble" {
            return;
        }
        if self.backup_job_timer_is_running() {
            return;
        }
        let Some(pool) = self.client_socket_pool.upgrade() else {
            return;
        };
        let g = self.weak_self.clone();
        self.backup_job_timer.start(
            &pool.runner,
            MAX_CONNECT_RETRY_INTERVAL,
            Box::new(move || {
                if let Some(g) = g.upgrade() {
                    g.on_backup_job_timer_fired();
                }
            }),
        );
    }

    pub(super) fn backup_job_timer_is_running(&self) -> bool {
        self.backup_job_timer.is_running()
    }

    pub(super) fn stop_backup_job_timer(&self) {
        self.backup_job_timer.stop();
    }

    pub(super) fn add_job(&self, job: Rc<PoolConnectJob>) {
        self.jobs.borrow_mut().push_back(job.clone());
        self.try_to_assign_unassigned_job(job);
    }

    pub(super) fn remove_unbound_job(&self, job: &Rc<PoolConnectJob>) -> Rc<PoolConnectJob> {
        let it = find_job(&self.jobs.borrow(), job);
        let it = it.expect("connect job not in group");
        let it2 = find_job(&self.unassigned_jobs.borrow(), job);
        if let Some(it2) = it2 {
            self.unassigned_jobs.borrow_mut().remove(it2);
        } else {
            let request_with_job = self.find_unbound_request_with_job(job);
            self.request(request_with_job).release_job();
            self.try_to_assign_job_to_request(request_with_job);
        }
        let owned_job = self.jobs.borrow_mut().remove(it);
        if self.jobs.borrow().is_empty() {
            self.stop_backup_job_timer();
        }
        owned_job.expect("connect job not in group")
    }

    pub(super) fn on_backup_job_timer_fired(&self) {
        let front = self.jobs.borrow().front().cloned();
        let front = front.expect("backup timer fired without a pending connect job");
        let (state, established) = front.state.snapshot();
        if established {
            return;
        }
        let (Some(p), Some(g)) = (self.client_socket_pool.upgrade(), self.weak_self.upgrade())
        else {
            return;
        };
        if p.expandability() == SocketPoolExpandability::Capped
            || !self.has_available_socket_slot(p.max_sockets_per_group.get())
            || state == LoadState::LoadStateResolvingHost
        {
            self.start_backup_job_timer();
            return;
        }
        if self.unbound_requests.borrow().empty() {
            return;
        }
        let request = self.request(self.first_max());
        let backup_job = p.create_connect_job(&request, &g);
        self.add_job(backup_job.clone());
        p.connecting_socket_count
            .set(p.connecting_socket_count.get() + 1);
        backup_job.connect();
    }

    pub(super) fn remove_all_unbound_jobs(&self) {
        if !self.unbound_requests.borrow().empty() {
            let mut pointer = self.first_max();
            while !pointer.is_null() && self.request(pointer).has_job() {
                self.request(pointer).release_job();
                pointer = self.get_next_towards_last_min(pointer);
            }
        }
        self.unassigned_jobs.borrow_mut().clear();
        let jobs = std::mem::take(&mut *self.jobs.borrow_mut());
        for job in &jobs {
            job.take_delegate();
            job.cancel();
        }
        self.stop_backup_job_timer();
    }

    pub(super) fn insert_unbound_request(&self, request: &Rc<Request>) {
        let priority = request.priority as u32;
        let new_position = if !request.respect_limits {
            self.unbound_requests
                .borrow_mut()
                .insert_at_front(request.clone(), priority)
        } else {
            self.unbound_requests
                .borrow_mut()
                .insert(request.clone(), priority)
        };
        self.try_to_assign_job_to_request(new_position);
    }

    pub(super) fn get_next_unbound_request(&self) -> Option<Rc<Request>> {
        if self.unbound_requests.borrow().empty() {
            return None;
        }
        Some(self.request(self.first_max()))
    }

    pub(super) fn pop_next_unbound_request(&self) -> Option<Rc<Request>> {
        if self.unbound_requests.borrow().empty() {
            return None;
        }
        Some(self.remove_unbound_request(self.first_max()))
    }

    pub(super) fn find_and_remove_unbound_request(
        &self,
        handle: *const ClientSocketHandle,
    ) -> Option<Rc<Request>> {
        let mut pointer = self.first_max();
        while !pointer.is_null() {
            if self.request(pointer).handle.as_ptr() == handle {
                return Some(self.remove_unbound_request(pointer));
            }
            pointer = self.get_next_towards_last_min(pointer);
        }
        None
    }

    fn remove_unbound_request(&self, pointer: RequestPointer) -> Rc<Request> {
        let request = self.unbound_requests.borrow_mut().erase(pointer);
        if let Some(job) = request.release_job() {
            self.try_to_assign_unassigned_job(job);
        }
        if self.unbound_requests.borrow().empty() {
            self.stop_backup_job_timer();
        }
        request
    }

    fn find_unbound_request_with_job(&self, job: &Rc<PoolConnectJob>) -> RequestPointer {
        let mut pointer = self.first_max();
        while !pointer.is_null() {
            match &*self.request(pointer).job.borrow() {
                None => break,
                Some(current) if Rc::ptr_eq(current, job) => return pointer,
                Some(_) => {}
            }
            pointer = self.get_next_towards_last_min(pointer);
        }
        RequestPointer::default()
    }

    fn get_first_request_without_job(&self) -> RequestPointer {
        let mut pointer = self.first_max();
        while !pointer.is_null() && self.request(pointer).has_job() {
            pointer = self.get_next_towards_last_min(pointer);
        }
        pointer
    }

    fn try_to_assign_unassigned_job(&self, job: Rc<PoolConnectJob>) {
        self.unassigned_jobs.borrow_mut().push_back(job);
        let first_request_without_job = self.get_first_request_without_job();
        if !first_request_without_job.is_null() {
            let last = self.unassigned_jobs.borrow_mut().pop_back();
            self.request(first_request_without_job)
                .assign_job(last.expect("job was just added"));
        }
    }

    fn try_to_assign_job_to_request(&self, request_pointer: RequestPointer) {
        let first = self.unassigned_jobs.borrow_mut().pop_front();
        if let Some(first) = first {
            self.request(request_pointer).assign_job(first);
            return;
        }
        let next_request = self.get_next_towards_last_min(request_pointer);
        if next_request.is_null() || !self.request(next_request).has_job() {
            return;
        }
        let mut cur = next_request;
        let mut next = self.get_next_towards_last_min(cur);
        while !next.is_null() && self.request(next).has_job() {
            cur = next;
            next = self.get_next_towards_last_min(next);
        }
        transfer_job_between_requests(&self.request(cur), &self.request(request_pointer));
    }
}

fn transfer_job_between_requests(source: &Request, dest: &Request) {
    let job = source.release_job();
    dest.assign_job(job.expect("the source request has a job"));
}

// std::ranges::find on the owning and unassigned job lists.
fn find_job(jobs: &VecDeque<Rc<PoolConnectJob>>, job: &Rc<PoolConnectJob>) -> Option<usize> {
    jobs.iter().position(|it| Rc::ptr_eq(it, job))
}
